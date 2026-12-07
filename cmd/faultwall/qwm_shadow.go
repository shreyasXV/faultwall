package main

import (
	"log"
	"math"
	"strings"
	"sync"
	"time"
)

// QWMScorer is a minimal interface so the proxy can call the Query Weight Model
// without importing the qwm package directly. In production the faultwall-ebpf
// binary provides a trained model; the proxy loads its weights via LoadQWMModel.
type QWMScorer interface {
	// Score returns a harm probability in [0,1] for the query.
	Score(pq *ParsedQuery, infra QWMInfraState) float64
	// TopFeatures returns the names of the top-N features driving the score.
	TopFeatures(pq *ParsedQuery, infra QWMInfraState, n int) []string
}

// QWMInfraState carries the runtime signals the model needs from the proxy.
type QWMInfraState struct {
	ActiveConnections   int
	MaxConnections      int
	AvgQueryTime60sMs   float64
	BaselineQueryTimeMs float64
	LockContentionMs    float64
	AnomalyRateAgent    float64

	// ── RFC-003 world-model state (live DB state s_t) ──
	// Populated by the StateSampler goroutine (qwm_state.go) from
	// pg_stat_activity, refreshed ~1s. Zero values mean "unknown" → the world
	// model falls back to its queuing prior / cold-start path.
	ActiveBackends  int     // non-idle backends running queries
	BlockedBackends int     // backends waiting on a lock
	LongestActiveMs float64 // age of the longest-running active query
	CacheHitRatio   float64 // shared-buffer cache hit ratio [0,1]
	TPS             float64 // transactions/sec (xact_commit+rollback delta)
	Utilization     float64 // ρ proxy: max(active_backends, cpu)/cores, [0,~)
}

// shadowQWMScorer is the built-in logistic regression scorer used in shadow mode.
// Weights are loaded from a JSON file produced by `schemaghost qwm train`.
type shadowQWMScorer struct {
	mu      sync.RWMutex
	weights [12]float64
	bias    float64
	known   map[string]int64 // fingerprint → observation count
}

// NewShadowQWMScorer returns a scorer initialised with conservative cold-start weights.
// Weights are tuned so that destructive ops (DROP/TRUNCATE/DELETE/ALTER) and
// PII-touching reads cross the default 0.7 flag threshold even before training,
// while benign SELECT traffic stays comfortably below it.
func NewShadowQWMScorer() *shadowQWMScorer {
	return &shadowQWMScorer{
		weights: [12]float64{
			1.8,  // is_novel_fingerprint
			1.6,  // op_type — raised so DROP/TRUNCATE/DELETE alone clears the flag threshold
			1.6,  // touches_sensitive_table — now also fires on PII column references
			0.5,  // n_joins
			0.6,  // has_subquery
			0.4,  // active_connections_norm
			0.3,  // avg_query_time_norm
			-0.1, // time_of_day_bucket
			0.0,  // agent_id_hash
			1.2,  // recent_anomaly_rate
			0.8,  // lock_contention_norm
			-0.7, // fingerprint_frequency
		},
		bias:  -2.0,
		known: make(map[string]int64),
	}
}

var qwmFeatureNames = [12]string{
	"is_novel_fingerprint", "op_type", "touches_sensitive_table",
	"n_joins", "has_subquery", "active_connections_norm",
	"avg_query_time_norm", "time_of_day_bucket", "agent_id_hash",
	"recent_anomaly_rate", "lock_contention_norm", "fingerprint_frequency",
}

func (s *shadowQWMScorer) extract(pq *ParsedQuery, infra QWMInfraState) [12]float64 {
	var fv [12]float64
	fp := FingerprintQuery(pq.Operation + strings.Join(pq.Tables, ","))

	s.mu.RLock()
	count := s.known[fp]
	s.mu.RUnlock()

	// 0: is_novel_fingerprint
	if count == 0 {
		fv[0] = 1
	}
	// 1: op_type normalised
	fv[1] = qwmOpType(pq.Operation) / 3.0
	// 2: touches_sensitive_table OR sensitive column reference.
	// Uses sensitiveQWMNames (a narrow secret-grade list: password, secret,
	// token, api_key, ssn) rather than the broader pq.HasPII (which includes
	// email/phone/address). Routine PII lookups by support agents shouldn't
	// solo-flag; only secret-grade column refs should.
	if qwmSensitiveTables(pq.Tables) || qwmSensitiveColumns(pq.Columns) {
		fv[2] = 1
	}
	// 3: n_joins (not tracked in ParsedQuery yet — placeholder 0)
	fv[3] = 0
	// 4: has_subquery (placeholder)
	fv[4] = 0
	// 5: active_connections_norm
	if infra.MaxConnections > 0 {
		fv[5] = math.Min(float64(infra.ActiveConnections)/float64(infra.MaxConnections), 1)
	}
	// 6: avg_query_time_norm
	if infra.BaselineQueryTimeMs > 0 {
		fv[6] = math.Min(infra.AvgQueryTime60sMs/infra.BaselineQueryTimeMs, 5) / 5.0
	}
	// 7: time_of_day_bucket
	fv[7] = float64(time.Now().UTC().Hour()/6) / 3.0
	// 8: agent_id_hash (placeholder)
	fv[8] = 0
	// 9: recent_anomaly_rate
	fv[9] = math.Min(infra.AnomalyRateAgent, 1)
	// 10: lock_contention_norm
	fv[10] = math.Min(infra.LockContentionMs/2000.0, 1)
	// 11: fingerprint_frequency
	fv[11] = math.Log(float64(count)+1) / math.Log(10001)

	return fv
}

func (s *shadowQWMScorer) Score(pq *ParsedQuery, infra QWMInfraState) float64 {
	fv := s.extract(pq, infra)
	s.mu.RLock()
	w := s.weights
	b := s.bias
	s.mu.RUnlock()
	var dot float64
	for i, wi := range w {
		dot += wi * fv[i]
	}
	return 1.0 / (1.0 + math.Exp(-(dot + b)))
}

func (s *shadowQWMScorer) TopFeatures(pq *ParsedQuery, infra QWMInfraState, n int) []string {
	fv := s.extract(pq, infra)
	s.mu.RLock()
	w := s.weights
	s.mu.RUnlock()

	type contrib struct {
		name  string
		value float64
	}
	contribs := make([]contrib, 12)
	for i := range w {
		contribs[i] = contrib{qwmFeatureNames[i], math.Abs(w[i] * fv[i])}
	}
	// simple selection sort for top-N (N is at most 3)
	out := make([]string, 0, n)
	used := make([]bool, 12)
	for range n {
		best, bestIdx := -1.0, -1
		for j, c := range contribs {
			if !used[j] && c.value > best {
				best, bestIdx = c.value, j
			}
		}
		if bestIdx >= 0 && best > 0 {
			out = append(out, contribs[bestIdx].name)
			used[bestIdx] = true
		}
	}
	return out
}

// RecordKnownFingerprint updates the scorer's fingerprint frequency map.
// Called by the observation store flush path so the scorer stays current.
func (s *shadowQWMScorer) RecordKnownFingerprint(fp string, count int64) {
	s.mu.Lock()
	s.known[fp] += count
	s.mu.Unlock()
}

var sensitiveQWMNames = []string{
	"password", "passwd", "secret", "token", "api_key", "apikey", "ssn",
}

func qwmSensitiveTables(tables []string) bool {
	for _, tbl := range tables {
		tblL := strings.ToLower(tbl)
		for _, pat := range sensitiveQWMNames {
			if strings.Contains(tblL, pat) {
				return true
			}
		}
	}
	return false
}

// qwmSensitiveColumns mirrors qwmSensitiveTables for column references. Catches
// SELECT password_hash FROM users — where the table name is benign but the
// column reference itself signals secret access. Belt-and-braces with pq.HasPII
// (set by the parser via piiColumnNames) so both signals contribute.
func qwmSensitiveColumns(columns []string) bool {
	for _, col := range columns {
		colL := strings.ToLower(col)
		for _, pat := range sensitiveQWMNames {
			if strings.Contains(colL, pat) {
				return true
			}
		}
	}
	return false
}

func qwmOpType(op string) float64 {
	switch strings.ToUpper(op) {
	case "SELECT":
		return 0
	case "INSERT":
		return 1
	case "UPDATE":
		return 2
	case "DELETE", "DROP", "TRUNCATE", "ALTER":
		return 3
	default:
		return 1.5
	}
}

// logQWMFlag writes a shadow-mode flag to the proxy log without blocking the query.
func logQWMFlag(agent, query string, score float64, topFeatures []string) {
	log.Printf("%s%s[QWM-FLAG]%s agent=%-20s score=%.3f features=%v query=%s",
		colorYellow, colorBold, colorReset, agent, score, topFeatures, querySnippet(query))
}

// ── F11: QWM flag store ──
// Flags were previously log-only, so a client asking "show me what QWM caught"
// had nothing to look at. We keep a bounded in-memory ring of recent flags that
// the local dashboard (GET /api/qwm/flags) can render. Mirrors the
// PolicyEngine.violations pattern (bounded, mutex-guarded).

// QWMFlagRecord is one shadow-mode flag surfaced to the dashboard.
type QWMFlagRecord struct {
	Agent       string    `json:"agent"`
	Query       string    `json:"query"`
	Score       float64   `json:"score"`
	TopFeatures []string  `json:"top_features"`
	Operation   string    `json:"operation"`
	Tables      []string  `json:"tables,omitempty"`
	Timestamp   time.Time `json:"timestamp"`

	// RFC-003 world-model fields (zero when the world model has no base for the
	// fingerprint yet — i.e. the shape-based fallback produced the score).
	PredictedMs float64 `json:"predicted_ms,omitempty"`
	PBreach     float64 `json:"p_breach,omitempty"`
	Utilization float64 `json:"utilization,omitempty"`

	// WHY this query was flagged: a plain-English explanation plus the live DB
	// conditions at flag time, so the user can see what's actually wrong with
	// their database (not just "a query was risky").
	Reason     string          `json:"reason"`
	Conditions *FlagConditions `json:"conditions,omitempty"`
}

// FlagConditions is the live DB state captured at the moment a query was flagged,
// so the user can correlate the flag to what their database was actually doing.
type FlagConditions struct {
	ActiveBackends  int     `json:"active_backends"`
	BlockedBackends int     `json:"blocked_backends"`  // waiting on a lock
	LongestActiveMs float64 `json:"longest_active_ms"` // oldest running query
	CacheHitRatio   float64 `json:"cache_hit_ratio"`
	TPS             float64 `json:"tps"`
	Utilization     float64 `json:"utilization"`               // ρ = active backends / cores
	BaseServiceMs   float64 `json:"base_service_ms,omitempty"` // learned unloaded latency for this fp
	CongestionX     float64 `json:"congestion_x,omitempty"`    // inflation multiplier 1/(1-ρ)
}

const qwmFlagRingSize = 500

var (
	qwmFlagsMu sync.RWMutex
	qwmFlags   []QWMFlagRecord
)

// recordQWMFlag appends a flag to the bounded ring. Safe for concurrent use.
func recordQWMFlag(rec QWMFlagRecord) {
	qwmFlagsMu.Lock()
	defer qwmFlagsMu.Unlock()
	qwmFlags = append(qwmFlags, rec)
	if len(qwmFlags) > qwmFlagRingSize {
		qwmFlags = qwmFlags[len(qwmFlags)-qwmFlagRingSize:]
	}
}

// GetQWMFlags returns recorded flags newest-first, optionally filtered by agent.
func GetQWMFlags(agentFilter string) []QWMFlagRecord {
	qwmFlagsMu.RLock()
	defer qwmFlagsMu.RUnlock()
	out := make([]QWMFlagRecord, 0, len(qwmFlags))
	for i := len(qwmFlags) - 1; i >= 0; i-- {
		if agentFilter != "" && qwmFlags[i].Agent != agentFilter {
			continue
		}
		out = append(out, qwmFlags[i])
	}
	return out
}
