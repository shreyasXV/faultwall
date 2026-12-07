# Changelog

Notable changes to the FaultWall Postgres proxy. Versions follow
[Semantic Versioning](https://semver.org/). Binaries and checksums for every
release are on the [Releases](https://github.com/shreyasXV/faultwall/releases)
page; full commit lists are linked under each version.

## [Unreleased]

## [0.7.3] - 2026-12-07

### Changed
- Repository layout: the binary lives in `cmd/faultwall/`. Build with
  `go build ./cmd/faultwall` or install with
  `go install github.com/shreyasXV/faultwall/cmd/faultwall@latest`.
  Release asset names, `install.sh` and `try.sh` are unchanged.
- Demo stack, reference policy, Break-Me kit and load simulator live in
  `examples/`, each documented in `examples/README.md`.
- CI runs gofmt, go vet, go test and a Docker build on every pull request.

### Fixed
- A proxy enrolled with the control plane through `FAULTWALL_CONTROL_PLANE_URL`
  and `FAULTWALL_CONTROL_PLANE_TOKEN` alone, in enforce mode with no local
  policy file, now starts on the closed base policy instead of exiting.

## [0.7.2] - 2026-12-07

Everything since v0.3.1.

### Added
- Live-query approvals: `action: hold` pauses a statement inside its
  transaction until a person approves or denies it, from the hosted
  dashboard, Slack or the local API. See [docs/APPROVALS.md](docs/APPROVALS.md).
- `faultwall audit`: a read-only report of what a database login can actually
  do (role attributes, table grants, RLS, secret-looking columns, risky
  functions and extensions), plus `--fix` to generate SQL for a scoped
  per-agent role.
- `faultwall try`: one-command monitor mode with a live view and no YAML,
  with control-plane enrollment through `--token/--control-plane`.
- Per-agent keys managed from the control plane, with SCRAM-SHA-256 between
  agent and proxy so the key never crosses the wire.
- Per-agent `db_role`: the proxy sets the Postgres role upstream before the
  agent's first query, and pinned agents cannot change or reset it.
- Column-level blocking per agent per table.
- Autonomous Policy Agent (APA): proposes policy diffs from observed traffic
  for human review, through the control plane, a pull request or a local
  file drop.
- QWM state-conditioned world model for query risk scoring, with flag
  reasons and live database conditions on the local dashboard.
- Bypass detection, `search_path`-aware allow rules and an
  `application_name` spoofing warning.
- `UPSTREAM_TLS_CA` for verified TLS to RDS-style managed Postgres.
- `install.sh --token/--control-plane` enrollment for monitor or proxy mode.
- Static (musl) Linux binaries and Intel macOS binaries in releases.

### Security
- Management API (dashboard, policy API, local approvals) requires
  `FAULTWALL_API_TOKEN` and binds to loopback by default.
- Exhaustive operation, table and function collection for nested
  statements, with regression tests for each parser bypass class; the
  proxy fails closed if the parser panics.
- Cached prepared statements are re-checked on every Execute; statements the
  proxy cannot track fail closed. The fast-path `FunctionCall` message is
  refused in enforce mode.
- Secure-by-default posture for unidentified agents; DCL (`SET ROLE`,
  `SET SESSION AUTHORIZATION`, `GRANT`) denied by default in
  `blocked_operations` mode.
- Agents that use a FaultWall key are bound to one database, and revoking a
  key ends its open sessions.
- An enrolled proxy with no local policy file starts on a closed base policy.
- Held statements and telemetry leave the proxy only as literal-free query
  shapes; APA redacts `auth_token` and other secrets from proposals.

### Fixed
- Upstream TLS performs the Postgres `SSLRequest` handshake.
- Table matching is schema-agnostic, closing a bare-table-name bypass.
- An unknown mission no longer skips the global blocklists.
- Docker builds no longer hardcode `GOARCH=amd64` and include the embedded
  dashboard assets.
- Data race on per-query timing between request and response paths.

### Changed
- `faultwall audit` and `--fix` describe each FaultWall control as it works
  in enforce mode, including `action: hold` approvals for writes.
- Redesigned local dashboard and `faultwall try` live view.
- README leads with the FaultWall platform and describes this repository as
  its open-source Postgres proxy.

## [0.3.1] - 2026-04-23

### Added
- Interactive `faultwall init` wizard for agent name and policy template.

### Fixed
- Dashboard template and favicon are embedded, so an installed binary serves
  the dashboard from any directory.
- `install.sh` excludes the tarball when locating the binary and verifies the
  file type.

## [0.3.0] - 2026-04-22

First public release.

### Added
- Inline Postgres proxy that parses every statement with the real Postgres
  parser and enforces per-agent, per-mission policy.
- `faultwall init` with strict, balanced and permissive policy templates.
- `faultwall agent-url` for agent connection strings.
- Release binaries for darwin-arm64, linux-amd64 and linux-arm64, and a
  one-line installer with checksum verification.

[Unreleased]: https://github.com/shreyasXV/faultwall/compare/v0.7.3...HEAD
[0.7.3]: https://github.com/shreyasXV/faultwall/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/shreyasXV/faultwall/compare/v0.3.1...v0.7.2
[0.3.1]: https://github.com/shreyasXV/faultwall/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/shreyasXV/faultwall/releases/tag/v0.3.0
