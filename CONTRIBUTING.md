# Contributing to FaultWall

Thanks for helping make FaultWall better. Bug reports, policy ideas, driver
compatibility results and pull requests are all welcome.

## Ground rules

- Be kind. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- Security issues go to **shreyas@tryfaultwall.com**, not to a public issue.
  See [SECURITY.md](SECURITY.md).
- For anything larger than a focused fix, open an issue first so we can agree
  on the approach before you write the code.

## Repository layout

| Path | What lives there |
|---|---|
| `cmd/faultwall/` | The `faultwall` binary: proxy, policy engine, SQL parser glue, dashboard, `try`, `audit`, `init` |
| `cmd/faultwall/templates/` | Dashboard and `try` UI, `faultwall init` policy templates (embedded into the binary) |
| `internal/` | Internal packages: `auth` (JWT), `logging`, `store` (SQLite store for agent records and token revocation) |
| `policygen/agent/` | Autonomous Policy Agent (APA): proposes policy changes from observed traffic |
| `examples/` | Demo stack, policy examples and the Break-Me red-team kit |
| `tests/` | End-to-end harnesses, provider compatibility suite and recorded results |
| `docs/` | User documentation ([index](docs/README.md)) |
| `install.sh`, `try.sh` | Installers served from `raw.githubusercontent.com` (keep them at the repo root) |

## Development setup

You need **Go 1.25+** and a C compiler. The SQL parser
([`pg_query_go`](https://github.com/pganalyze/pg_query_go)) uses cgo, so the
first build takes a minute or two.

```bash
git clone https://github.com/shreyasXV/faultwall
cd faultwall
make build        # ./faultwall
make test         # go test ./...
make lint         # gofmt check + go vet
```

Without `make`:

```bash
go build -o faultwall ./cmd/faultwall
go test ./...
go vet ./...
gofmt -l .
```

To run the full local demo (Postgres, proxy and dashboard) see
[examples/README.md](examples/README.md).

## Tests

- `go test ./...` runs everything that needs no external services. It is what
  CI runs on every pull request.
- Tests that need a real Postgres skip themselves unless you opt in, for
  example `FW_E2E=1 go test -run TestE2E -v ./cmd/faultwall` (starts an
  embedded Postgres).
- `tests/` holds the end-to-end harnesses (approvals, agent keys, audit,
  driver matrix) and the provider compatibility suite. Each directory has a
  README or a header comment explaining how to run it.
- Audit output goldens live in `tests/e2e/audit/testdata/`. Regenerate them with
  `go test ./cmd/faultwall -run Audit -update-audit-golden` and review the diff.

If you change how a query is parsed or checked, add a test that would have
caught the old behaviour. Bypass fixes should come with a regression test.

## Pull requests

1. Fork and branch from `main`.
2. Keep each PR focused on one change. Small PRs get reviewed faster.
3. Run `make lint test` before pushing.
4. Describe what changed and why, and how you tested it. The PR template
   lists what we look for.
5. Update the README or `docs/` when behaviour, flags or config change.

Commit messages: a short imperative summary line (`proxy: refuse ...`,
`policy: ...`, `docs: ...`), then a body explaining the why when it isn't
obvious.

## Releases

Maintainers tag `vX.Y.Z` on `main`. The release workflow builds static Linux
binaries and macOS binaries, publishes them with `checksums.txt`, and the
Docker workflow pushes `ghcr.io/shreyasxv/faultwall`. Notable changes are
recorded in [CHANGELOG.md](CHANGELOG.md).

## License

By contributing you agree that your contributions are licensed under the
[MIT License](LICENSE).
