# FaultWall documentation

Docs for the open-source FaultWall Postgres proxy. For the full FaultWall
platform (control for every API, MCP server and database your agents use),
see [faultwall.tech](https://faultwall.tech).

## Start here

| Doc | What it covers |
|---|---|
| [Quickstart](QUICKSTART.md) | Install, scaffold a policy with `faultwall init`, start the proxy, point an agent at it |
| [Main README](../README.md) | Modes, policy reference, CLI flags, environment variables, security notes |

## Guides

| Doc | What it covers |
|---|---|
| [Live-query approvals](APPROVALS.md) | `action: hold` rules: pause a statement until a person approves it, decision sources, privacy |
| [Compatibility](compatibility.md) | Tested Postgres versions and providers (RDS, Aurora, Neon, Supabase, PgBouncer), SCRAM config, overhead numbers |

## Design

| Doc | What it covers |
|---|---|
| [Security profiles and parser coverage](SPEC-security-profiles.md) | How every Postgres statement type maps to an operation category, and the `permissive` / `standard` / `strict` profiles |

## Elsewhere in the repo

- [examples/](../examples/) — demo stack, policy examples and the Break-Me red-team kit
- [tests/compat/](../tests/compat/) — provider compatibility and attack-suite harness, with [recorded results](../tests/compat/results/)
- [CONTRIBUTING.md](../CONTRIBUTING.md) — development setup, tests, pull requests
- [SECURITY.md](../SECURITY.md) — reporting a vulnerability
- [CHANGELOG.md](../CHANGELOG.md) — release history
