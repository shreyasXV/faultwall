# FaultWall examples

Everything here runs against local, throwaway Postgres. Commands are run from
the repository root.

| Path | What it is |
|---|---|
| [`policies.yaml`](policies.yaml) | A complete reference policy: global function blocklist, per-agent missions with allowed tables, and blocked tables. A good starting point to copy and edit. |
| [`demo/`](demo/) | The Docker Compose demo stack: Postgres seeded with sample tables, the proxy in enforce mode, and the monitor dashboard. |
| [`breakme/`](breakme/) | A live red-team kit: fake-PII database, a scoped agent login, and a set of attack payloads to try against the proxy. |
| [`load-simulator/`](load-simulator/) | A multi-tenant workload generator for monitor mode and the dashboard. |

For your own database, `faultwall init` writes a starter policy
(strict, balanced or permissive) in the current directory. See the
[Quickstart](../docs/QUICKSTART.md).

## Demo stack (`demo/`)

[`docker-compose.yml`](../docker-compose.yml) at the repo root starts three
services:

- `postgres` on `localhost:5432`, seeded by [`demo/init.sql`](demo/init.sql)
- `faultwall-proxy` on `localhost:5433`, enforcing [`demo/demo-policies.yaml`](demo/demo-policies.yaml)
- `faultwall-monitor` on `localhost:8080`, the sidecar dashboard

```bash
docker compose up -d --build
./examples/demo/demo.sh          # runs five attack scenarios through the proxy (needs psql)
docker compose down -v
```

`demo.sh` connects as agents defined in `demo-policies.yaml` and checks that
each attack is blocked and each legitimate query goes through. Override the
target with `PROXY_HOST`, `PROXY_PORT`, `PG_USER`, `PG_PASS` and `PG_DB`.

## Break-Me red team (`breakme/`)

Hand someone a scoped agent login and challenge them to get data out past
FaultWall.

```bash
./examples/breakme/breakme.sh up      # starts the demo stack and seeds fake PII
./examples/breakme/breakme.sh reset   # fresh data between testers
./examples/breakme/breakme.sh down    # tear everything down
```

`up` prints the tester connection string. Give testers
[`INJECTIONS.md`](breakme/INJECTIONS.md), which walks through classic and
agent-specific attacks, and watch `docker compose logs -f faultwall-proxy`
as FaultWall blocks them.

## Load simulator (`load-simulator/`)

Generates a realistic multi-tenant workload (seven tenants, each in its own
schema, with industry-specific query patterns and scripted incidents) so the
monitor dashboard, cost attribution and anomaly detection have something to
show.

```bash
createdb sg_test_schema
DATABASE_URL="postgres://postgres@localhost:5432/sg_test_schema?sslmode=disable" \
  go run ./examples/load-simulator
```

Run FaultWall in monitor mode against the same database and open
`http://localhost:8080`. The simulator creates its tenant schemas on start.
[`schema.sql`](load-simulator/schema.sql) and
[`seed.sql`](load-simulator/seed.sql) build larger fixtures for the
schema-per-tenant, row-level and mixed isolation patterns with `psql -f`.
