# Security Policy

FaultWall sits in the path between AI agents and production databases, so we
treat security reports as our highest priority.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a
security problem.**

Email **shreyas@tryfaultwall.com** with:

- a description of the issue and its impact
- the FaultWall version (`faultwall --version`) and how it was run (proxy or
  monitor mode, flags, relevant policy snippet)
- steps or SQL to reproduce it, ideally a minimal policy plus the query that
  gets through

## What to expect

- We acknowledge reports within **2 business days**.
- We aim to confirm the issue and share a fix timeline within **7 days**.
- We credit reporters in the release notes and the advisory unless you ask us
  not to.
- Please give us a reasonable window to ship a fix before disclosing publicly.
  We will coordinate the disclosure date with you.

## Scope

In scope:

- policy bypasses: SQL that reaches Postgres even though the policy should
  have blocked or held it (parser gaps, protocol tricks, identity spoofing,
  search_path or role games)
- authentication and authorization flaws in the proxy, the management API or
  the dashboard
- leaks of query text, parameter values or secrets beyond what the docs
  describe (telemetry is metadata-only by design)
- problems in `install.sh`, `try.sh` or the release artifacts

Out of scope:

- behaviour that the README's security notes already describe (for example,
  `application_name` identity without an `auth_token`)
- denial of service that needs an already-authorized database login
- issues in third-party dependencies with no FaultWall-specific impact (please
  report those upstream)

## Supported versions

Security fixes land on `main` and ship in the next release. We support the
latest release; please upgrade before reporting if you are on an older one.
