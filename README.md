# CYBERWATCH SOC v3.0 — Node.js edition

> **Course:** Security Architecture — SOC Operations  
> **Tagline:** *See Threats. Understand Risks. Stay Protected.*  
> **Stack:** Node.js 18+ · Express 4 · Nunjucks · SQLite (better-sqlite3) · Leaflet · ApexCharts · Fernet

A 1:1 port of the Flask CyberWatch SOC: same design (identical CSS/HTML/JS assets), same pages, same API
routes, same detection engine, same database schema.

## Run it (Windows / macOS / Linux)

```bash
npm ci
copy .env.development.example .env   # Windows; on macOS/Linux: cp .env.development.example .env
npm start
```

The development example configures local demo mode and binds to localhost. By default, local development starts in demo mode. Open **http://127.0.0.1:5000** and use these demo-only credentials:

| Role    | Username  | Password      |
|---------|-----------|---------------|
| Admin   | `admin`   | `Admin@123`   |
| Analyst | `analyst` | `Analyst@123` |

For production, copy `.env.example` to `.env` and replace all placeholder secrets/passwords before starting.

Tests (20 end-to-end checks): `npm test`

## Features (all ported)

Login/logout with CSRF + lockout after N failures · admin/analyst roles · dashboard (security score, KPIs,
live Leaflet map, anomaly + radar charts, mitigation playbook, alert stream, simulate threat) · live events
with search · alert triage (block IP, investigate, done, assign) · threat analysis / IP lookup · sliding-window
detection engine with DREAD scoring · SOAR policies · user management · file manager (audit-logged) ·
reports (date filter, CSV, Fernet-encrypted export) · settings (rule thresholds, audit log, purge) ·
real-time WAF (SQLi / traversal / XSS → 403 + event + alert) · AI Copilot sidebar.

## Layout

```
server.js            entry point
src/app.js           Express app, sessions, templates, error handlers
src/routes/pages.js  HTML pages + login/logout/profile/settings/investigation
src/routes/api.js    /api/* JSON endpoints
src/detection.js     detection engine + DREAD + simulator
src/waf.js           WAF middleware
src/ingest.js        event validation/ingestion
src/reports.js       report stats + CSV
src/security.js      password hashing, CSRF, Fernet
src/db.js            SQLite schema + helpers
src/seed.js          users, policies, rules, demo data
views/               Nunjucks templates (Jinja-compatible)
public/              CSS / JS / vendor (served at /static)
decrypt.js           decrypt exported .enc reports
```

## Using your existing Flask data

The schema, password hashes (Werkzeug scrypt) and Fernet key format are compatible. Copy your old
`database/cyberwatch.db` and `instance/secret.key` into this project (or set `DATABASE_PATH`) and everything
works, including logging in with the old passwords. Old `.enc` reports can be decrypted with either
`python decrypt.py` or `node decrypt.js report.enc`.

## Production notes

Set a strong `SECRET_KEY`, `NODE_DEBUG_MODE=false`, serve over HTTPS with `SESSION_COOKIE_SECURE=true` and
`TRUST_PROXY=1` behind nginx. Protect `instance/secret.key`.

## Fixes versus the Flask original

* `dashboard.js` had a missing `}` in `ring()` — a syntax error that stopped the whole dashboard script.
* `dashboard.js` crashed on a non-existent `#ep` element before drawing charts.
* File manager: list container id mismatch (`files-tb` vs `files-list`) and upload `fetch` had no POST method.
* Settings → *Update Rules* never submitted `rule_id`, so changes were silently ignored.
* Brute-force rule passed an invalid `title=` argument to `Alert(...)` (would raise).
* Assign-alert endpoint called `.username` on a string.
* Investigation page's history stayed on "Loading…"; it now lists real notes/status changes.
* Output escaping added in tables (stored-XSS via event text), `X-Forwarded-For` validated before use,
  URL-encoded WAF evasion (`%2e%2e%2f`) caught, `?next=` open-redirect tightened, CSV formula injection neutralised.

Educational prototype: GeoIP is deterministic/offline, no real firewall rules are created, the Copilot is
rule-based, and simulated data is used for demonstration.

## Security hardening notes

- Development defaults bind to `127.0.0.1`; do not expose the development server directly to the internet.
- For production, set `NODE_ENV=production`, a unique random `SECRET_KEY` (32+ characters), `ADMIN_USERNAME`, and a strong `ADMIN_PASSWORD`; configure HTTPS and `SESSION_COOKIE_SECURE=true`.
- Keep `DEMO_MODE=false` and `SEED_DEMO_DATA=false` in production. Demo credentials are only created in demo mode.
- Configure `TRUST_PROXY` only when requests arrive through a reverse proxy you control. Never trust arbitrary client-supplied forwarding headers.
- Login throttling and API throttling use in-memory counters. For multiple workers/instances, use a shared store such as Redis before production deployment.
- The WAF is an additional detection layer, not a substitute for parameterized SQL, context-aware output encoding, authorization checks, secure deployment, or independent penetration testing.
- The Content Security Policy is transitional because the current UI uses inline scripts and handlers. A stricter nonce-based policy requires migrating those handlers into external scripts.
- This project is not certified or guaranteed attack-proof. Perform authorized security testing and review before handling real user data.

See [SECURITY_HARDENING.md](SECURITY_HARDENING.md) for the hardening changes, limitations, and production checklist.
