# Cyber Watch — Security hardening report

## What changed in this hardening pass

### Authentication and sessions
- Added per-IP login throttling (10 attempts per 15-minute window).
- Added a dummy password-hash check for unknown usernames to reduce username-enumeration timing differences.
- Limited username and password input lengths and constrained usernames to a safe character set.
- Changed account lockout from indefinite to a configurable temporary lockout (15 minutes by default).
- Added session-version checks. Password changes and administrator unlocks invalidate older signed sessions.
- Changed logout to a CSRF-protected POST action instead of a state-changing GET link.
- Kept CSRF checks on authenticated POST routes.

### Request and browser protections
- Added API throttling (240 requests per minute per client IP).
- WAF now inspects parsed URL-encoded and JSON request-body strings as well as URL paths and query strings.
- WAF event descriptions no longer store the matched payload itself, reducing the chance of logging secrets or hostile markup.
- Forwarded client-IP headers are only trusted through Express's explicitly configured `TRUST_PROXY` setting. Invalid IP values fall back to the socket address.
- Added browser security headers: CSP, frame denial, MIME sniffing protection, referrer policy, permissions policy, cross-origin policies, and download hardening.
- Authenticated pages receive `Cache-Control: no-store, private`.
- Reduced JSON and form body limits to 256 KB.

### Application and deployment defaults
- Development binds to localhost by default.
- Production requires a unique `SECRET_KEY` of at least 32 characters.
- Production forces secure session cookies and disables debug mode.
- Production refuses demo mode/demo data and requires a strong first administrator password when creating a new administrator.
- Known untouched demo accounts are removed during production bootstrap; a default password on the selected administrator prevents startup until it is changed.
- Sensitive server-side file paths and raw event payloads are no longer included in normal API serialization.
- Analyst assignment uses a minimal `/api/analysts` endpoint; the full user-management API is admin-only.
- Reduced allowed upload types by removing script and batch-file extensions.

## Important limitations — not a 10/10 certification

- The WAF uses signatures and is not a complete web application firewall. It can miss unknown or obfuscated attacks and can produce false positives.
- SQL injection resistance primarily comes from parameterized database queries, not WAF signatures.
- The current frontend still has inline scripts and event handlers, so the CSP retains `unsafe-inline` for compatibility. A strict nonce-based CSP requires a frontend refactor.
- Login/API throttling is in-memory and suitable only for a single Node process. Multiple workers or servers need a shared store such as Redis.
- `TRUST_PROXY` must only identify infrastructure you control. A reverse proxy should overwrite, not append untrusted, forwarding headers.
- HTTPS termination, operating-system patching, database/file permissions, backups, secrets management, monitoring, and real firewall enforcement must be configured outside this Node application.
- The IP block list currently records application-level blocks; it does not itself install firewall rules on the host or network.
- Dependency vulnerability scanning (`npm audit`) and the full integration test suite could not be completed in this environment because package installation did not finish. Run both before deployment.
- No code review alone can guarantee that an application is unhackable. Arrange an independent authorized penetration test before using real data or exposing it publicly.

## Local development

```bash
copy .env.development.example .env   # Windows; on macOS/Linux: cp .env.development.example .env
npm ci
npm test
npm start
```

Development defaults enable demo data and bind to `127.0.0.1:5000`. Demo accounts are for local demonstrations only:

- `admin` / `Admin@123`
- `analyst` / `Analyst@123`

Do not expose demo mode to a public or untrusted network.

## Production deployment checklist

1. Copy `.env.example` to `.env` and replace every placeholder.
2. Set `NODE_ENV=production`, `DEMO_MODE=false`, and `SEED_DEMO_DATA=false`.
3. Set a unique random `SECRET_KEY` (at least 32 characters) and a unique `ADMIN_PASSWORD` (at least 14 characters).
4. Keep `SESSION_COOKIE_SECURE=true`; serve the site only through HTTPS.
5. Keep `HOST=127.0.0.1` behind a reverse proxy unless there is a specific network design requiring another bind address.
6. Set `TRUST_PROXY` only to the exact trusted proxy topology; otherwise leave it unset.
7. Run `npm ci`, `npm test`, and `npm audit`; remediate all high/critical dependency findings.
8. Restrict filesystem permissions for `.env`, `database/`, `instance/`, and `uploads/`; back up the database and test restoration.
9. Verify authorization, CSRF, rate limits, uploads, XSS output encoding, and SQL injection resistance in a separate test environment.
10. Obtain an independent security review before public deployment.

### Additional audit correction
- The login page previously displayed the built-in demo usernames and passwords even when the application was running with production settings. Those credential strings have been removed from the page. A non-secret local-demo warning is shown only when `demo_mode` is enabled. Production login pages no longer advertise demo credentials.
- `.gitignore` now excludes the complete runtime database, instance-state, and upload directories (while preserving their `.gitkeep` placeholders), as well as common SQLite database and sidecar-file extensions.
