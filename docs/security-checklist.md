# Securing our own app (section 11)

Review before every milestone. "Where" points to the code or configuration that implements it.

| ✓ | Requirement | How it is applied | Where |
|---|---|---|---|
| [x] | Passwords stored only as bcrypt hashes, never in plain text or logs | bcrypt cost 12, per-hash salt; passwords never logged; 72-byte limit validated | `app/security.py`, `app/schemas.py` |
| [x] | First-run admin screen works only while no user exists | count check under a lock; second call → 409 | `app/routers/auth.py` · test `test_first_run_setup_only_once` |
| [x] | Every route except setup status, setup admin and login requires a token | `get_current_user` dependency on every router | `app/deps.py` · test `test_routes_require_token` |
| [x] | Role checks on the backend for every sensitive action | `require_admin` on scans, users, settings, schedules, reports; UI hides buttons for display only | `app/deps.py` · test `test_viewer_cannot_do_admin_actions` |
| [x] | Tokens expire; secret key from the environment | JWT `exp` = 60 min; `SECRET_KEY` env or generated into the data volume (0600), never in code; token version bump revokes on logout / password / role change | `app/config.py`, `app/security.py` |
| [x] | No secrets, keys or .env committed | `.gitignore` covers `.env`, `*.key`, `*.pem`; `.env.example` has empty values | `.gitignore` — also run `git log -p | grep -i secret` before each milestone |
| [x] | Database access through the ORM only (no SQL injection) | SQLAlchemy queries with bound parameters; no string-built SQL | `app/` |
| [x] | All input validated with Pydantic | usernames regex, password rules, CIDR, ports, enums for filters, length limits | `app/schemas.py`, query `Literal`s |
| [x] | nmap never receives joined raw user text | target parsed with `ipaddress`, private-only, size-limited; args passed as a list, each IP re-validated; no shell | `app/services/scanner/targets.py`, `nmap_runner.py` · test `test_parse_target_rejects` |
| [x] | Evidence cannot be updated or deleted through the API | no routes + explicit 405; ORM listeners; DB triggers; hash chain detects bypass | `routers/evidence.py`, `models.py`, migration 0001 · tests `test_evidence_cannot_be_modified`, `test_tampering_is_detected` |
| [x] | HTTPS for the demo | nginx TLS 1.2/1.3, self-signed cert generated on first start, HTTP → HTTPS redirect, HSTS | `frontend/nginx/` |
| [x] | CORS limited to our own frontend | `CORS_ORIGINS` (default `https://localhost:8443`); same origin through nginx anyway | `app/main.py` |
| [x] | Login attempts limited | 5 failures per (IP, username) per 15 min → 429 + `Retry-After`; constant-time path for unknown users | `app/security.py` · test `test_login_throttled_after_failures` |
| [x] | Dependencies checked | `pip-audit` and `npm audit` in CI; weekly Dependabot update pull requests | `.github/workflows/ci.yml`, `.github/dependabot.yml` |
| [x] | Containers without unnecessary privileges | backend runs as uid 10001, `cap_drop: ALL` + only `NET_RAW`/`NET_ADMIN` (file caps on nmap only); API port not published | `backend/Dockerfile`, `docker-compose.yml` |
| [x] | Error messages do not reveal internals | global handler returns "Internal server error", details only in server logs; scan errors store the message, not the trace | `app/main.py` · test `test_errors_do_not_leak_internals` |
| [x] | README states scanning only on authorised networks | "Legal and ethical use" section + UI notices + private-range guard | `README.md` |
| [x] | Security headers | CSP, X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy | `frontend/nginx/default.conf.template`, `app/main.py` |
| [x] | Secrets never returned by the API | settings API reports secrets as set/unset only; Telegram errors never echo the bot token URL | `services/settings_store.py`, `services/alerts.py` |
| [x] | AI privacy | only check titles, results, severities, device names sent; no IPs, raw output or secrets; payload stored for audit | `services/ai_report.py` · test `test_ai_report_fallback_without_key` |
| [x] | Audit trail of user actions | logins (incl. failures), user management, scans, settings, exports | `app/audit.py`, `GET /api/audit-log` |
| [x] | CSV export formula injection | cells starting with `= + - @` are prefixed with `'` | `services/export.py` |

## Three common mistakes and how we avoid them (thesis security chapter)

1. **Hiding buttons only in the frontend.** The React app hides admin buttons for
   viewers, but every admin route is protected by `require_admin` on the server; a viewer
   calling `POST /api/scans/network` directly gets **403** (automated test).
2. **Tokens in URLs.** Tokens travel only in the `Authorization` header and are kept in
   `sessionStorage` (cleared when the tab closes); exports are downloaded with `fetch` +
   header, never `?token=` links that would end up in logs and browser history.
3. **Weak or committed secrets.** The JWT key is either provided through the environment
   or generated randomly (64 bytes) on first start and stored only in the data volume;
   `.env` is git-ignored and the API never returns stored secrets.
