# Testing strategy (section 12)

| Level | What | How to run | Status |
|---|---|---|---|
| Unit | port risk classification, target validation, nmap XML parsing, hash function, drift (all combinations), bcrypt, Wazuh parsing | `cd backend && pytest tests/test_units.py` | automated |
| API | 401 without token, setup refused after first admin, login throttling, logout revocation, viewer 403, evidence 405, DB triggers, tamper detection, scans, export, AI fallback, schedules, audit log | `pytest tests/test_api.py` | automated |
| Integration | real Wazuh client + collector against the mock Wazuh API, drift scenario 3 | `pytest tests/test_integration_mock_wazuh.py` | automated |
| Consistency | Wazuh YAML policies ↔ catalogue ids | `pytest tests/test_policies.py` | automated |
| Load | /24 scan with 40 hosts, dashboard during scan, 20 concurrent users | throwaway stack | done 2026-10-20, see `docs/lab-results.md` §4 |
| Integration (lab) | real Wazuh 4.14.9 + real agents: policy results and all scenarios | `bash lab/docker-lab/start.sh`, then the scenario table | done 2026-10-19, see `docs/lab-results.md` |
| Frontend | main flows by hand | checklist below | manual |
| Scenario | the 7 lab scenarios | `lab/README.md` | manual + screenshots |
| Security review | section 11 | `docs/security-checklist.md` | signed off by both |

Run everything: `cd backend && pytest -q` (72 tests). PostgreSQL: start
`docker compose --profile postgres up -d postgres`, then
`TEST_DATABASE_URL=postgresql+psycopg://... pytest -q`.

## Manual frontend checklist

- [ ] Fresh install shows "Create your admin account"; after creation the screen is gone (refresh `/setup` → login)
- [ ] Wrong password shows an error; 6th wrong attempt shows "Too many failed attempts"
- [ ] Dashboard shows counts, donut, most urgent failed checks (failed check reachable in ≤ 3 clicks: Dashboard → click failure)
- [ ] Start a scan: returns immediately, Scans page shows *running* then *finished*
- [ ] Devices: search, filter offline, "only with failed checks"; device page tabs (checks / ports / history)
- [ ] Evidence: filter by date, device, result; open one record; hash shown as verified; Verify integrity
- [ ] Export CSV and PDF for the last 30 days; open them
- [ ] Empty state on every page with a fresh database
- [ ] Stop the backend (`docker compose stop backend`): pages show "Cannot reach the SentinelProof server"
- [ ] Viewer account: no scan buttons, no Users/Settings menu; direct `/settings` URL redirects
- [ ] Layout readable at 1024 px width and on a tablet

## Definition of done

It works end to end · at least one automated test where practical · in Git and reviewed by
the partner through a pull request · documented in the README/docs if a user needs it ·
all earlier tests still pass.
