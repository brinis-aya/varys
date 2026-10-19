# Architecture

Two independent sources, one evidence store, one dashboard.

```mermaid
flowchart LR
  subgraph Client network
    D[Devices and servers]
    A[Wazuh agents]
  end
  subgraph SentinelProof - docker compose
    N[Network scanner<br/>nmap / Python fallback] --> E
    W[Wazuh client<br/>SCA API] --> E
    E[Evidence collector<br/>SHA-256 + hash chain<br/>drift detection] --> DB[(SQLite / PostgreSQL<br/>insert-only evidence)]
    S[Scheduler<br/>APScheduler] --> N & W
    E --> AL[Alerts<br/>e-mail / Telegram]
    API[FastAPI backend<br/>JWT, roles] --> DB
    API --> R[AI report<br/>Claude, fallback]
    UI[React dashboard<br/>nginx HTTPS] -->|/api| API
  end
  M[Wazuh manager] -->|REST :55000| W
  A --> M
  N -->|ARP / ICMP / TCP| D
```

## Components

| Component | Code | Role |
|---|---|---|
| Network scanner | `backend/app/services/scanner/` | target validation, nmap discovery (`-sn`, ARP when privileged) and port/service scan (`-sS`/`-sT -sV`), XML parsing, risk rules (F1-F3) |
| Wazuh client | `backend/app/services/wazuh_client.py` | token auth, agents, SCA policies and checks per agent (F4) |
| Check catalogue | `backend/app/data/catalogue.py`, `wazuh/policies/` | 12 network rules + 24 CIS-mapped server checks (F5, F21) |
| Evidence collector | `backend/app/services/evidence.py` | one immutable record per check, hash, chain, drift (F6, F15) |
| Scan runner | `backend/app/services/scan_runner.py` | background jobs, duplicate guard, device inventory, alerts trigger (F13) |
| Scheduler | `backend/app/services/scheduler.py` | interval re-checks without overlap (F14) |
| Alerts | `backend/app/services/alerts.py` | grouped pass→fail notifications (F16) |
| AI report | `backend/app/services/ai_report.py` | sanitised input → Claude → Markdown, deterministic fallback (F17) |
| Export | `backend/app/services/export.py` | CSV and PDF with integrity summary (F8) |
| API | `backend/app/routers/` | REST endpoints, role checks on the backend (F7-F13, F18, F19) |
| Frontend | `frontend/src/` | React + Vite, served by nginx over HTTPS (F7, F9, F10, F20) |

## Request flow: "click scan, see devices and checks, open an evidence record"

1. `POST /api/scans/network {target}` — validated (IPv4, private, size), a `scan_runs` row is
   created (`queued`), the job is submitted to a 2-thread pool, **202** returned immediately.
2. The job runs discovery + port scan, upserts `devices`, writes `open_ports`, evaluates
   the rules per device and passes all results to the evidence collector in one batch.
3. The collector, under a lock, reads the last hash, then for each result: looks up the
   previous result of the same (device, check), classifies drift, computes the SHA-256
   over the record fields and inserts. Commit.
4. Pass→fail records are sent as one grouped alert. The run is marked `finished` with a summary.
5. The dashboard polls `GET /api/summary`; the user opens `/evidence/ev_000123`, which
   returns the record with `hash_valid` recomputed on the fly.

## Deployment

`docker-compose.yml`: `backend` (FastAPI, non-root, only `NET_RAW`/`NET_ADMIN`, no
published port), `frontend` (nginx, HTTPS 8443 with an auto-generated self-signed
certificate, proxies `/api`). Optional profiles: `postgres`, `demo` (mock Wazuh + demo
targets). `docker-compose.lan.yml` switches the backend to host networking on Linux for
real ARP discovery. Wazuh itself is deployed separately (heavy, see `wazuh/README.md`).
