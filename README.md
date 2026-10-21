# SentinelProof

**Self-hosted security monitoring for small organisations.** SentinelProof scans the
network, checks each server against a CIS-based baseline through Wazuh, stores
**timestamped, tamper-evident proof** of every check, and shows everything in one dashboard
— ready for the auditor.

> Like a building inspector who walks the whole site on a schedule, writes a signed and
> dated report for every door he checks, and puts all reports in one folder for the auditor.

## ⚠ Legal and ethical use

**Scan only networks you own or are explicitly authorised in writing to scan.** Port
scanning networks without permission may be illegal in your country. SentinelProof
refuses public (non RFC 1918) ranges unless `SCAN_ALLOW_PUBLIC=true` is set, and limits
each scan to 1024 addresses by default. The project is developed and demonstrated only in
an isolated lab (see `lab/`). The `lab/linux-bad.sh` script weakens a machine on purpose:
use it only on an isolated lab VM.

## Features

| | MVP (4 months) | Extension (7 months) |
|---|---|---|
| Network | device discovery (ARP/ICMP via nmap), ports and services, risk rules (Telnet, RDP, SMB, databases, unexpected SSH…) | live network map, new-port drift |
| Servers | Wazuh SCA results: 13 Linux + 11 Windows CIS-mapped checks (custom policies included) | more checks: `WAZUH_IMPORT_ALL=true` imports every CIS check |
| Evidence | one insert-only record per check: what, where, result, when, raw output, SHA-256, hash chain | integrity verification, CSV/PDF export for the auditor |
| Dashboard | overview, devices, device pages, evidence browser with filters | AI-written report (Claude) with offline fallback |
| Operations | manual scans in the background, first-run admin, login/JWT | scheduled re-checks, drift detection, e-mail/Telegram alerts, admin/viewer roles, user management, audit log |
| Install | one `docker compose up` | PostgreSQL option, HTTPS by default |

## Quick start

Requirements: Docker with Compose v2 (Docker Desktop on Windows/macOS, Docker Engine on Linux).

```bash
git clone <this repo> sentinelproof && cd sentinelproof
docker compose up -d --build
```

Open **https://localhost:8443** (accept the self-signed certificate), create the admin
account, enter your network range (e.g. `192.168.1.0/24`) and the first scan starts.

### Try it without a lab (demo profile)

```bash
docker compose --profile demo up -d --build
```

This adds two demo machines on the isolated network `10.66.0.0/24` (one clean, one with
Telnet/FTP/MySQL open) and a **mock** Wazuh API with three agents. Scan `10.66.0.0/24`, then
in Settings → Wazuh API set URL `http://mock-wazuh:55000`, user `wazuh`, password `wazuh`,
untick *Verify TLS*, and click **Pull Wazuh checks**.

To test e-mail alerts, the demo profile also starts a Mailpit test inbox: in Settings → Alerts
use SMTP host `mailpit`, port `1025`, STARTTLS off, any sender/recipient, then read the mails at
http://localhost:8025.

### Real Wazuh lab in Docker (no VMs needed)

`bash lab/docker-lab/start.sh` starts the official Wazuh manager and two real Ubuntu agents
(hardened and weakened) on the lab network; see [`lab/docker-lab/README.md`](lab/docker-lab/README.md)
and the recorded results in [`docs/lab-results.md`](docs/lab-results.md).

### Real ARP discovery on a Linux host

Docker's bridge network hides MAC addresses and blocks ARP. On Linux run the backend on
the host network:

```bash
docker compose -f docker-compose.yml -f docker-compose.lan.yml up -d --build
```

### Free local AI for reports (optional)

```bash
docker compose --profile ai up -d
docker compose exec ollama ollama pull qwen2.5:3b
```
Then set `OLLAMA_URL=http://ollama:11434` in `.env` and run `docker compose up -d`. Reports are
written by a small model running on this machine (about 2 minutes on a laptop CPU): free, offline,
and no report data leaves the network. Order of use: Claude (if configured) → local model → built-in summary.
A small model can make small wording mistakes; `qwen2.5:7b` writes better but is slower.

### Connect Wazuh

Deploy Wazuh and the SentinelProof SCA policies as described in [`wazuh/README.md`](wazuh/README.md),
then fill in Settings → Wazuh API.

## Configuration

Everything is optional; copy `.env.example` to `.env` to change defaults. Main settings:

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | generated into the data volume | JWT signing key (≥ 32 chars) |
| `JWT_EXPIRE_MINUTES` | 60 | token lifetime |
| `DATABASE_URL` | SQLite in the volume | e.g. `postgresql+psycopg://user:pw@postgres:5432/sentinelproof` with `--profile postgres` |
| `SCAN_PORTS` | 26 common ports | TCP ports scanned |
| `SCAN_ALLOW_PUBLIC` / `SCAN_MAX_HOSTS` | false / 1024 | scanning guard rails |
| `SSH_ALLOWED_HOSTS` | empty | hosts where SSH is expected |
| `WAZUH_URL`, `WAZUH_USER`, `WAZUH_PASSWORD` | empty | also editable in the UI |
| `ANTHROPIC_API_KEY`, `AI_MODEL` | empty, `claude-opus-5-5` | AI report with Claude (needs API credits) |
| `OLLAMA_URL`, `OLLAMA_MODEL` | empty, `qwen2.5:3b` | **free local AI** for reports (`--profile ai`); used when Claude is not set or fails. Without either, a deterministic summary is used |
| `SMTP_*`, `TELEGRAM_*` | empty | alert defaults, also editable in the UI |
| `HTTPS_PORT`, `SERVER_NAME` | 8443, localhost | frontend |

To use your own TLS certificate, put `server.crt` and `server.key` into the `sp-certs` volume.

## Using it

- **Dashboard** – counts, pass/fail donut, most urgent failures (one click to the evidence), recent drift.
- **Devices** – inventory; each device page lists its open ports, every check with its last 30 results, and history.
- **Evidence** – filter by date / device / result / source / change, open a record (hash verified on the fly), **Verify integrity** of the whole chain, **Export CSV/PDF** (Scenario 2: monthly audit prep).
- **Scans** – start a network scan or a Wazuh collection; they run in the background.
- **Network map** – live map by subnet, coloured by exposure or failed checks.
- **Reports** – AI-written summary for a period; the exact data sent is shown with the report.
- **Settings** (admin) – Wazuh connection, alerts, schedules, audit log. **Users** (admin) – add viewers/admins.

API documentation: **https://localhost:8443/docs** · details in [`docs/api.md`](docs/api.md).

## Development

Backend (Python 3.12+):

```bash
cd backend
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload                     # http://localhost:8000/docs
pytest -q
```

nmap is optional in development: without it a slower Python TCP-connect scanner is used.

Frontend (Node 20+):

```bash
cd frontend
npm install
npm run dev                                       # http://localhost:5173, proxies /api to :8000
```

Mock Wazuh for development: `pip install fastapi uvicorn && uvicorn app:app --port 55000 --app-dir lab/mock-wazuh`.

> Tip for OneDrive/Dropbox folders: keep `.venv` and `node_modules` outside the synced folder;
> sync clients lock files during installs.

## Repository layout

```
sentinelproof/
  backend/      FastAPI app, scanner, Wazuh client, evidence, tests, Alembic migrations
  frontend/     React app (Vite) + nginx HTTPS config
  wazuh/        SentinelProof SCA policies, agent.conf, Wazuh deployment guide
  lab/          VirtualBox lab guide, agent install scripts, good/bad VM scripts, demo targets, mock Wazuh
  docs/         architecture, evidence format, API, check catalogue, security checklist, testing, demo script
  docker-compose.yml, docker-compose.lan.yml, .env.example
```

## Documentation

- [Architecture](docs/architecture.md) · [Evidence format and data model](docs/evidence-format.md)
- [API](docs/api.md) · [Check catalogue](docs/check-catalogue.md)
- [Security checklist (section 11)](docs/security-checklist.md) · [Testing (section 12)](docs/testing.md)
- [Partner setup guide](docs/partner-setup.md) · [Defense Q&A](docs/defense-qa.md) · [Glossary](docs/glossary.md) · [Thesis kit](docs/thesis-kit.md) · [Screenshots](docs/screenshots/)
- [Lab and scenarios](lab/README.md) · [Docker lab](lab/docker-lab/README.md) · [Lab results](docs/lab-results.md) · [Wazuh](wazuh/README.md) · [Demo script](docs/demo-script.md)

## Team workflow

One branch per task (`feature/f6-evidence-collector`), small commits, every merge to
`main` through a pull request reviewed by the partner. API changes are agreed in
`docs/api.md` first. CI (`.github/workflows/ci.yml`) runs the backend tests, the frontend
build, `pip-audit` and `npm audit`.

## License

To be decided by the authors (Goumidi M. Islam, Brinis Aya).
