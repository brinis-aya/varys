# Thesis kit (section 14)

Raw material for each chapter: facts, numbers, figures and where to find them. It is
deliberately **not** written as thesis prose: the thesis must be written by the authors,
following the faculty's template and rules. Ask your supervisor what use of AI tools must
be declared.

## 1. Introduction (month 1, finalize at the end)
- **Problem:** small organisations must prove their security to auditors or insurers, but
  have no security team; today the proof is screenshots taken by hand, easy to fake and lost.
- **Objectives:** the 3 product goals of section 1 (one tool for network + servers; automatic
  trustworthy timestamped evidence; self-hosted, the client installs it alone).
- **Scope:** MVP vs 7-month extension (section 1 table). All F1–F22 delivered.
- **Thesis structure:** list of the chapters below.

## 2. State of the art (months 1–2)
Compare on: deployment (cloud/self-hosted), network discovery, server configuration checks,
evidence integrity, audit export, price, target size.

| Tool | What it is | Gap SentinelProof fills |
|---|---|---|
| Wazuh | open-source SIEM/XDR with SCA | no network discovery view, no tamper-evident evidence or auditor export |
| Zabbix | infrastructure monitoring | availability, not security compliance |
| Security Onion | network security monitoring distribution | heavy, for analysts, not for audit proof |
| SolarWinds | commercial monitoring suite | expensive, not compliance evidence |
| Vanta / Drata | cloud compliance automation | SaaS, costly, needs access to client systems, aimed at SaaS companies |
Verify each tool's current features from its official documentation and cite it (Zotero).

## 3. Analysis and design (month 2)
- Requirements: sections 2–4 of the cahier des charges (users, scenarios, F1–F22, NFRs).
- Architecture figure: `docs/architecture.md` (Mermaid diagram, redraw in draw.io).
- Data model: `docs/evidence-format.md` (tables, relations, evidence JSON).
- Evidence integrity design: hash per record + hash chain + 4 layers of immutability.
- API: `docs/api.md` (endpoints, roles, status codes).
- Use-case figures: first install, monthly audit export, drift with alert (section 2 scenarios).

## 4. Implementation (months 3–4)
| Part | Key facts | Code to quote (short excerpts) |
|---|---|---|
| Scanner | nmap discovery (ARP when privileged) + SYN/connect scan + service versions; Python fallback; target validation; NAT phantom filter | `backend/app/services/scanner/` |
| Risk rules | 12 network rules mapped to CIS Controls v8 | `backend/app/data/catalogue.py` |
| Wazuh integration | token auth, agents, SCA policies/checks; 13 Linux + 11 Windows custom checks | `wazuh_client.py`, `wazuh/policies/` |
| Evidence collector | canonical JSON → SHA-256, prev_hash chain, drift classification | `services/evidence.py` |
| Backend | FastAPI, SQLAlchemy, Alembic, JWT, roles, background jobs, APScheduler | `backend/app/` |
| Frontend | React + Vite, 13 screens, posture gauge, evidence chain, hash fingerprints, radar map | `frontend/src/` |
| Alerts & AI | grouped pass→fail alerts (e-mail, Telegram); Claude summary with privacy filter and fallback | `services/alerts.py`, `services/ai_report.py` |
| Deployment | Docker Compose, HTTPS nginx, least-privilege backend, demo and lab profiles | `docker-compose.yml` |
Screenshots for this chapter: `docs/screenshots/`.

## 5. Security of the solution (month 4)
- Go through `docs/security-checklist.md`: each of the section 11 points, how it is applied,
  and the test that proves it.
- Dependency audit results (2026-10-20): Python `pip-audit`: no known vulnerabilities;
  npm audit: 2 moderate advisories in react-router 6 → upgraded to 7.18.4 → 0.
- The three common mistakes paragraph (in the checklist).

## 6. Tests and results (month 4)
- Automated: 74 tests (unit, API, integration with mock Wazuh, policy consistency), passing on
  SQLite and PostgreSQL 16 (`docs/testing.md`).
- Lab: real Wazuh 4.14.9 + 2 Ubuntu agents; policy result table and the 7 scenarios with
  outcomes (`docs/lab-results.md`).
- Bugs found by the lab and fixed (good material for "results"): two Wazuh OS_Regex rules,
  agents not marked offline, telnetd not registered in inetd, NAT phantom hosts, lab
  subnet clash found by a fresh-install test.
- Limits: auditd cannot run in containers; Windows checks validated on the mock only.

## 7. Business model (month 2, update at the end)
Options to discuss and justify (prices are for you to research and decide):
| Model | Content |
|---|---|
| Free / open core | self-hosted scanner, Wazuh checks, evidence, dashboard |
| Subscription | alerts, AI reports, report templates, updates of check catalogue, support |
| One-time licence | for MSPs (IT service providers) managing several small clients |
| Services | installation, audit preparation, training |
Target clients: SMEs, schools, clinics, accounting/law firms that face audits or cyber-insurance questionnaires.

## 8. Conclusion and perspectives (last week)
- Achieved: all F1–F22, validated on a real Wazuh lab, 74 tests.
- Left / future work: Windows agent on real Windows, external anchoring of the hash chain,
  more CIS checks, multi-site, SSO, auditor report template.

## Figures checklist
- [ ] Architecture diagram (from `docs/architecture.md`)
- [ ] Data model diagram (from `docs/evidence-format.md`)
- [ ] Lab diagram (from `lab/docker-lab/README.md` table)
- [ ] Screenshots: setup, login, dashboard, devices, device page, evidence log, evidence certificate, network radar, scans, reports, settings (`docs/screenshots/`)
- [ ] Hash chain illustration (dashboard chain ribbon screenshot)
- [ ] Scenario screenshots (pass → fail, new port, fix applied)
