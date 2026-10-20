# Glossary (section 16)

| Term | Plain meaning | Where it appears in SentinelProof |
|---|---|---|
| Baseline | The known-good set of settings a machine is compared to | the SentinelProof SCA policies (`wazuh/policies/`) |
| CIS Benchmark | A published checklist of secure settings for an operating system or software | each check maps to a CIS control (Check catalogue page) |
| SCA | Wazuh's Security Configuration Assessment: checks a machine against a baseline and returns pass or fail | source `wazuh_sca` of evidence |
| Agent | A small program on a machine that reports to the Wazuh manager | devices marked "Wazuh" |
| Evidence | A saved, timestamped record of what was checked, where, and the result | Evidence log, certificates |
| Audit | A review by a manager or outside body that asks for proof that controls are in place | CSV/PDF export |
| Drift | A setting that was safe and later changes to unsafe | "Pass → Fail" badges, alerts |
| Compliance | Following a rule or standard and being able to show it | the whole product |
| Hash (SHA-256) | A fixed-length fingerprint of data; any change gives a different fingerprint | `content_hash`, hash fingerprint pictures |
| Hash chain | Each record stores the hash of the record before it, so changing one breaks all later ones | `prev_hash`, "Chain intact" seal |
| bcrypt | A slow, salted password hashing method | user passwords |
| JWT | A signed token the client sends to prove it is logged in | login, expires after 1 hour |
| ORM | A tool that lets Python code use database tables as objects (SQLAlchemy) | backend models |
| Migration | A versioned change to the database structure | Alembic, `backend/alembic/` |
| CIDR | Notation for network ranges, such as 192.168.1.0/24 | scan target |
| ARP | Protocol that finds the MAC address of an IP on the local network | device discovery |
| Port | A numbered door on a machine where a service listens | open ports, network rules |
| Self-hosted | Runs on the client's own equipment, not on our servers | Docker install |
| MVP | Minimum viable product: the smallest version that delivers the core promise | the 4-month scope |
| Posture score | Share of passing checks weighted by severity, graded A–F | dashboard gauge |
| NAT phantom | An address that seems alive only because a gateway answers for it | filtered during discovery |
| Least privilege | Give users and services only the rights they need | backend container capabilities |
