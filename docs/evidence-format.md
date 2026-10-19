# Evidence format (section 6)

An evidence record is valid proof only if it says **what** was checked, **where**, with
**what result**, **when**, and **cannot be silently changed**.

```json
{
  "id": "ev_000123",
  "source": "wazuh_sca",
  "device_id": 7,
  "device_ip": "192.168.56.20",
  "device_name": "linux-bad",
  "check_id": "SP-L-002",
  "title": "SSH password authentication is disabled",
  "standard_ref": "CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0 - 5.2.4 (lab)",
  "scan_run_id": 42,
  "result": "fail",
  "observed_value": "Wazuh SCA result: failed | evaluated: c:sshd -T -> r:^passwordauthentication\\s+no",
  "expected_value": "PasswordAuthentication no",
  "raw_output": "{... full JSON returned by the source ...}",
  "collected_at": "2026-11-20T09:14:03Z",
  "previous_result": "pass",
  "drift": "pass_to_fail",
  "prev_hash": "sha256:5f0c...",
  "content_hash": "sha256:9a41..."
}
```

| Field | Meaning |
|---|---|
| `source` | `network` (our scanner) or `wazuh_sca` |
| `device_*` | where — copied into the record so later device renames do not alter old evidence |
| `check_id`, `title`, `standard_ref` | what, and which standard control it maps to |
| `result` | `pass`, `fail`, `not_applicable`, `error` |
| `observed_value` / `expected_value` | what was seen vs the baseline |
| `raw_output` | the raw tool output for this device/check (nmap host JSON, Wazuh check JSON) |
| `collected_at` | UTC, ISO 8601, second precision |
| `previous_result`, `drift` | result of the previous record of the same device+check; `new`, `unchanged`, `pass_to_fail`, `fail_to_pass`, `changed` |
| `prev_hash` | `content_hash` of the record inserted just before (genesis: `sha256:000…0`) |
| `content_hash` | SHA-256 over the canonical JSON of all fields above (sorted keys, no spaces, `_v` = hash version) |

## Why it cannot be silently changed

1. **API**: there is no update or delete route; `PUT/PATCH/DELETE /api/evidence/{id}` → **405**.
2. **ORM**: SQLAlchemy `before_update` / `before_delete` listeners raise.
3. **Database**: triggers abort every `UPDATE`/`DELETE` (and `TRUNCATE` on PostgreSQL).
4. **Detection**: if someone bypasses all of the above with raw database access, the
   recomputed hash no longer matches (`hash_valid: false`), and because each record
   embeds the previous hash, deleting or re-ordering records breaks the chain:
   `GET /api/evidence/verify` lists the tampered ids and broken links. The export PDF
   prints the chain status and a digest of the exported hashes.

Limitation to state in the thesis: someone with full database **and** application
access could rebuild the entire chain. Mitigations for future work: periodically publish
the head hash (e-mail it, print it in each export, or anchor it with an external
RFC 3161 timestamping authority) so a rebuilt chain no longer matches the published value.

## Tables

| Table | Key columns | Notes |
|---|---|---|
| `users` | id, username, password_hash (bcrypt), role, is_active, token_version | token_version bump revokes JWTs |
| `devices` | id, ip, mac, vendor, hostname, type, os, status, wazuh_agent_id, first_seen, last_seen | |
| `scan_runs` | id, kind, target, status, triggered_by, started_at, finished_at, summary, error | |
| `open_ports` | id, device_id, scan_run_id, port, protocol, service, product, version | |
| `checks` | id, check_id, title, standard_ref, standard_control, severity, source, platform | catalogue |
| `evidence` | see above | insert-only |
| `alerts` | id, evidence_id, channel, status, error, sent_at | |
| `schedules`, `app_settings`, `reports`, `audit_log` | | 7-month features |
