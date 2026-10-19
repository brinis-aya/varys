import { Link, useParams } from "react-router-dom";
import { DriftBadge, ErrorBox, Loading, SeverityBadge, StatusBadge } from "../components/ui";
import { useApi } from "../hooks";

function prettyRaw(raw) {
  if (!raw) return "—";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export default function EvidenceDetail() {
  const { id } = useParams();
  const { data: e, error, loading, reload } = useApi(`/api/evidence/${id}`, { deps: [id] });
  if (loading && !e) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="small"><Link to="/evidence">← Evidence log</Link></div>
          <h1 className="row">{e.id} <StatusBadge result={e.result} /> <DriftBadge drift={e.drift} /></h1>
          <div className="muted">{e.title}</div>
        </div>
        <div className={`alert ${e.hash_valid ? "ok" : "error"}`}>
          {e.hash_valid ? "✔ Hash verified: this record has not been modified." : "✖ Hash mismatch: this record was modified after it was saved."}
        </div>
      </div>

      <div className="grid two">
        <div className="card">
          <h2>What was checked</h2>
          <dl className="kv">
            <dt>Check</dt><dd><strong>{e.check_id}</strong> — {e.title}</dd>
            <dt>Standard</dt><dd>{e.standard_ref || "—"}</dd>
            <dt>Severity</dt><dd><SeverityBadge severity={e.severity} /></dd>
            <dt>Source</dt><dd>{e.source === "network" ? "SentinelProof network scanner" : "Wazuh Security Configuration Assessment"}</dd>
            <dt>Where</dt><dd><Link to={`/devices/${e.device_id}`}>{e.device_name}</Link> <span className="mono">({e.device_ip})</span></dd>
            <dt>When (UTC)</dt><dd className="mono">{e.collected_at}</dd>
            <dt>Scan run</dt><dd>#{e.scan_run_id}</dd>
          </dl>
        </div>
        <div className="card">
          <h2>Result</h2>
          <dl className="kv">
            <dt>Result</dt><dd><StatusBadge result={e.result} /></dd>
            <dt>Expected</dt><dd className="mono">{e.expected_value || "—"}</dd>
            <dt>Observed</dt><dd className="mono">{e.observed_value || "—"}</dd>
            <dt>Previous result</dt><dd>{e.previous_result ? <StatusBadge result={e.previous_result} /> : "first check"}</dd>
            {e.rationale && (<><dt>Why it matters</dt><dd>{e.rationale}</dd></>)}
            {e.remediation && (<><dt>How to fix</dt><dd>{e.remediation}</dd></>)}
          </dl>
        </div>
      </div>

      <div className="card">
        <h2>Integrity</h2>
        <dl className="kv">
          <dt>Content hash</dt><dd className="mono">{e.content_hash}</dd>
          <dt>Recomputed now</dt><dd className="mono" style={{ color: e.hash_valid ? "var(--pass)" : "var(--fail)" }}>{e.computed_hash}</dd>
          <dt>Previous record hash</dt><dd className="mono">{e.prev_hash}</dd>
        </dl>
        <p className="small muted">
          The hash is SHA-256 over every field of the record (except the hash itself). Each record also stores the hash of
          the record before it, so changing or deleting any record breaks the chain for all later records.
        </p>
      </div>

      <div className="card">
        <h2>Raw output</h2>
        <pre className="raw">{prettyRaw(e.raw_output)}</pre>
      </div>
    </div>
  );
}
