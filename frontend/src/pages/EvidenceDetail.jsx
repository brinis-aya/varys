import { Link, useParams } from "react-router-dom";
import { FixCommands } from "../components/fix";
import HashArt from "../components/HashArt";
import Icon from "../components/icons";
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
  const num = Number(e.id.replace("ev_", ""));

  return (
    <div className="stack">
      <div className="row small">
        <Link to="/evidence">← Evidence log</Link>
        <span className="spacer" />
        {num > 1 && <Link to={`/evidence/ev_${String(num - 1).padStart(6, "0")}`}>‹ previous record</Link>}
        <Link to={`/evidence/ev_${String(num + 1).padStart(6, "0")}`}>next record ›</Link>
        <button onClick={() => window.print()}>Print</button>
      </div>

      <div className="card cert">
        <div className="cert-head">
          <div style={{ minWidth: 0, flex: 1 }}>
            <div className="eyebrow">Certificate of evidence · {e.id}</div>
            <div className="cert-title">{e.title}</div>
            <div className="row" style={{ marginTop: 8 }}>
              <StatusBadge result={e.result} /> <DriftBadge drift={e.drift} /> <SeverityBadge severity={e.severity} />
              <span className="small muted mono">{e.check_id}</span>
            </div>
            <dl className="kv" style={{ marginTop: 18 }}>
              <dt>Where</dt><dd><Link to={`/devices/${e.device_id}`}>{e.device_name}</Link> <span className="mono muted">{e.device_ip}</span></dd>
              <dt>When (UTC)</dt><dd className="mono">{e.collected_at}</dd>
              <dt>Standard</dt><dd>{e.standard_ref || "—"}</dd>
              <dt>Source</dt><dd>{e.source === "network" ? "Varys network scanner" : "Wazuh Security Configuration Assessment"} · scan run #{e.scan_run_id}</dd>
            </dl>
          </div>
          <div className={`stamp ${e.hash_valid ? "ok" : "bad"}`}>
            <div>
              {e.hash_valid ? "integrity" : "tampered"}
              <strong>{e.hash_valid ? "VERIFIED" : "INVALID"}</strong>
              {e.collected_at.slice(0, 10)}
            </div>
          </div>
        </div>

        <div className="grid two" style={{ marginTop: 22, position: "relative" }}>
          <div>
            <div className="eyebrow" style={{ marginBottom: 8 }}>Expected</div>
            <div className="hash-line" style={{ fontSize: "0.9rem" }}>{e.expected_value || "—"}</div>
          </div>
          <div>
            <div className="eyebrow" style={{ marginBottom: 8, color: e.result === "fail" ? "var(--fail)" : undefined }}>Observed</div>
            <div className="hash-line" style={{ fontSize: "0.9rem" }}>{e.observed_value || "—"}</div>
          </div>
        </div>

        <div className="fingerprint">
          <HashArt hash={e.content_hash} size={92} title="Fingerprint of this record's hash" />
          <div style={{ flex: 1, minWidth: 260 }} className="stack">
            <div>
              <div className="eyebrow">Content hash (SHA-256)</div>
              <div className="hash-line">{e.content_hash}</div>
            </div>
            <div>
              <div className="eyebrow" style={{ color: e.hash_valid ? "var(--pass)" : "var(--fail)" }}>Recomputed now</div>
              <div className="hash-line" style={{ color: e.hash_valid ? "var(--pass)" : "var(--fail)" }}>{e.computed_hash}</div>
            </div>
            <div className="row">
              <Icon name="link" size={15} />
              <span className="small muted">Linked to the previous record</span>
              <span className="hash-line muted">{e.prev_hash}</span>
            </div>
          </div>
        </div>
      </div>

      <div className="grid two">
        <div className="card">
          <h2>Why it matters</h2>
          <p style={{ margin: 0, lineHeight: 1.6 }}>{e.rationale || "—"}</p>
          {e.remediation && (<><h3 style={{ marginTop: 16 }}>How to fix</h3><p style={{ margin: 0, lineHeight: 1.6 }}>{e.remediation}</p></>)}
          {e.result === "fail" && e.fix_commands && (<div style={{ marginTop: 10 }}><FixCommands commands={e.fix_commands} /></div>)}
          <h3 style={{ marginTop: 16 }}>Previous result</h3>
          {e.previous_result ? <StatusBadge result={e.previous_result} /> : <span className="muted">first check of this device</span>}
        </div>
        <div className="card">
          <h2>How this proof works</h2>
          <p className="small muted" style={{ margin: 0, lineHeight: 1.6 }}>
            The hash is SHA-256 over every field of this record except the hash itself. The picture is drawn from the
            hash: change a single character of the record and both the hash and the picture change completely. Each
            record also stores the hash of the record before it, so changing or deleting any record breaks the chain for
            every later record. Records cannot be edited or deleted through the application.
          </p>
        </div>
      </div>

      <div className="card">
        <h2>Raw output</h2>
        <pre className="raw">{prettyRaw(e.raw_output)}</pre>
      </div>
    </div>
  );
}
