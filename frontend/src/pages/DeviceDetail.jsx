import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { EvidenceTable } from "./Evidence";
import { DeviceStatus, Empty, ErrorBox, fmtDate, Loading, SeverityBadge, StatusBadge } from "../components/ui";
import { useApi } from "../hooks";

function CheckTimeline({ history, checkId }) {
  const runs = history.filter((h) => h.check_id === checkId).slice(0, 30).reverse();
  return (
    <div className="timeline" title="Oldest → newest">
      {runs.map((r) => (
        <span key={r.id} className={r.result} title={`${r.collected_at}: ${r.result}`} />
      ))}
    </div>
  );
}

export default function DeviceDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [tab, setTab] = useState("checks");
  const { data, error, loading, reload } = useApi(`/api/devices/${id}`, { deps: [id] });

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const { device: d, ports, checks, history, port_history } = data;

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="small"><Link to="/devices">← Devices</Link></div>
          <h1>{d.wazuh_agent_name || d.hostname || d.ip}</h1>
          <div className="row small muted">
            <DeviceStatus status={d.status} /> <span className="mono">{d.ip}</span>
            {d.mac && <span className="mono">{d.mac}</span>}
            <span style={{ textTransform: "capitalize" }}>{d.type}</span>
            {d.os && <span>{d.os}</span>}
          </div>
        </div>
        <Link to={`/evidence?device_id=${d.id}`}>All evidence for this device →</Link>
      </div>

      <div className="grid stats">
        <div className="card stat"><div className="label">Checks passed</div><div className="value" style={{ color: "var(--pass)" }}>{d.passed}</div></div>
        <div className="card stat"><div className="label">Checks failed</div><div className="value" style={{ color: d.failed ? "var(--fail)" : undefined }}>{d.failed}</div></div>
        <div className="card stat"><div className="label">Open ports</div><div className="value">{d.open_ports}</div><div className="sub">exposure: <SeverityBadge severity={d.risk_level} /></div></div>
        <div className="card stat"><div className="label">Wazuh agent</div><div className="value" style={{ fontSize: "1.1rem" }}>{d.wazuh_agent_id ? `${d.wazuh_agent_name} (${d.wazuh_agent_id})` : "none"}</div><div className="sub">{d.wazuh_status || ""}</div></div>
      </div>

      <div className="card">
        <div className="tabs">
          {[["checks", `Checks (${checks.length})`], ["ports", `Open ports (${ports.length})`], ["history", "History"]].map(([k, l]) => (
            <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>{l}</button>
          ))}
        </div>

        {tab === "checks" && (checks.length === 0 ? <Empty>No check has run on this device yet.</Empty> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Result</th><th>Check</th><th>Severity</th><th>Observed</th><th>Last 30 runs</th><th>Collected</th></tr></thead>
              <tbody>
                {checks.map((c) => (
                  <tr key={c.id} className="clickable" onClick={() => navigate(`/evidence/${c.id}`)}>
                    <td><StatusBadge result={c.result} /></td>
                    <td>{c.title}<div className="small muted">{c.check_id} · {c.standard_ref}</div></td>
                    <td><SeverityBadge severity={c.severity} /></td>
                    <td className="small" style={{ maxWidth: 320 }}>{(c.observed_value || "").slice(0, 140)}</td>
                    <td><CheckTimeline history={history} checkId={c.check_id} /></td>
                    <td className="small muted">{fmtDate(c.collected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}

        {tab === "ports" && (
          <div className="stack">
            {ports.length === 0 ? <Empty>No open port found at the last network scan.</Empty> : (
              <table>
                <thead><tr><th>Port</th><th>Service</th><th>Product / version</th><th>Risk</th></tr></thead>
                <tbody>
                  {ports.map((p) => (
                    <tr key={`${p.protocol}${p.port}`}>
                      <td className="mono">{p.port}/{p.protocol}</td>
                      <td>{p.service || "—"}</td>
                      <td className="small">{[p.product, p.version].filter(Boolean).join(" ") || "—"}</td>
                      <td><SeverityBadge severity={p.risk} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {port_history.length > 1 && (
              <div>
                <h3>Open ports per scan</h3>
                <table>
                  <tbody>
                    {port_history.map((r) => (
                      <tr key={r.scan_run_id}><td className="small muted">Run #{r.scan_run_id}</td><td className="mono">{r.ports.join(", ") || "none"}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {tab === "history" && <EvidenceTable items={history} />}
      </div>
    </div>
  );
}
