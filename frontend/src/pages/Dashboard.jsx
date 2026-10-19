import { Link, useNavigate } from "react-router-dom";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { useAuth } from "../auth";
import { DriftBadge, Empty, ErrorBox, fmtDate, Loading, SeverityBadge, Stat, StatusBadge } from "../components/ui";
import { useApi } from "../hooks";
import ScanButtons from "../components/ScanButtons";

const COLORS = { pass: "#12a150", fail: "#d92d20", not_applicable: "#98a2b3", error: "#f79009" };
const NAMES = { pass: "Passed", fail: "Failed", not_applicable: "Not applicable", error: "Error" };

function ResultDonut({ counts }) {
  const data = Object.entries(counts || {})
    .filter(([, v]) => v > 0)
    .map(([k, v]) => ({ key: k, name: NAMES[k], value: v }));
  const total = data.reduce((a, b) => a + b.value, 0);
  if (!total) return <Empty>No check results yet. Run a scan to collect evidence.</Empty>;
  const passRate = Math.round(((counts.pass || 0) / total) * 100);
  return (
    <div style={{ position: "relative", height: 220 }}>
      <ResponsiveContainer>
        <PieChart>
          <Pie data={data} dataKey="value" nameKey="name" innerRadius={62} outerRadius={92} paddingAngle={2}>
            {data.map((d) => (
              <Cell key={d.key} fill={COLORS[d.key]} />
            ))}
          </Pie>
          <Tooltip />
        </PieChart>
      </ResponsiveContainer>
      <div style={{ position: "absolute", inset: 0, display: "grid", placeItems: "center", pointerEvents: "none" }}>
        <div style={{ textAlign: "center" }}>
          <div style={{ fontSize: "1.8rem", fontWeight: 700 }}>{passRate}%</div>
          <div className="small muted">passing</div>
        </div>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const { data, error, loading, reload } = useApi("/api/summary", { pollMs: 15000 });

  if (loading && !data) return <Loading />;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Security overview</h1>
          <div className="muted small">
            Last completed scan: {data?.last_scan_at ? fmtDate(data.last_scan_at) : "never"}
          </div>
        </div>
        {isAdmin && <ScanButtons onStarted={() => navigate("/scans")} />}
      </div>
      <ErrorBox error={error} onRetry={reload} />
      {data && (
        <>
          <div className="grid stats">
            <Stat label="Devices" value={data.devices.total}
              sub={`${data.devices.up} online · ${data.devices.wazuh_agents} Wazuh agents`} />
            <Stat label="Devices at risk" value={data.devices.at_risk} tone={data.devices.at_risk ? "fail" : undefined}
              sub={`${data.risky_ports} high-risk open ports`} />
            <Stat label="Checks passed" value={data.checks.pass} tone="pass" />
            <Stat label="Checks failed" value={data.checks.fail} tone={data.checks.fail ? "fail" : undefined}
              sub={<Link to="/evidence?result=fail">See failed evidence →</Link>} />
            <Stat label="Evidence records" value={data.evidence_total} sub="hashed and chained" />
          </div>

          <div className="grid two">
            <div className="card">
              <h2>Latest result of every check</h2>
              <ResultDonut counts={data.checks} />
              <div className="row small muted" style={{ justifyContent: "center" }}>
                <span>Network: {data.by_source.network?.pass || 0} pass / {data.by_source.network?.fail || 0} fail</span>
                <span>·</span>
                <span>Servers (Wazuh): {data.by_source.wazuh_sca?.pass || 0} pass / {data.by_source.wazuh_sca?.fail || 0} fail</span>
              </div>
            </div>
            <div className="card">
              <h2>Most urgent failed checks</h2>
              {data.top_failures.length === 0 ? (
                <Empty>No failed checks. 🎉</Empty>
              ) : (
                <div className="table-wrap">
                  <table>
                    <tbody>
                      {data.top_failures.map((f) => (
                        <tr key={f.id} className="clickable" onClick={() => navigate(`/evidence/${f.id}`)}>
                          <td><SeverityBadge severity={f.severity} /></td>
                          <td>
                            <div>{f.title}</div>
                            <div className="small muted">{f.check_id}</div>
                          </td>
                          <td>
                            <Link to={`/devices/${f.device_id}`} onClick={(e) => e.stopPropagation()}>
                              {f.device_name || f.device_ip}
                            </Link>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          <div className="grid two">
            <div className="card">
              <h2>Recent changes (drift)</h2>
              {data.recent_drift.length === 0 ? (
                <Empty>No pass/fail change detected yet.</Empty>
              ) : (
                <table>
                  <tbody>
                    {data.recent_drift.map((e) => (
                      <tr key={e.id} className="clickable" onClick={() => navigate(`/evidence/${e.id}`)}>
                        <td><DriftBadge drift={e.drift} /></td>
                        <td>{e.title}<div className="small muted">{e.device_name || e.device_ip}</div></td>
                        <td className="small muted">{fmtDate(e.collected_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
            <div className="card">
              <h2>Latest runs</h2>
              <table>
                <tbody>
                  {["network", "wazuh"].map((k) => {
                    const r = data.last_runs[k];
                    return (
                      <tr key={k}>
                        <td style={{ textTransform: "capitalize" }}>{k === "wazuh" ? "Server checks (Wazuh)" : "Network scan"}</td>
                        <td>{r ? <RunStatus status={r.status} /> : <span className="muted">never run</span>}</td>
                        <td className="small muted">{r ? fmtDate(r.finished_at || r.started_at) : ""}</td>
                        <td className="small">
                          {r?.summary ? `${r.summary.passed} pass · ${r.summary.failed} fail` : r?.error ? <span style={{ color: "var(--fail)" }}>{r.error.slice(0, 60)}</span> : ""}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              <div style={{ marginTop: 10 }}>
                <Link to="/scans">All scan runs →</Link>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export function RunStatus({ status }) {
  const cls = { finished: "pass", failed: "fail", running: "warn", queued: "na" }[status] || "na";
  return (
    <span className={`badge ${cls}`}>
      {status === "running" && <span className="spinner" style={{ width: 10, height: 10, borderWidth: 2 }} />} {status}
    </span>
  );
}

// re-export for other pages
export { StatusBadge };
