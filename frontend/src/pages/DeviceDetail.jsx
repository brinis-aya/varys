import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { EvidenceTable } from "./Evidence";
import { DeviceStatus, Empty, ErrorBox, fmtDate, Loading, SeverityBadge, StatusBadge } from "../components/ui";
import { useApi } from "../hooks";
import { api } from "../api";
import { useAuth } from "../auth";
import { CriticalityBadge, FixCommands, platformOf, TicketBadge } from "../components/fix";
import { useT } from "../i18n";

function ContextCard({ device, onSaved }) {
  const { t } = useT();
  const { isAdmin } = useAuth();
  const [edit, setEdit] = useState(false);
  const [form, setForm] = useState({});
  const [err, setErr] = useState(null);
  function start() {
    setForm({ criticality: device.criticality, owner: device.owner || "", tags: device.tags || "", notes: device.notes || "" });
    setEdit(true);
  }
  async function save(e) {
    e.preventDefault();
    setErr(null);
    try {
      await api(`/api/devices/${device.id}`, { method: "PATCH", body: form });
      setEdit(false);
      onSaved();
    } catch (e2) {
      setErr(e2);
    }
  }
  if (edit) {
    return (
      <form className="card form" onSubmit={save}>
        <div className="form-grid">
          <label>{t("Importance")}
            <select value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>
              {["low", "normal", "high", "critical"].map((c) => <option key={c} value={c}>{t(c)}</option>)}
            </select>
          </label>
          <label>{t("Owner")}<input value={form.owner} maxLength={128} onChange={(e) => setForm({ ...form, owner: e.target.value })} /></label>
          <label>{t("Tags")}<input value={form.tags} maxLength={255} placeholder="finance, production" onChange={(e) => setForm({ ...form, tags: e.target.value })} /></label>
        </div>
        <label>{t("Notes")}<textarea rows={2} maxLength={2000} value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} /></label>
        <div className="small muted">A failure on a high or critical device weighs 2× / 3× in the score and gets a shorter fix deadline.</div>
        <ErrorBox error={err} />
        <div className="row"><button className="primary">{t("Save")}</button><button type="button" onClick={() => setEdit(false)}>{t("Cancel")}</button></div>
      </form>
    );
  }
  return (
    <div className="card row" style={{ gap: 18 }}>
      <div><div className="small muted">{t("Importance")}</div><CriticalityBadge value={device.criticality} showNormal /></div>
      <div><div className="small muted">{t("Owner")}</div>{device.owner || <span className="muted">—</span>}</div>
      <div><div className="small muted">{t("Tags")}</div>{device.tags ? device.tags.split(",").map((x) => x.trim()).filter(Boolean).map((x) => <span key={x} className="badge na" style={{ marginInlineEnd: 4 }}>{x}</span>) : <span className="muted">—</span>}</div>
      {device.notes && <div style={{ flex: "1 1 240px" }}><div className="small muted">{t("Notes")}</div><div className="small">{device.notes}</div></div>}
      <span className="spacer" />
      {isAdmin && <button onClick={start}>{t("Edit")}</button>}
    </div>
  );
}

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
  const { device: d, ports, checks, history, port_history, vulnerabilities = [] } = data;
  const failing = checks.filter((c) => c.result === "fail");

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

      <ContextCard device={d} onSaved={reload} />

      <div className="grid stats">
        <div className="card stat"><div className="label">Checks passed</div><div className="value" style={{ color: "var(--pass)" }}>{d.passed}</div></div>
        <div className="card stat"><div className="label">Checks failed</div><div className="value" style={{ color: d.failed ? "var(--fail)" : undefined }}>{d.failed}</div></div>
        <div className="card stat"><div className="label">Open ports</div><div className="value">{d.open_ports}</div><div className="sub">exposure: <SeverityBadge severity={d.risk_level} /></div></div>
        <div className="card stat"><div className="label">Wazuh agent</div><div className="value" style={{ fontSize: "1.1rem" }}>{d.wazuh_agent_id ? `${d.wazuh_agent_name} (${d.wazuh_agent_id})` : "none"}</div><div className="sub">{d.wazuh_status || ""}</div></div>
      </div>

      <div className="card">
        <div className="tabs">
          {[["checks", `Checks (${checks.length})`], ["fix", `How to fix (${failing.length})`], ["ports", `Open ports (${ports.length})`],
            ["vulns", `CVE (${vulnerabilities.length})`], ["history", "History"]].map(([k, l]) => (
            <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>{l}</button>
          ))}
        </div>

        {tab === "checks" && (checks.length === 0 ? <Empty>No check has run on this device yet.</Empty> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Result</th><th>Check</th><th>Severity</th><th>Fix</th><th>Observed</th><th>Last 30 runs</th><th>Collected</th></tr></thead>
              <tbody>
                {checks.map((c) => (
                  <tr key={c.id} className="clickable" onClick={() => navigate(`/evidence/${c.id}`)}>
                    <td><StatusBadge result={c.result} /></td>
                    <td>{c.title}<div className="small muted">{c.check_id} · {c.standard_ref}</div></td>
                    <td><SeverityBadge severity={c.severity} /></td>
                    <td onClick={(e) => e.stopPropagation()}>{c.ticket && (
                      <Link to={`/remediation?filter=&ticket=${c.ticket.id}`}><TicketBadge status={c.ticket.status} /></Link>
                    )}{c.ticket?.due_date && c.ticket.status !== "fixed" && <div className="small muted">{c.ticket.due_date}</div>}</td>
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

        {tab === "fix" && (failing.length === 0 ? <Empty>No failed check on this device.</Empty> : (
          <div className="stack">
            {failing.map((c) => (
              <div key={c.id} className="card stack" style={{ gap: 8 }}>
                <div className="row"><SeverityBadge severity={c.severity} /><strong>{c.title}</strong><span className="mono small muted">{c.check_id}</span>
                  <span className="spacer" />{c.ticket && <Link to={`/remediation?filter=&ticket=${c.ticket.id}`}><TicketBadge status={c.ticket.status} /></Link>}</div>
                {c.remediation && <div className="small">{c.remediation}</div>}
                <FixCommands commands={c.fix_commands} prefer={platformOf(d.os)} />
              </div>
            ))}
          </div>
        ))}

        {tab === "vulns" && (vulnerabilities.length === 0 ? <Empty>No known vulnerable version among the services found on this device.</Empty> : (
          <table>
            <thead><tr><th>CVE</th><th>Severity</th><th>Port</th><th>Product / version</th><th>Fix</th></tr></thead>
            <tbody>
              {vulnerabilities.map((v) => (
                <tr key={`${v.port}-${v.cve}`}>
                  <td><a href={v.url} target="_blank" rel="noreferrer noopener" className="mono">{v.cve}</a><div className="small muted">{v.title}</div></td>
                  <td><SeverityBadge severity={v.severity} />{v.cvss ? <div className="small muted mono">CVSS {v.cvss}</div> : null}</td>
                  <td className="mono">{v.port}/tcp</td>
                  <td className="small">{v.product} <span className="mono">{v.version}</span></td>
                  <td className="small">{v.fix}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}

        {tab === "history" && <EvidenceTable items={history} />}
      </div>
    </div>
  );
}
