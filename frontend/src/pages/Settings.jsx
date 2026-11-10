import { useEffect, useState } from "react";
import { api } from "../api";
import { Empty, ErrorBox, fmtDate, Loading } from "../components/ui";
import { useApi } from "../hooks";
import { useT } from "../i18n";
import { AnchoringAndDigest, ShareLinks } from "./SettingsExtra";

function Field({ k, label, values, setValues, secrets, type = "text", placeholder }) {
  const isSecret = secrets.includes(k);
  if (type === "bool")
    return (
      <label className="check">
        <input type="checkbox" checked={!!values[k]} onChange={(e) => setValues({ ...values, [k]: e.target.checked })} /> {label}
      </label>
    );
  return (
    <label>
      {label}
      <input
        type={isSecret ? "password" : type}
        autoComplete="off"
        value={isSecret ? (typeof values[k] === "string" ? values[k] : "") : values[k] ?? ""}
        placeholder={isSecret ? (values[`__set_${k}`] ? "•••••• (set — leave empty to keep)" : "not set") : placeholder}
        onChange={(e) => setValues({ ...values, [k]: type === "number" ? Number(e.target.value) : e.target.value })}
      />
    </label>
  );
}

function SettingsForm() {
  const [state, setState] = useState(null);
  const [values, setValues] = useState({});
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(null);

  async function load() {
    try {
      const s = await api("/api/settings");
      const v = { ...s.values };
      s.secrets.forEach((k) => {
        v[`__set_${k}`] = s.values[k];
        v[k] = "";
      });
      setState(s);
      setValues(v);
    } catch (e) {
      setErr(e);
    }
  }
  useEffect(() => {
    load();
  }, []);

  async function save(keys) {
    setBusy("save");
    setErr(null);
    setMsg(null);
    try {
      const body = Object.fromEntries(keys.map((k) => [k, values[k]]));
      await api("/api/settings", { method: "PUT", body });
      setMsg("Settings saved");
      await load();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(null);
    }
  }

  async function test(path, body, label) {
    setBusy(label);
    setErr(null);
    setMsg(null);
    try {
      const r = await api(path, { method: "POST", body });
      setMsg(r.agents ? `Wazuh OK: ${r.agents.length} agent(s) — ${r.agents.map((a) => `${a.name} (${a.status})`).join(", ")}` : `${label}: sent`);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(null);
    }
  }

  if (!state) return err ? <ErrorBox error={err} /> : <Loading />;
  const p = { values, setValues, secrets: state.secrets };
  const scanKeys = ["scan.default_target", "scan.ssh_allowed_hosts"];
  const wazuhKeys = ["wazuh.url", "wazuh.user", "wazuh.password", "wazuh.verify_ssl"];
  const alertKeys = ["alerts.email.enabled", "smtp.host", "smtp.port", "smtp.user", "smtp.password", "smtp.from", "smtp.to",
    "smtp.starttls", "alerts.telegram.enabled", "telegram.bot_token", "telegram.chat_id"];

  return (
    <div className="stack">
      <ErrorBox error={err} />
      {msg && <div className="alert ok">{msg}</div>}
      <div className="card form">
        <h2>Network scanning</h2>
        <div className="form-grid">
          <Field k="scan.default_target" label="Default network range (CIDR)" placeholder="192.168.56.0/24" {...p} />
          <Field k="scan.ssh_allowed_hosts" label="Hosts allowed to run SSH (comma separated IPs)" placeholder="192.168.56.10" {...p} />
        </div>
        <div className="small muted">
          Ports scanned: <span className="mono">{state.info.scan_ports}</span> · max {state.info.scan_max_hosts} addresses per scan ·
          public ranges {state.info.scan_allow_public ? "allowed" : "refused"} (change in the server .env file).
        </div>
        <div><button className="primary" disabled={!!busy} onClick={() => save(scanKeys)}>Save</button></div>
      </div>

      <div className="card form">
        <h2>Wazuh API</h2>
        <div className="form-grid">
          <Field k="wazuh.url" label="API URL" placeholder="https://192.168.56.5:55000" {...p} />
          <Field k="wazuh.user" label="API user" placeholder="wazuh-wui" {...p} />
          <Field k="wazuh.password" label="API password" {...p} />
        </div>
        <Field k="wazuh.verify_ssl" label="Verify the TLS certificate (disable only for the lab's self-signed certificate)" type="bool" {...p} />
        <div className="row">
          <button className="primary" disabled={!!busy} onClick={() => save(wazuhKeys)}>Save</button>
          <button disabled={!!busy} onClick={() => test("/api/settings/test-wazuh", undefined, "Wazuh")}>{busy === "Wazuh" ? "Testing…" : "Test connection"}</button>
        </div>
      </div>

      <div className="card form">
        <h2>Alerts (pass → fail)</h2>
        <Field k="alerts.email.enabled" label="Send e-mail alerts" type="bool" {...p} />
        <div className="form-grid">
          <Field k="smtp.host" label="SMTP host" {...p} />
          <Field k="smtp.port" label="SMTP port" type="number" {...p} />
          <Field k="smtp.user" label="SMTP user" {...p} />
          <Field k="smtp.password" label="SMTP password" {...p} />
          <Field k="smtp.from" label="From address" {...p} />
          <Field k="smtp.to" label="Recipients (comma separated)" {...p} />
        </div>
        <Field k="smtp.starttls" label="Use STARTTLS" type="bool" {...p} />
        <Field k="alerts.telegram.enabled" label="Send Telegram alerts" type="bool" {...p} />
        <div className="form-grid">
          <Field k="telegram.bot_token" label="Bot token (from @BotFather)" {...p} />
          <Field k="telegram.chat_id" label="Chat id" {...p} />
        </div>
        <div className="row">
          <button className="primary" disabled={!!busy} onClick={() => save(alertKeys)}>Save</button>
          <button disabled={!!busy} onClick={() => test("/api/settings/test-alert", { channel: "email" }, "Test e-mail")}>Send test e-mail</button>
          <button disabled={!!busy} onClick={() => test("/api/settings/test-alert", { channel: "telegram" }, "Test Telegram")}>Send test Telegram</button>
        </div>
      </div>
    </div>
  );
}

const EMPTY_SCHEDULE = { name: "", kind: "network", target: "", interval_minutes: 60, enabled: true };

function Schedules() {
  const { data, error, loading, reload } = useApi("/api/schedules", { pollMs: 30000 });
  const [form, setForm] = useState(EMPTY_SCHEDULE);
  const [err, setErr] = useState(null);

  async function act(fn) {
    setErr(null);
    try {
      await fn();
      reload();
    } catch (e) {
      setErr(e);
    }
  }

  return (
    <div className="card stack">
      <h2>Schedules (automatic re-checks)</h2>
      <ErrorBox error={err || error} />
      <form className="row" onSubmit={(e) => {
        e.preventDefault();
        act(async () => {
          await api("/api/schedules", { method: "POST", body: { ...form, target: form.kind === "network" ? form.target : null } });
          setForm(EMPTY_SCHEDULE);
        });
      }}>
        <input placeholder="Name" value={form.name} required onChange={(e) => setForm({ ...form, name: e.target.value })} />
        <select value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
          <option value="network">Network scan</option>
          <option value="wazuh">Wazuh checks</option>
        </select>
        {form.kind === "network" && (
          <input placeholder="192.168.56.0/24" value={form.target} required onChange={(e) => setForm({ ...form, target: e.target.value })} />
        )}
        <label className="check">every
          <input type="number" min={5} style={{ width: 80 }} value={form.interval_minutes}
            onChange={(e) => setForm({ ...form, interval_minutes: Number(e.target.value) })} /> min
        </label>
        <button className="primary">Add schedule</button>
      </form>
      {loading && !data ? <Loading /> : !data?.length ? <Empty>No schedule. Scans only run when started by hand.</Empty> : (
        <table>
          <thead><tr><th>Name</th><th>Kind</th><th>Target</th><th>Every</th><th>Last run</th><th>Next run</th><th>Enabled</th><th /></tr></thead>
          <tbody>
            {data.map((s) => (
              <tr key={s.id}>
                <td>{s.name}</td>
                <td>{s.kind}</td>
                <td className="mono">{s.target || "all agents"}</td>
                <td>{s.interval_minutes} min</td>
                <td className="small">{fmtDate(s.last_run_at)}</td>
                <td className="small">{s.enabled ? fmtDate(s.next_run_at) : "—"}</td>
                <td>
                  <input type="checkbox" checked={s.enabled} aria-label="enabled"
                    onChange={(e) => act(() => api(`/api/schedules/${s.id}`, { method: "PUT", body: { ...s, enabled: e.target.checked } }))} />
                </td>
                <td><button className="danger" onClick={() => window.confirm(`Delete schedule ${s.name}?`) && act(() => api(`/api/schedules/${s.id}`, { method: "DELETE" }))}>Delete</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function AuditLog() {
  const { data, error, loading } = useApi("/api/audit-log", { params: { limit: 200 } });
  return (
    <div className="card">
      <h2>Audit log</h2>
      <ErrorBox error={error} />
      {loading && !data ? <Loading /> : (
        <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}>
          <table>
            <thead><tr><th>When</th><th>User</th><th>Action</th><th>Detail</th><th>From</th></tr></thead>
            <tbody>
              {(data || []).map((a) => (
                <tr key={a.id}>
                  <td className="small">{fmtDate(a.at)}</td>
                  <td>{a.username}</td>
                  <td className="mono small">{a.action}</td>
                  <td className="small">{a.detail}</td>
                  <td className="mono small muted">{a.client_ip}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default function Settings() {
  const [tab, setTab] = useState("general");
  const { t } = useT();
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Administration</div>
          <h1>Settings</h1>
          <div className="muted small">Secrets are stored on this server only and are never shown again after saving.</div>
        </div>
      </div>
      <div className="tabs">
        {[["general", "Connections & alerts"], ["schedules", "Schedules"], ["share", "Auditor links"],
          ["anchoring", "Anchoring & summary"], ["audit", "Audit log"]].map(([k, l]) => (
          <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>{t(l)}</button>
        ))}
      </div>
      {tab === "general" && <SettingsForm />}
      {tab === "schedules" && <Schedules />}
      {tab === "share" && <ShareLinks />}
      {tab === "anchoring" && <AnchoringAndDigest />}
      {tab === "audit" && <AuditLog />}
    </div>
  );
}
