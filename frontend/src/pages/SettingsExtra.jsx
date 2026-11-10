// Settings tabs: auditor share links, evidence anchoring + weekly summary + organisation.
import { useEffect, useState } from "react";
import { api, download } from "../api";
import { CopyButton } from "../components/fix";
import { Empty, ErrorBox, fmtDate, Loading, shortHash } from "../components/ui";
import { useApi } from "../hooks";
import { useT } from "../i18n";

export function ShareLinks() {
  const { t } = useT();
  const { data, error, loading, reload } = useApi("/api/share-links");
  const [form, setForm] = useState({ label: "", days: 14 });
  const [created, setCreated] = useState(null);
  const [err, setErr] = useState(null);

  async function create(e) {
    e.preventDefault();
    setErr(null);
    try {
      const r = await api("/api/share-links", { method: "POST", body: form });
      setCreated(`${window.location.origin}${r.path}`);
      setForm({ label: "", days: 14 });
      reload();
    } catch (e2) {
      setErr(e2);
    }
  }

  return (
    <div className="card stack">
      <h2 style={{ margin: 0 }}>{t("Auditor links")}</h2>
      <div className="small muted" style={{ maxWidth: 760 }}>
        A link gives read-only access to the dashboard score, compliance, the evidence log, integrity verification and
        PDF/CSV export — without an account. It expires, can be revoked, and every use is counted and logged.
      </div>
      <form className="row" onSubmit={create}>
        <input placeholder={`${t("Label")} (e.g. External auditor — Q4)`} required maxLength={128} value={form.label}
          onChange={(e) => setForm({ ...form, label: e.target.value })} style={{ minWidth: 260 }} />
        <label className="check">{t("Valid for (days)")}
          <input type="number" min={1} max={90} style={{ width: 80 }} value={form.days}
            onChange={(e) => setForm({ ...form, days: Number(e.target.value) })} />
        </label>
        <button className="primary">{t("Create a link")}</button>
      </form>
      {created && (
        <div className="alert ok stack" style={{ gap: 6 }}>
          <strong>{t("Copy this link now: it is shown only once.")}</strong>
          <div className="row"><code className="mono small" dir="ltr" style={{ wordBreak: "break-all" }}>{created}</code><CopyButton text={created} /></div>
        </div>
      )}
      <ErrorBox error={err || error} />
      {loading && !data ? <Loading /> : !data?.length ? <Empty>—</Empty> : (
        <table>
          <thead><tr><th>{t("Label")}</th><th>{t("Expires")}</th><th>{t("Uses")}</th><th>{t("Last used")}</th><th>{t("Status")}</th><th /></tr></thead>
          <tbody>
            {data.map((l) => (
              <tr key={l.id}>
                <td>{l.label}<div className="small muted">{l.created_by} · {fmtDate(l.created_at)}</div></td>
                <td className="small">{fmtDate(l.expires_at)}</td>
                <td className="mono">{l.use_count}</td>
                <td className="small">{fmtDate(l.last_used_at)}</td>
                <td><span className={`badge ${l.active ? "pass" : "na"}`}>{l.active ? "active" : l.revoked ? "revoked" : "expired"}</span></td>
                <td>{l.active && (
                  <button className="danger" onClick={async () => {
                    if (!window.confirm(`${t("Revoke")} "${l.label}"?`)) return;
                    try { await api(`/api/share-links/${l.id}`, { method: "DELETE" }); reload(); } catch (e) { setErr(e); }
                  }}>{t("Revoke")}</button>
                )}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

const KEYS = ["org.name", "anchor.enabled", "anchor.tsa", "anchor.tsa_url", "anchor.email", "digest.enabled", "agents.version"];

export function AnchoringAndDigest() {
  const { t } = useT();
  const [values, setValues] = useState(null);
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(null);
  const [preview, setPreview] = useState(null);
  const anchors = useApi("/api/anchors");

  useEffect(() => {
    api("/api/settings").then((s) => setValues(Object.fromEntries(KEYS.map((k) => [k, s.values[k]])))).catch(setErr);
  }, []);

  async function run(label, fn) {
    setBusy(label);
    setErr(null);
    setMsg(null);
    try {
      await fn();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(null);
    }
  }
  const save = () => run("save", async () => {
    await api("/api/settings", { method: "PUT", body: values });
    setMsg("Settings saved");
  });

  if (!values) return err ? <ErrorBox error={err} /> : <Loading />;
  const chk = (k, label) => (
    <label className="check"><input type="checkbox" checked={!!values[k]} onChange={(e) => setValues({ ...values, [k]: e.target.checked })} /> {label}</label>
  );

  return (
    <div className="stack">
      <ErrorBox error={err} />
      {msg && <div className="alert ok">{msg}</div>}
      <div className="card form">
        <h2>{t("Organisation name")}</h2>
        <div className="form-grid">
          <label>{t("Organisation name")}<input value={values["org.name"] || ""} maxLength={120} onChange={(e) => setValues({ ...values, "org.name": e.target.value })} /></label>
          <label>Wazuh agent version (for "Add a server")<input value={values["agents.version"] || ""} dir="ltr" onChange={(e) => setValues({ ...values, "agents.version": e.target.value })} /></label>
        </div>
        <div><button className="primary" disabled={!!busy} onClick={save}>{t("Save")}</button></div>
      </div>

      <div className="card form">
        <h2>{t("Evidence anchoring")}</h2>
        <div className="small muted" style={{ maxWidth: 760 }}>
          Every night at 02:00 UTC Varys places the hash of the latest evidence record outside the app: signed by a public
          RFC 3161 timestamp authority (only the hash leaves your network) and/or e-mailed to the recipients of the alert
          settings. Later, even an administrator cannot rewrite older evidence without the anchors showing it.
        </div>
        {chk("anchor.enabled", "Anchor automatically every night")}
        {chk("anchor.tsa", "Timestamp authority (RFC 3161)")}
        <label>Timestamp authority URL<input value={values["anchor.tsa_url"] || ""} dir="ltr" onChange={(e) => setValues({ ...values, "anchor.tsa_url": e.target.value })} /></label>
        {chk("anchor.email", "E-mail the chain head to the alert recipients (needs SMTP in Connections & alerts)")}
        <div className="row">
          <button className="primary" disabled={!!busy} onClick={save}>{t("Save")}</button>
          <button disabled={!!busy} onClick={() => run("anchor", async () => {
            await api("/api/settings", { method: "PUT", body: values });
            const r = await api("/api/anchors", { method: "POST" });
            setMsg(r.map((a) => `${a.method}: ${a.status}${a.status === "failed" ? ` (${a.detail})` : ""}`).join(" · "));
            anchors.reload();
          })}>{busy === "anchor" ? "…" : t("Anchor now")}</button>
        </div>
        <AnchorTable anchors={anchors} />
      </div>

      <div className="card form">
        <h2>{t("Weekly summary")}</h2>
        <div className="small muted">Every Monday at 07:00 UTC: score and its change, new problems, fixes, and the three things to fix first — sent on the alert channels.</div>
        {chk("digest.enabled", "Send the weekly summary")}
        <div className="row">
          <button className="primary" disabled={!!busy} onClick={save}>{t("Save")}</button>
          <button disabled={!!busy} onClick={() => run("preview", async () => setPreview(await api("/api/digest/preview")))}>{t("Preview")}</button>
          <button disabled={!!busy} onClick={() => run("send", async () => {
            const r = await api("/api/digest/send", { method: "POST" });
            setMsg(`Sent via ${r.sent.join(", ")}`);
          })}>{t("Send now")}</button>
        </div>
        {preview && <pre className="raw" dir="ltr"><strong>{preview.subject}</strong>{"\n\n"}{preview.body}</pre>}
      </div>
    </div>
  );
}

export function AnchorTable({ anchors }) {
  const { t } = useT();
  const [checks, setChecks] = useState({});
  const { data, error, loading } = anchors;
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  if (!data?.length) return <div className="small muted">—</div>;
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>{t("Anchors")}</th><th>{t("Method")}</th><th>{t("Records")}</th><th>Head</th><th>{t("Status")}</th><th /></tr></thead>
        <tbody>
          {data.slice(0, 20).map((a) => (
            <tr key={a.id}>
              <td className="small">{fmtDate(a.created_at)}<div className="muted">{a.triggered_by}</div></td>
              <td>{a.method === "tsa" ? "RFC 3161" : "e-mail"}</td>
              <td className="mono">{a.record_count}</td>
              <td className="mono small">{shortHash(a.head_hash)}</td>
              <td><span className={`badge ${a.status === "ok" ? "pass" : "fail"}`}>{a.status}</span>
                {a.status !== "ok" && <div className="small muted">{a.detail}</div>}</td>
              <td className="row" style={{ gap: 6 }}>
                {a.status === "ok" && (
                  <button onClick={async () => {
                    try { const v = await api(`/api/anchors/${a.id}/verify`); setChecks({ ...checks, [a.id]: v }); } catch (e) { setChecks({ ...checks, [a.id]: { valid: false, problems: [e.message] } }); }
                  }}>{t("Verify")}</button>
                )}
                {a.has_token && <button onClick={() => download(`/api/anchors/${a.id}/token`, {}, `varys-anchor-${a.id}.tsr`)}>{t("Download .tsr")}</button>}
                {checks[a.id] && (
                  <span className={`badge ${checks[a.id].valid ? "pass" : "fail"}`} title={(checks[a.id].problems || []).join("; ")}>
                    {checks[a.id].valid ? t("Valid") : checks[a.id].problems.join("; ")}
                  </span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
