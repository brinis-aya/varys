import { useState } from "react";
import { api } from "../api";
import { CodeBlock } from "../components/fix";
import { ErrorBox } from "../components/ui";
import { useT } from "../i18n";

export default function AddServer() {
  const { t } = useT();
  const [form, setForm] = useState({ platform: "linux", manager: "", name: "" });
  const [result, setResult] = useState(null);
  const [err, setErr] = useState(null);

  async function generate(e) {
    e?.preventDefault();
    setErr(null);
    try {
      setResult(await api("/api/agents/install", { params: form }));
    } catch (e2) {
      setResult(null);
      setErr(e2);
    }
  }

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Wazuh</div>
          <h1>{t("Add a server")}</h1>
          <div className="muted small">{t("Install the Wazuh agent on a server")}</div>
        </div>
      </div>
      <form className="card form" onSubmit={generate}>
        <div className="seg">
          {[["linux", "Linux (Debian/Ubuntu)"], ["windows", "Windows (PowerShell, admin)"]].map(([k, l]) => (
            <button key={k} type="button" className={form.platform === k ? "active" : ""}
              onClick={() => { setForm({ ...form, platform: k }); setResult(null); }}>{t(l)}</button>
          ))}
        </div>
        <div className="form-grid">
          <label>{t("Wazuh manager address")}
            <input placeholder="192.168.56.5" value={form.manager} dir="ltr" onChange={(e) => setForm({ ...form, manager: e.target.value })} />
          </label>
          <label>{t("Agent name (optional)")}
            <input placeholder="web-01" value={form.name} dir="ltr" onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </label>
        </div>
        <div className="small muted">Empty manager address = the host of the Wazuh API URL in Settings.</div>
        <div><button className="primary">{t("Generate the commands")}</button></div>
        <ErrorBox error={err} />
      </form>
      {result && (
        <div className="card stack">
          <h2 style={{ margin: 0 }}>{t(result.platform === "linux" ? "Linux (Debian/Ubuntu)" : "Windows (PowerShell, admin)")}</h2>
          <CodeBlock code={result.script} />
          <div className="small muted">{result.note} (agent {result.version})</div>
          <div>
            <h3>{t("Next steps")}</h3>
            <ol className="small">{result.next_steps.map((s) => <li key={s}>{s}</li>)}</ol>
          </div>
        </div>
      )}
    </div>
  );
}
