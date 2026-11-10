import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { CriticalityBadge } from "../components/fix";
import { Empty, ErrorBox, Loading, SeverityBadge } from "../components/ui";
import { useApi } from "../hooks";
import { useT } from "../i18n";

function FeedUpload({ feed, onDone }) {
  const { t } = useT();
  const input = useRef(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);

  async function upload(file) {
    setErr(null);
    setMsg(null);
    try {
      const entries = JSON.parse(await file.text());
      const r = await api("/api/vulnerabilities/feed", { method: "PUT", body: entries });
      setMsg(`${r.custom} ${t("custom")}`);
      onDone();
    } catch (e) {
      setErr(e instanceof SyntaxError ? new Error("The file is not valid JSON") : e);
    } finally {
      if (input.current) input.current.value = "";
    }
  }

  return (
    <div className="card stack" style={{ gap: 10 }}>
      <h2 style={{ margin: 0 }}>{t("Custom feed")}</h2>
      <div className="small muted">
        JSON: <code dir="ltr">[{`{"cve": "CVE-2024-1234", "product": "OpenSSH", "ranges": [["8.0", "9.3"]], "severity": "high", "title": "…", "fix": "…"}`}]</code>
        {" "}— ranges are [first affected, first fixed). {feed.builtin} {t("built-in")} · {feed.custom} {t("custom")}.
      </div>
      <div className="row">
        <input ref={input} type="file" accept="application/json,.json" style={{ display: "none" }}
          onChange={(e) => e.target.files[0] && upload(e.target.files[0])} />
        <button onClick={() => input.current?.click()}>{t("Upload a JSON feed")}</button>
        {feed.custom > 0 && (
          <button className="danger" onClick={async () => {
            try { await api("/api/vulnerabilities/feed", { method: "DELETE" }); onDone(); } catch (e) { setErr(e); }
          }}>{t("Remove the custom feed")}</button>
        )}
        {msg && <span className="small" style={{ color: "var(--pass)" }}>{msg}</span>}
      </div>
      <ErrorBox error={err} />
    </div>
  );
}

export default function Vulnerabilities() {
  const { t } = useT();
  const { isAdmin } = useAuth();
  const { data, error, loading, reload } = useApi("/api/vulnerabilities");
  if (loading && !data) return <Loading />;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">CVE · {t("Product")} / {t("Version")}</div>
          <h1>{t("Known vulnerabilities")}</h1>
          <div className="muted small" style={{ maxWidth: 760 }}>{data?.note}</div>
        </div>
      </div>
      <ErrorBox error={error} onRetry={reload} />
      {data && (
        <div className="card">
          <h2>{t("Possible vulnerabilities found")} ({data.items.length})</h2>
          {!data.items.length ? <Empty><div className="empty-icon">🛡</div>{t("No known vulnerable version found on the scanned services.")}</Empty> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>CVE</th><th>{t("Severity")}</th><th>{t("Device")}</th><th>{t("Port")}</th><th>{t("Product")} / {t("Version")}</th><th>{t("How to fix")}</th></tr></thead>
                <tbody>
                  {data.items.map((v) => (
                    <tr key={`${v.device_id}-${v.port}-${v.cve}`}>
                      <td><a href={v.url} target="_blank" rel="noreferrer noopener" className="mono">{v.cve}</a>
                        <div className="small muted">{v.title}</div></td>
                      <td><SeverityBadge severity={v.severity} />{v.cvss ? <div className="small muted mono">CVSS {v.cvss}</div> : null}</td>
                      <td><Link to={`/devices/${v.device_id}`}>{v.device}</Link>
                        <div className="row small" style={{ gap: 6 }}><span className="mono muted">{v.ip}</span><CriticalityBadge value={v.criticality} /></div></td>
                      <td className="mono">{v.port}/tcp</td>
                      <td className="small">{v.product} <span className="mono">{v.version}</span></td>
                      <td className="small">{v.fix}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
      {data && isAdmin && <FeedUpload feed={data.feed} onDone={reload} />}
    </div>
  );
}
