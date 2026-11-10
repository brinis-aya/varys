// Public, read-only auditor view reached through an expiring share link (no account).
import { useState } from "react";
import { useParams } from "react-router-dom";
import { api, download } from "../api";
import HashArt from "../components/HashArt";
import { LogoMark } from "../components/icons";
import Icon from "../components/icons";
import { Empty, ErrorBox, fmtDate, Loading, Pagination, shortHash, StatusBadge } from "../components/ui";
import { Gauge } from "../components/viz";
import { useApi } from "../hooks";
import { LanguagePicker, useT } from "../i18n";
import { useTheme } from "../theme";
import { ControlsTable, FrameworkCards } from "./Compliance";

function EvidenceDetailModal({ base, id, onClose }) {
  const { data, error, loading } = useApi(`${base}/evidence/${id}`);
  const { t } = useT();
  return (
    <div className="palette-backdrop" onClick={onClose}>
      <div className="card stack share-modal" onClick={(e) => e.stopPropagation()}>
        <div className="row"><h2 style={{ margin: 0 }} className="mono">{id}</h2><span className="spacer" /><button onClick={onClose}>{t("Close")}</button></div>
        <ErrorBox error={error} />
        {loading || !data ? <Loading /> : (
          <>
            <div className="row"><StatusBadge result={data.result} />
              <span className={`seal ${data.hash_valid ? "ok" : "bad"}`}><Icon name={data.hash_valid ? "shield" : "alert"} />{data.hash_valid ? "hash OK" : "hash mismatch"}</span></div>
            <dl className="kv">
              <dt>{t("Check")}</dt><dd>{data.title} <span className="mono small">({data.check_id})</span></dd>
              <dt>Standard</dt><dd>{data.standard_ref}</dd>
              <dt>{t("Device")}</dt><dd>{data.device_name} <span className="mono">{data.device_ip}</span></dd>
              <dt>Collected</dt><dd className="mono">{data.collected_at}</dd>
              <dt>Observed</dt><dd>{data.observed_value}</dd>
              <dt>Expected</dt><dd>{data.expected_value}</dd>
              <dt>Hash</dt><dd className="mono small" style={{ wordBreak: "break-all" }}>{data.content_hash}</dd>
              <dt>Previous</dt><dd className="mono small" style={{ wordBreak: "break-all" }}>{data.prev_hash}</dd>
            </dl>
          </>
        )}
      </div>
    </div>
  );
}

export default function SharedView() {
  useTheme();
  const { t } = useT();
  const { token } = useParams();
  const base = `/api/share/${token}`;
  const [page, setPage] = useState(1);
  const [result, setResult] = useState("");
  const [fw, setFw] = useState("iso27001");
  const [open, setOpen] = useState(null);
  const [verify, setVerify] = useState(null);
  const [busy, setBusy] = useState(null);
  const [err, setErr] = useState(null);
  const ov = useApi(base);
  const ev = useApi(`${base}/evidence`, { params: { page, page_size: 25, result } });

  if (ov.loading && !ov.data) return <Loading />;
  if (ov.error) {
    return (
      <div className="auth-screen"><div className="card auth-card stack">
        <div className="brand"><LogoMark size={40} /> Varys</div>
        <ErrorBox error={ov.error} />
      </div></div>
    );
  }
  const d = ov.data;
  const selected = d.compliance.find((f) => f.id === fw);

  async function runVerify() {
    setBusy("verify");
    setErr(null);
    try { setVerify(await api(`${base}/verify`)); } catch (e) { setErr(e); } finally { setBusy(null); }
  }
  async function exp(format) {
    setBusy(format);
    setErr(null);
    try { await download(`${base}/export`, { format }, `varys-evidence.${format}`); } catch (e) { setErr(e); } finally { setBusy(null); }
  }

  return (
    <div className="share-page">
      <header className="share-head">
        <div className="brand"><LogoMark size={34} /> <div>Varys<small>{t("Read-only auditor view")}</small></div></div>
        <span className="spacer" />
        <LanguagePicker compact />
      </header>
      <main className="stack share-main">
        <div className="page-head">
          <div>
            <div className="eyebrow">{d.link.label}</div>
            <h1>{d.organisation || "Varys"}</h1>
            <div className="small muted">{t("This link expires on {date}.", { date: fmtDate(d.link.expires_at) })}</div>
          </div>
          <div className="row">
            <button onClick={runVerify} disabled={!!busy}><span className="row" style={{ gap: 6 }}><Icon name="shield" size={15} /> {t("Verify integrity")}</span></button>
            <button className="primary" onClick={() => exp("pdf")} disabled={!!busy}>{busy === "pdf" ? "…" : t("Export PDF")}</button>
            <button onClick={() => exp("csv")} disabled={!!busy}>{busy === "csv" ? "…" : t("Export CSV")}</button>
          </div>
        </div>
        <ErrorBox error={err} />
        {verify && (
          <div className={`alert ${verify.valid ? "ok" : "error"}`}>
            {verify.valid ? `${t("Chain intact")}: ${verify.total_records} records, head ${shortHash(verify.head_hash)}`
              : `${t("Integrity problem detected")}: ${verify.tampered_records.length + verify.broken_links.length} record(s)`}
          </div>
        )}
        <div className="grid hero">
          <div className="card" style={{ display: "grid", placeItems: "center" }}>
            <div className="eyebrow" style={{ justifySelf: "start" }}>{t("Posture score")}</div>
            <Gauge score={d.posture.score} grade={d.posture.grade} />
            <div className="small muted">{d.devices} devices · {d.evidence_total} evidence records</div>
          </div>
          <div className="card stack">
            <h2 style={{ margin: 0 }}>{t("Compliance")}</h2>
            <FrameworkCards frameworks={d.compliance} selected={fw} onSelect={setFw} />
            <div className="small muted">{d.disclaimer}</div>
          </div>
        </div>
        {selected && selected.controls_covered > 0 && (
          <div className="card"><h2>{selected.name}</h2><ControlsTable framework={selected} linkEvidence={false} /></div>
        )}
        {d.anchors.length > 0 && (
          <div className="card">
            <h2>{t("Anchors")}</h2>
            <table><tbody>
              {d.anchors.map((a) => (
                <tr key={a.id}><td className="small">{fmtDate(a.created_at)}</td><td>{a.method === "tsa" ? "RFC 3161 timestamp" : "e-mail"}</td>
                  <td className="mono small">{a.record_count} records · {shortHash(a.head_hash)}</td></tr>
              ))}
            </tbody></table>
          </div>
        )}
        <div className="card stack">
          <div className="row">
            <h2 style={{ margin: 0 }}>{t("Evidence")}</h2><span className="spacer" />
            <select value={result} onChange={(e) => { setResult(e.target.value); setPage(1); }} style={{ width: "auto" }}>
              <option value="">{t("All")}</option><option value="pass">{t("Pass")}</option><option value="fail">{t("Fail")}</option>
            </select>
          </div>
          <ErrorBox error={ev.error} />
          {ev.loading && !ev.data ? <Loading /> : !ev.data?.items.length ? <Empty>—</Empty> : (
            <>
              <div className="table-wrap">
                <table>
                  <thead><tr><th></th><th>ID</th><th>Collected (UTC)</th><th>{t("Device")}</th><th>{t("Check")}</th><th>Result</th><th>Hash</th></tr></thead>
                  <tbody>
                    {ev.data.items.map((e) => (
                      <tr key={e.id} className="clickable" onClick={() => setOpen(e.id)}>
                        <td style={{ width: 34 }}><HashArt hash={e.content_hash} size={24} /></td>
                        <td className="mono">{e.id}</td>
                        <td className="small">{e.collected_at.replace("T", " ").replace("Z", "")}</td>
                        <td>{e.device_name || e.device_ip}</td>
                        <td>{e.title}<div className="small muted">{e.check_id} · {e.standard_ref}</div></td>
                        <td><StatusBadge result={e.result} /></td>
                        <td className="mono small muted">{shortHash(e.content_hash)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination page={page} pageSize={25} total={ev.data.total} onPage={setPage} />
            </>
          )}
        </div>
      </main>
      {open && <EvidenceDetailModal base={base} id={open} onClose={() => setOpen(null)} />}
    </div>
  );
}
