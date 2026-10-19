import { useEffect, useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import Markdown from "../components/Markdown";
import { Empty, ErrorBox, fmtDate, Loading } from "../components/ui";
import { useApi } from "../hooks";

export default function Reports() {
  const { isAdmin } = useAuth();
  const { data: reports, error, loading, reload } = useApi("/api/reports");
  const status = useApi("/api/reports/ai/status");
  const [selected, setSelected] = useState(null);
  const [days, setDays] = useState(30);
  const [busy, setBusy] = useState(false);
  const [genError, setGenError] = useState(null);
  const [showInput, setShowInput] = useState(false);

  useEffect(() => {
    if (reports?.length && !selected) setSelected(reports[0]);
  }, [reports, selected]);

  async function generate() {
    setBusy(true);
    setGenError(null);
    try {
      const r = await api("/api/reports/ai", { method: "POST", body: { days: Number(days) } });
      setSelected(r);
      reload();
    } catch (e) {
      setGenError(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">For managers & auditors</div>
          <h1>Reports</h1>
          <div className="muted small">
            Plain-language summary of the results for managers and auditors.{" "}
            {status.data && (status.data.configured
              ? `Written by ${status.data.model}.`
              : "No AI key configured: a deterministic summary is generated instead.")}
          </div>
        </div>
        {isAdmin && (
          <div className="row">
            <select value={days} onChange={(e) => setDays(e.target.value)}>
              <option value={7}>Last 7 days</option>
              <option value={30}>Last 30 days</option>
              <option value={90}>Last 90 days</option>
            </select>
            <button className="primary" onClick={generate} disabled={busy}>{busy ? "Writing report…" : "Generate report"}</button>
          </div>
        )}
      </div>
      <div className="alert info small">
        Privacy: only check titles, results, severities and device names are sent to the AI service — never IP
        addresses, raw outputs, passwords or settings. The exact data sent is stored with each report.
      </div>
      <ErrorBox error={genError || error} />
      <div className="grid" style={{ gridTemplateColumns: "minmax(200px, 260px) 1fr", alignItems: "start" }}>
        <div className="card">
          <h3>History</h3>
          {loading && !reports ? <Loading /> : !reports?.length ? <Empty>No report yet.</Empty> : (
            <div className="stack" style={{ gap: 6 }}>
              {reports.map((r) => (
                <button key={r.id} onClick={() => setSelected(r)} className={selected?.id === r.id ? "primary" : ""} style={{ textAlign: "left" }}>
                  #{r.id} · {fmtDate(r.created_at)}
                  <div className="small" style={{ opacity: 0.8 }}>{r.used_fallback ? "deterministic" : r.model}</div>
                </button>
              ))}
            </div>
          )}
        </div>
        <div className="card">
          {!selected ? <Empty>Select or generate a report.</Empty> : (
            <>
              <div className="row small muted">
                <span>Period {selected.period_from} → {selected.period_to}</span>
                <span className="spacer" />
                <span>by {selected.created_by}</span>
                <button className="link" onClick={() => setShowInput((v) => !v)}>{showInput ? "Hide" : "Show"} data sent</button>
                <button className="link" onClick={() => window.print()}>Print</button>
              </div>
              {showInput && <pre className="raw">{selected.input_summary}</pre>}
              <Markdown text={selected.content} />
            </>
          )}
        </div>
      </div>
    </div>
  );
}
