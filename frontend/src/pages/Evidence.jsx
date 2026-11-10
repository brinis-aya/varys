import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api, download } from "../api";
import HashArt from "../components/HashArt";
import { DriftBadge, Empty, ErrorBox, Loading, Pagination, shortHash, StatusBadge } from "../components/ui";
import { useApi } from "../hooks";
import { AnchorTable } from "./SettingsExtra";

export function EvidenceTable({ items }) {
  const navigate = useNavigate();
  if (!items.length) return <Empty>No evidence matches these filters.</Empty>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th></th><th>ID</th><th>Collected (UTC)</th><th>Device</th><th>Check</th><th>Result</th><th>Change</th><th>Hash</th>
          </tr>
        </thead>
        <tbody>
          {items.map((e) => (
            <tr key={e.id} className="clickable" onClick={() => navigate(`/evidence/${e.id}`)}>
              <td style={{ width: 34 }}><HashArt hash={e.content_hash} size={26} /></td>
              <td className="mono">{e.id}</td>
              <td className="small">{e.collected_at.replace("T", " ").replace("Z", "")}</td>
              <td>{e.device_name || e.device_ip}<div className="small muted mono">{e.device_ip}</div></td>
              <td>{e.title}<div className="small muted">{e.check_id} · {e.source === "network" ? "network" : "Wazuh SCA"}</div></td>
              <td><StatusBadge result={e.result} /></td>
              <td><DriftBadge drift={e.drift} /></td>
              <td className="mono small muted">{shortHash(e.content_hash)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const FILTER_KEYS = ["date_from", "date_to", "device_id", "result", "source", "drift", "q", "check_id", "scan_run_id"];

export default function Evidence() {
  const [params, setParams] = useSearchParams();
  const filters = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k) || ""]));
  const page = Number(params.get("page") || 1);
  const [exporting, setExporting] = useState(null);
  const [exportError, setExportError] = useState(null);
  const devices = useApi("/api/devices");
  const [verify, setVerify] = useState({ data: null, error: null, loading: false });

  async function runVerify() {
    setVerify({ data: null, error: null, loading: true });
    try {
      setVerify({ data: await api("/api/evidence/verify"), error: null, loading: false });
    } catch (e) {
      setVerify({ data: null, error: e, loading: false });
    }
  }
  const { data, error, loading, reload } = useApi("/api/evidence", {
    params: { ...filters, page, page_size: 50 },
  });

  function set(k, v) {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    next.delete("page");
    setParams(next);
  }

  function lastDays(n) {
    const next = new URLSearchParams(params);
    const d = new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
    next.set("date_from", d);
    next.delete("date_to");
    next.delete("page");
    setParams(next);
  }

  async function doExport(format) {
    setExporting(format);
    setExportError(null);
    try {
      const { date_from, date_to, device_id, result, source } = filters;
      await download("/api/evidence/export", { format, date_from, date_to, device_id, result, source }, `evidence.${format}`);
    } catch (e) {
      setExportError(e);
    } finally {
      setExporting(null);
    }
  }

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Immutable · hashed · chained</div>
          <h1>Evidence log</h1>
          <div className="muted small">
            Every check leaves one immutable, timestamped record with a SHA-256 hash chained to the previous record.
          </div>
        </div>
        <div className="row">
          <button onClick={runVerify} disabled={verify.loading}>{verify.loading ? "Verifying…" : "Verify integrity"}</button>
          <button onClick={() => doExport("csv")} disabled={!!exporting}>{exporting === "csv" ? "Exporting…" : "Export CSV"}</button>
          <button className="primary" onClick={() => doExport("pdf")} disabled={!!exporting}>{exporting === "pdf" ? "Exporting…" : "Export PDF"}</button>
        </div>
      </div>
      <ErrorBox error={exportError} />
      {verify.error && <ErrorBox error={verify.error} />}
      {verify.data && (
        <div className={`alert ${verify.data.valid ? "ok" : "error"}`}>
          {verify.data.valid
            ? `Integrity verified: all ${verify.data.total_records} records match their hash and the chain is unbroken.`
            : `Integrity problem: ${verify.data.tampered_records.length} record(s) do not match their hash (${verify.data.tampered_records.map((i) => "ev_" + String(i).padStart(6, "0")).join(", ")}), ${verify.data.broken_links.length} broken chain link(s).`}
        </div>
      )}
      <div className="card stack">
        <div className="row">
          <label>From<input type="date" value={filters.date_from.slice(0, 10)} onChange={(e) => set("date_from", e.target.value)} /></label>
          <label>To<input type="date" value={filters.date_to.slice(0, 10)} onChange={(e) => set("date_to", e.target.value)} /></label>
          <label>Device
            <select value={filters.device_id} onChange={(e) => set("device_id", e.target.value)}>
              <option value="">All devices</option>
              {(devices.data || []).map((d) => <option key={d.id} value={d.id}>{d.wazuh_agent_name || d.hostname || d.ip} ({d.ip})</option>)}
            </select>
          </label>
          <label>Result
            <select value={filters.result} onChange={(e) => set("result", e.target.value)}>
              <option value="">All</option><option value="pass">Pass</option><option value="fail">Fail</option>
              <option value="not_applicable">Not applicable</option><option value="error">Error</option>
            </select>
          </label>
          <label>Source
            <select value={filters.source} onChange={(e) => set("source", e.target.value)}>
              <option value="">All</option><option value="network">Network scan</option><option value="wazuh_sca">Wazuh SCA</option>
            </select>
          </label>
          <label>Change
            <select value={filters.drift} onChange={(e) => set("drift", e.target.value)}>
              <option value="">All</option><option value="pass_to_fail">Pass → Fail</option><option value="fail_to_pass">Fail → Pass</option>
              <option value="new">First check</option><option value="unchanged">Unchanged</option>
            </select>
          </label>
          <label>Search<input value={filters.q} onChange={(e) => set("q", e.target.value)} placeholder="title, device, check id" /></label>
        </div>
        <div className="row small">
          <span className="muted">Quick range:</span>
          <button className="link" onClick={() => lastDays(1)}>24 h</button>
          <button className="link" onClick={() => lastDays(7)}>7 days</button>
          <button className="link" onClick={() => lastDays(30)}>30 days</button>
          <button className="link" onClick={() => setParams(new URLSearchParams())}>Clear filters</button>
        </div>
        <ErrorBox error={error} onRetry={reload} />
        {loading && !data ? <Loading /> : data && (
          <>
            <EvidenceTable items={data.items} />
            <Pagination page={data.page} pageSize={data.page_size} total={data.total}
              onPage={(p) => { const n = new URLSearchParams(params); n.set("page", p); setParams(n); }} />
          </>
        )}
      </div>
      <AnchorsCard />
      <div className="muted small">Evidence timestamps are UTC (ISO 8601).</div>
    </div>
  );
}

function AnchorsCard() {
  const anchors = useApi("/api/anchors");
  return (
    <div className="card">
      <h2>External anchors</h2>
      <div className="small muted" style={{ marginBottom: 8 }}>
        Copies of the chain head kept outside Varys (timestamp authority, e-mail). An anchor stays valid only if the
        history up to it was never rewritten. Configure them in Settings → Anchoring &amp; summary.
      </div>
      <AnchorTable anchors={anchors} />
    </div>
  );
}
