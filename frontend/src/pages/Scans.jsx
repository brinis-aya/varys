import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../auth";
import ScanButtons from "../components/ScanButtons";
import { Empty, ErrorBox, fmtDate, Loading } from "../components/ui";
import { useApi } from "../hooks";
import { RunStatus } from "./Dashboard";

function duration(run) {
  if (!run.finished_at) return "";
  const s = Math.round((new Date(run.finished_at) - new Date(run.started_at)) / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

function Summary({ run }) {
  const s = run.summary;
  if (run.error) return <span style={{ color: "var(--fail)" }}>{run.error}</span>;
  if (!s) return <span className="muted">—</span>;
  if (run.kind === "network")
    return (
      <span>
        {s.hosts_up} hosts up · {s.open_ports} open ports · {s.passed} pass / {s.failed} fail
        {s.regressions > 0 && <strong style={{ color: "var(--fail)" }}> · {s.regressions} regression(s)</strong>}
        <span className="muted"> · {s.engine}</span>
        {s.note && <div className="small" style={{ color: "var(--warn)" }}>{s.note}</div>}
      </span>
    );
  return (
    <span>
      {s.agents} agents · {s.passed} pass / {s.failed} fail / {s.not_applicable} n/a
      {s.regressions > 0 && <strong style={{ color: "var(--fail)" }}> · {s.regressions} regression(s)</strong>}
      {s.agents_without_sentinelproof_policy?.length > 0 && (
        <div className="small muted">No SentinelProof policy on: {s.agents_without_sentinelproof_policy.join(", ")}</div>
      )}
    </span>
  );
}

export default function Scans() {
  const { isAdmin } = useAuth();
  const [pollFast, setPollFast] = useState(true);
  const { data, error, loading, reload } = useApi("/api/scans", { pollMs: pollFast ? 3000 : 15000 });
  const running = (data || []).some((r) => r.status === "running" || r.status === "queued");
  useEffect(() => {
    if (data) setPollFast(running);
  }, [data, running]);

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Operations</div>
          <h1>Scans</h1>
          <div className="muted small">
            Network scans and Wazuh collections run in the background; this page refreshes automatically.
          </div>
        </div>
        {isAdmin && <ScanButtons onStarted={() => reload()} />}
      </div>
      <div className="alert info small">
        Scan only networks you own or are authorised to scan. Ranges outside private address space are refused.
        Automatic re-checks are configured in <Link to="/settings">Settings → Schedules</Link>.
      </div>
      <div className="card">
        <ErrorBox error={error} onRetry={reload} />
        {loading && !data ? <Loading /> : !data?.length ? <Empty>No scan has been run yet.</Empty> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>#</th><th>Kind</th><th>Target</th><th>Status</th><th>Started</th><th>Duration</th><th>By</th><th>Result</th></tr></thead>
              <tbody>
                {data.map((r) => (
                  <tr key={r.id}>
                    <td>{r.id}</td>
                    <td>{r.kind === "network" ? "Network" : "Wazuh SCA"}</td>
                    <td className="mono">{r.target || "all agents"}</td>
                    <td><RunStatus status={r.status} /></td>
                    <td className="small">{fmtDate(r.started_at)}</td>
                    <td className="small">{duration(r)}</td>
                    <td className="small muted">{r.triggered_by}</td>
                    <td className="small">
                      <Summary run={r} />
                      {r.status === "finished" && <div><Link to={`/evidence?scan_run_id=${r.id}`} className="small">evidence of this run →</Link></div>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
