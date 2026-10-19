import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ErrorBox, Loading, SeverityBadge } from "../components/ui";
import { useApi } from "../hooks";

// F21: every check mapped to a CIS standard reference.
export default function Checks() {
  const { data, error, loading, reload } = useApi("/api/checks");
  const [source, setSource] = useState("");
  const [q, setQ] = useState("");
  const rows = useMemo(
    () =>
      (data || []).filter(
        (c) => (!source || c.source === source) && (!q || `${c.check_id} ${c.title} ${c.standard_control}`.toLowerCase().includes(q.toLowerCase()))
      ),
    [data, source, q]
  );
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Mapped to CIS</div>
          <h1>Check catalogue</h1>
          <div className="muted small">What SentinelProof verifies, and the standard control each check maps to.</div>
        </div>
      </div>
      <div className="card stack">
        <div className="row">
          <input placeholder="Search…" value={q} onChange={(e) => setQ(e.target.value)} />
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="">All sources</option>
            <option value="network">Network rules</option>
            <option value="wazuh_sca">Server checks (Wazuh SCA)</option>
          </select>
          <span className="muted small">{rows.length} checks</span>
        </div>
        <ErrorBox error={error} onRetry={reload} />
        {loading && !data ? <Loading /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Check</th><th>Platform</th><th>Severity</th><th>Standard</th><th>Expected</th></tr></thead>
              <tbody>
                {rows.map((c) => (
                  <tr key={c.id}>
                    <td className="mono"><Link to={`/evidence?check_id=${encodeURIComponent(c.check_id)}`}>{c.check_id}</Link></td>
                    <td>
                      {c.title}
                      {c.rationale && <div className="small muted">{c.rationale}</div>}
                      {c.description && <div className="small muted">{c.description}</div>}
                    </td>
                    <td className="small">{c.platform}</td>
                    <td><SeverityBadge severity={c.severity} /></td>
                    <td className="small">{c.standard_ref}<div><strong>{c.standard_control}</strong></div></td>
                    <td className="mono small">{c.expected_value}</td>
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
