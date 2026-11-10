import { useEffect, useRef } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useAuth } from "../auth";
import HashArt from "../components/HashArt";
import Icon from "../components/icons";
import ScanButtons from "../components/ScanButtons";
import { DriftBadge, Empty, ErrorBox, fmtDate, Loading, SeverityBadge, shortHash, StatusBadge } from "../components/ui";
import { Gauge, Sparkline } from "../components/viz";
import { useApi } from "../hooks";
import { ScoreBar } from "../components/fix";
import { useT } from "../i18n";

function greeting() {
  const h = new Date().getHours();
  return h < 5 ? "Good night" : h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
}

function EvidenceChain({ chain, verify }) {
  const navigate = useNavigate();
  const ref = useRef(null);
  useEffect(() => {
    if (ref.current) ref.current.scrollLeft = ref.current.scrollWidth; // newest record in view
  }, [chain]);
  if (!chain?.length) return <Empty>No evidence yet. The first scan starts the chain.</Empty>;
  return (
    <>
      <div className="chain" ref={ref} aria-label="Latest evidence records, each linked to the previous one by its hash">
        {chain.map((b, i) => (
          <div key={b.id} style={{ display: "contents" }}>
            {i > 0 && <span className="link" title="prev_hash = hash of the previous record" />}
            <div className={`block ${b.result === "pass" ? "pass" : b.result === "fail" ? "fail" : "other"}`}
              style={{ animationDelay: `${i * 40}ms` }} onClick={() => navigate(`/evidence/${b.id}`)}
              title={`${b.check_id} on ${b.device}\n${b.content_hash}`}>
              <div className="id">{b.id.replace("ev_", "#")}<span className="dot" /></div>
              <HashArt hash={b.content_hash} size={30} />
              <div>{shortHash(b.content_hash)}</div>
            </div>
          </div>
        ))}
      </div>
      <div className="row small muted">
        {verify ? (
          <span className={`seal ${verify.valid ? "ok" : "bad"}`}>
            <Icon name={verify.valid ? "shield" : "alert"} />
            {verify.valid ? `Chain intact · ${verify.total_records} records verified` : "Integrity problem detected"}
          </span>
        ) : <span className="spinner" style={{ width: 16, height: 16 }} />}
        <span className="spacer" />
        <span>Head <span className="mono">{shortHash(verify?.head_hash)}</span></span>
      </div>
    </>
  );
}

function Trend({ trend }) {
  if (!trend || trend.length < 2) {
    return <div className="small muted" style={{ padding: "18px 0" }}>The pass-rate trend appears after scans on two different days.</div>;
  }
  const data = trend.map((t) => ({ ...t, day: t.date.slice(5) }));
  return (
    <div style={{ height: 120 }}>
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 6, right: 4, left: -28, bottom: 0 }}>
          <defs>
            <linearGradient id="trend-g" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="var(--rose)" stopOpacity="0.45" />
              <stop offset="1" stopColor="var(--rose)" stopOpacity="0" />
            </linearGradient>
          </defs>
          <XAxis dataKey="day" tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
          <YAxis domain={[0, 100]} tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={{ background: "var(--panel-solid)", border: "1px solid var(--border-strong)", borderRadius: 10 }}
            formatter={(v) => [`${v}%`, "pass rate"]} />
          <Area type="monotone" dataKey="rate" stroke="var(--rose)" strokeWidth={2} fill="url(#trend-g)" />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export default function Dashboard() {
  const { user, isAdmin } = useAuth();
  const navigate = useNavigate();
  const { data, error, loading, reload } = useApi("/api/summary", { pollMs: 15000 });
  const verify = useApi("/api/evidence/verify", { pollMs: 60000 });
  const { t } = useT();

  if (loading && !data) return <Loading />;
  const trend = data?.trend || [];
  const failSeries = trend.map((t) => t.fail);
  const passSeries = trend.map((t) => t.pass);
  const rateSeries = trend.map((t) => t.rate);
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Security posture · live</div>
          <h1>{greeting()}, {user?.username}</h1>
          <div className="muted small">
            Last completed scan: {data?.last_scan_at ? fmtDate(data.last_scan_at) : "never"}
          </div>
        </div>
        {isAdmin && <ScanButtons onStarted={() => navigate("/scans")} />}
      </div>
      <ErrorBox error={error} onRetry={reload} />
      {data && (
        <>
          <div className="grid hero">
            <div className="card hero-gauge" style={{ display: "grid", placeItems: "center", gap: 6 }}>
              <div className="eyebrow" style={{ justifySelf: "start" }}>{t("Posture score")}</div>
              <Gauge score={data.posture.score} grade={data.posture.grade} />
              <div className="small muted" style={{ textAlign: "center", maxWidth: 280 }}>
                Share of passing checks, weighted by severity: one critical failure weighs as much as ten low ones.
              </div>
            </div>
            <div className="card accent stack" style={{ gap: 12 }}>
              <div className="row">
                <div>
                  <div className="eyebrow">Evidence chain</div>
                  <h2 style={{ margin: "4px 0 0" }}>Every check, sealed and linked</h2>
                </div>
                <span className="spacer" />
                <Link to="/evidence" className="small">Open the evidence log →</Link>
              </div>
              <EvidenceChain chain={data.chain} verify={verify.data} />
              <div>
                <div className="eyebrow" style={{ marginBottom: 4 }}>Pass rate per day</div>
                <Trend trend={trend} />
              </div>
            </div>
          </div>

          <div className="grid stats">
            <div className="card stat tone tone-4">
              <span className="hex">#003447</span>
              <div className="label">{t("Devices")}</div>
              <div className="value">{data.devices.total}</div>
              <div className="sub">{data.devices.up} online · {data.devices.wazuh_agents} Wazuh agents</div>
            </div>
            <div className="card stat tone tone-5">
              <span className="hex">#E34B26</span>
              <div className="label">{t("At risk")}</div>
              <div className="value">{data.devices.at_risk}</div>
              <div className="sub">{data.risky_ports} high-risk open ports</div>
            </div>
            <div className="card stat tone tone-2">
              <span className="hex">#49747F</span>
              <div className="label">{t("Checks passed")}</div>
              <div className="value">{data.checks.pass}</div>
              <div className="sub">pass rate {rateSeries.at(-1) ?? "—"}% today</div>
              <Sparkline values={passSeries} color="currentColor" />
            </div>
            <div className="card stat tone tone-3">
              <span className="hex">#CDBBB9</span>
              <div className="label">{t("Checks failed")}</div>
              <div className="value">{data.checks.fail}</div>
              <div className="sub"><Link to="/evidence?result=fail">See failed evidence →</Link></div>
              <Sparkline values={failSeries} color="currentColor" />
            </div>
            <div className="card stat tone tone-1">
              <span className="hex">#F4EFEE</span>
              <div className="label">{t("Evidence records")}</div>
              <div className="value">{data.evidence_total}</div>
              <div className="sub">hashed · chained · immutable</div>
            </div>
          </div>

          <div className="grid two">
            <div className="card stack" style={{ gap: 10 }}>
              <div className="row"><h2 style={{ margin: 0 }}>{t("Compliance")}</h2><span className="spacer" /><Link to="/compliance" className="small">{t("See compliance →")}</Link></div>
              {data.compliance.map((f) => (
                <div key={f.id} className="row" style={{ flexWrap: "nowrap" }}>
                  <span style={{ minWidth: 150 }}>{f.name}</span><ScoreBar score={f.score} />
                  <span className="mono small" style={{ minWidth: 40, textAlign: "end" }}>{f.score ?? "—"}%</span>
                </div>
              ))}
            </div>
            <div className="card stack" style={{ gap: 10 }}>
              <div className="row"><h2 style={{ margin: 0 }}>{t("Open fixes")}</h2><span className="spacer" /><Link to="/remediation" className="small">{t("See the fix list →")}</Link></div>
              <div className="row" style={{ gap: 28 }}>
                <div><div className="fw-score" style={{ color: data.remediation.open ? "var(--fail)" : "var(--pass)" }}>{data.remediation.open}</div><div className="small muted">{t("Open")}</div></div>
                <div><Link to="/remediation?filter=overdue"><div className="fw-score" style={{ color: data.remediation.overdue ? "var(--warn)" : undefined }}>{data.remediation.overdue}</div></Link><div className="small muted">{t("Overdue")}</div></div>
                <div><div className="fw-score">{data.remediation.accepted_risk}</div><div className="small muted">{t("Accepted risk")}</div></div>
                <div><div className="fw-score" style={{ color: "var(--pass)" }}>{data.remediation.fixed}</div><div className="small muted">{t("Fixed")}</div></div>
              </div>
            </div>
          </div>

          <div className="grid two">
            <div className="card">
              <h2>{t("Most urgent failed checks")}</h2>
              {data.top_failures.length === 0 ? (
                <Empty><div className="empty-icon">🛡</div>No failed checks. Everything passes.</Empty>
              ) : (
                <div className="table-wrap">
                  <table>
                    <tbody>
                      {data.top_failures.map((f) => (
                        <tr key={f.id} className="clickable" onClick={() => navigate(`/evidence/${f.id}`)}>
                          <td style={{ width: 90 }}><SeverityBadge severity={f.severity} /></td>
                          <td>
                            <div>{f.title}</div>
                            <div className="small muted mono">{f.check_id}</div>
                          </td>
                          <td style={{ textAlign: "right" }}>
                            <Link to={`/devices/${f.device_id}`} onClick={(e) => e.stopPropagation()}>
                              {f.device_name || f.device_ip}
                            </Link>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
            <div className="stack">
              <div className="card">
                <h2>{t("Recent changes (drift)")}</h2>
                {data.recent_drift.length === 0 ? (
                  <Empty>No pass/fail change detected yet.</Empty>
                ) : (
                  <table>
                    <tbody>
                      {data.recent_drift.map((e) => (
                        <tr key={e.id} className="clickable" onClick={() => navigate(`/evidence/${e.id}`)}>
                          <td><DriftBadge drift={e.drift} /></td>
                          <td>{e.title}<div className="small muted">{e.device_name || e.device_ip}</div></td>
                          <td className="small muted">{fmtDate(e.collected_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
              <div className="card">
                <h2>{t("Latest runs")}</h2>
                <table>
                  <tbody>
                    {["network", "wazuh"].map((k) => {
                      const r = data.last_runs[k];
                      return (
                        <tr key={k}>
                          <td>{k === "wazuh" ? "Server checks (Wazuh)" : "Network scan"}</td>
                          <td>{r ? <RunStatus status={r.status} /> : <span className="muted">never run</span>}</td>
                          <td className="small muted">{r ? fmtDate(r.finished_at || r.started_at) : ""}</td>
                          <td className="small">
                            {r?.summary ? `${r.summary.passed} pass · ${r.summary.failed} fail`
                              : r?.error ? <span style={{ color: "var(--fail)" }}>{r.error.slice(0, 60)}</span> : ""}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                <div style={{ marginTop: 10 }}><Link to="/scans" className="small">All scan runs →</Link></div>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}

export function RunStatus({ status }) {
  const cls = { finished: "pass", failed: "fail", running: "warn", queued: "na" }[status] || "na";
  return <span className={`badge ${cls}`}>{status}</span>;
}

export { StatusBadge };
