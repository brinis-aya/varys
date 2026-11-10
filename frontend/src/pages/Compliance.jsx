import { useState } from "react";
import { Link } from "react-router-dom";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ScoreBar } from "../components/fix";
import { Empty, ErrorBox, Loading, SeverityBadge } from "../components/ui";
import { useApi } from "../hooks";
import { useT } from "../i18n";

const COLORS = { iso27001: "var(--primary)", nis2: "var(--pass)", "dz-18-07": "var(--warn)" };

export function FrameworkCards({ frameworks, selected, onSelect }) {
  const { t } = useT();
  return (
    <div className="grid fw-cards">
      {frameworks.map((f) => (
        <button key={f.id} type="button" className={`card fw-card ${selected === f.id ? "selected" : ""}`}
          onClick={onSelect ? () => onSelect(f.id) : undefined} disabled={!onSelect}>
          <div className="eyebrow">{f.name}</div>
          <div className="fw-score" style={{ color: COLORS[f.id] }}>{f.score ?? "—"}<span>%</span></div>
          <ScoreBar score={f.score} />
          <div className="small muted">
            {f.controls_covered}/{f.controls_total} {t("covered")} · {f.controls_met} {t("fully met")}
          </div>
        </button>
      ))}
    </div>
  );
}

export function ControlsTable({ framework, linkEvidence = true }) {
  const { t } = useT();
  const [open, setOpen] = useState(null);
  return (
    <div className="table-wrap">
      <table>
        <thead><tr><th>{t("Control")}</th><th style={{ width: "34%" }}>{t("Score")}</th><th>{t("Pass")}</th><th>{t("Fail")}</th></tr></thead>
        <tbody>
          {framework.controls.map((c) => (
            <ControlRow key={c.id} c={c} open={open === c.id} onToggle={() => setOpen(open === c.id ? null : c.id)} linkEvidence={linkEvidence} t={t} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ControlRow({ c, open, onToggle, linkEvidence, t }) {
  return (
    <>
      <tr className={c.failing?.length ? "clickable" : ""} onClick={c.failing?.length ? onToggle : undefined}>
        <td><span className="mono">{c.id}</span> {c.name}
          <div className="small muted mono">{c.checks.join(" · ") || ""}</div></td>
        <td>
          {c.score === null ? <span className="small muted">{t("not covered yet")}</span> : (
            <div className="row" style={{ gap: 8, flexWrap: "nowrap" }}><ScoreBar score={c.score} /><span className="mono small">{c.score}%</span></div>
          )}
        </td>
        <td className="mono" style={{ color: "var(--pass)" }}>{c.passed}</td>
        <td className="mono" style={{ color: c.failed ? "var(--fail)" : undefined }}>{c.failed}{c.accepted_risk ? <span className="small muted"> ({c.accepted_risk} {t("Accepted risk").toLowerCase()})</span> : ""}</td>
      </tr>
      {open && (
        <tr className="detail-row">
          <td colSpan={4}>
            <div className="small muted" style={{ marginBottom: 6 }}>{t("Failing items")}</div>
            <table>
              <tbody>
                {c.failing.map((f) => (
                  <tr key={`${f.evidence_id}`}>
                    <td style={{ width: 90 }}><SeverityBadge severity={f.severity} /></td>
                    <td>{linkEvidence ? <Link to={`/evidence/${f.evidence_id}`}>{f.title}</Link> : f.title}
                      <div className="small muted mono">{f.check_id}</div></td>
                    <td>{f.device}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </td>
        </tr>
      )}
    </>
  );
}

function TrendChart({ trend, frameworks }) {
  const { t } = useT();
  if (!trend || trend.length < 2) return <div className="small muted">{t("Score over time")}: —</div>;
  const names = Object.fromEntries(frameworks.map((f) => [f.id, f.name]));
  return (
    <div style={{ height: 220 }} dir="ltr">
      <ResponsiveContainer>
        <LineChart data={trend} margin={{ top: 8, right: 12, left: -20, bottom: 0 }}>
          <CartesianGrid stroke="var(--border)" vertical={false} />
          <XAxis dataKey="date" tickFormatter={(d) => d.slice(5)} tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
          <YAxis domain={[0, 100]} tick={{ fill: "var(--muted)", fontSize: 11 }} axisLine={false} tickLine={false} />
          <Tooltip contentStyle={{ background: "var(--panel-solid)", border: "1px solid var(--border-strong)", borderRadius: 10 }}
            formatter={(v, k) => [v === null ? "—" : `${v}%`, names[k] || k]} />
          <Legend formatter={(k) => names[k] || k} />
          {frameworks.map((f) => (
            <Line key={f.id} type="monotone" dataKey={f.id} stroke={COLORS[f.id]} strokeWidth={2} dot={{ r: 3 }} connectNulls />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export default function Compliance() {
  const { t } = useT();
  const { data, error, loading, reload } = useApi("/api/compliance");
  const [sel, setSel] = useState("iso27001");
  if (loading && !data) return <Loading />;
  const fw = data?.frameworks.find((f) => f.id === sel);
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">ISO 27001 · NIS2 · Loi 18-07</div>
          <h1>{t("Compliance by framework")}</h1>
          <div className="muted small" style={{ maxWidth: 760 }}>{data?.disclaimer}</div>
        </div>
      </div>
      <ErrorBox error={error} onRetry={reload} />
      {data && (
        <>
          <FrameworkCards frameworks={data.frameworks} selected={sel} onSelect={setSel} />
          <div className="card">
            <h2>{t("Score over time")}</h2>
            <TrendChart trend={data.trend} frameworks={data.frameworks} />
          </div>
          {fw && (
            <div className="card stack">
              <div>
                <h2 style={{ marginBottom: 2 }}>{fw.name} — {t("Controls")}</h2>
                <div className="small muted">{fw.description}</div>
              </div>
              {fw.controls_covered === 0 ? <Empty>{t("not covered yet")}</Empty> : <ControlsTable framework={fw} />}
            </div>
          )}
        </>
      )}
    </div>
  );
}
