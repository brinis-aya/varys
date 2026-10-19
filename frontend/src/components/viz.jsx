// Small hand-made visualisations: posture gauge, sparkline, risk ring.
import { useEffect, useId, useState } from "react";

const GRADE_COLOR = { A: "var(--pass)", B: "var(--pass)", C: "var(--warn)", D: "var(--warn)", F: "var(--fail)" };

export function Gauge({ score, grade, size = 230 }) {
  const [shown, setShown] = useState(0);
  useEffect(() => {
    const t = setTimeout(() => setShown(score ?? 0), 60);
    return () => clearTimeout(t);
  }, [score]);
  const r = size / 2 - 16;
  const c = 2 * Math.PI * r;
  const arc = 0.75; // 270 degree gauge
  const color = GRADE_COLOR[grade] || "var(--muted)";
  const ticks = Array.from({ length: 28 }, (_, i) => i);
  return (
    <div className="gauge" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <defs>
          <linearGradient id="gauge-g" x1="0" y1="1" x2="1" y2="0">
            <stop offset="0" stopColor={color} stopOpacity="0.55" />
            <stop offset="1" stopColor={color} />
          </linearGradient>
          <filter id="gauge-glow"><feGaussianBlur stdDeviation="4" /></filter>
        </defs>
        <g transform={`rotate(135 ${size / 2} ${size / 2})`}>
          {ticks.map((i) => {
            const a = (i / (ticks.length - 1)) * arc * 2 * Math.PI;
            const x1 = size / 2 + Math.cos(a) * (r + 10);
            const y1 = size / 2 + Math.sin(a) * (r + 10);
            const x2 = size / 2 + Math.cos(a) * (r + 14);
            const y2 = size / 2 + Math.sin(a) * (r + 14);
            return <line key={i} x1={x1} y1={y1} x2={x2} y2={y2} stroke="var(--border-strong)" strokeWidth="1.5" />;
          })}
          <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--panel-2)" strokeWidth="12"
            strokeDasharray={`${c * arc} ${c}`} strokeLinecap="round" />
          <circle className="gauge-arc" cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth="12"
            strokeDasharray={`${c * arc} ${c}`} strokeDashoffset={c * arc * (1 - shown / 100)} strokeLinecap="round"
            filter="url(#gauge-glow)" opacity="0.5" />
          <circle className="gauge-arc" cx={size / 2} cy={size / 2} r={r} fill="none" stroke="url(#gauge-g)" strokeWidth="12"
            strokeDasharray={`${c * arc} ${c}`} strokeDashoffset={c * arc * (1 - shown / 100)} strokeLinecap="round" />
        </g>
      </svg>
      <div className="score">
        <div className="num">{score ?? "—"}</div>
        <div className="grade" style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
          {grade ? `GRADE ${grade}` : "NO DATA"}
        </div>
      </div>
    </div>
  );
}

export function Sparkline({ values, width = 110, height = 34, color = "var(--primary)" }) {
  const id = "sp" + useId().replace(/:/g, "");
  if (!values || values.length < 2) return null;
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const span = max - min || 1;
  const pts = values.map((v, i) => [(i / (values.length - 1)) * width, height - ((v - min) / span) * (height - 4) - 2]);
  const d = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(" ");
  return (
    <svg className="spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor={color} stopOpacity="0.35" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={`${d} L${width},${height} L0,${height} Z`} fill={`url(#${id})`} />
      <path d={d} fill="none" stroke={color} strokeWidth="1.8" strokeLinejoin="round" />
      <circle cx={pts[pts.length - 1][0]} cy={pts[pts.length - 1][1]} r="2.8" fill={color} />
    </svg>
  );
}

const RISK_COLOR = { critical: "var(--critical)", high: "var(--fail)", medium: "var(--warn)", low: "var(--primary)", info: "var(--pass)" };

export function RiskRing({ passed = 0, failed = 0, risk = "info", size = 46 }) {
  const total = passed + failed;
  const r = size / 2 - 4;
  const c = 2 * Math.PI * r;
  const share = total ? passed / total : 0;
  return (
    <svg className="ring" width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden="true">
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--fail-bg)" strokeWidth="5" />
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--pass)" strokeWidth="5" strokeLinecap="round"
        strokeDasharray={`${c * share} ${c}`} transform={`rotate(-90 ${size / 2} ${size / 2})`} />
      <circle cx={size / 2} cy={size / 2} r={r - 9} fill={RISK_COLOR[risk] || "var(--muted)"} opacity="0.9" />
    </svg>
  );
}
