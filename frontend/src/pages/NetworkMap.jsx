import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Empty, ErrorBox, Loading } from "../components/ui";
import { useApi } from "../hooks";

// F20: live network map drawn as a radar. Each subnet owns a sector; the more urgent a
// device, the closer it sits to the centre (ring 1 = critical exposure or failed checks).
const RISK_COLOR = { critical: "#e34b26", high: "#f07a55", medium: "#e9b04f", low: "#8fb3bb", info: "#7cc6b3" };
const RISK_RING = { critical: 1, high: 1, medium: 2, low: 3, info: 3 };
const TYPE_GLYPH = { server: "▣", workstation: "▭", network: "◈", unknown: "●" };
const SIZE = 760;
const C = SIZE / 2;
const RINGS = [0, 120, 215, 310];

function layout(subnets, colorBy) {
  const total = subnets.length || 1;
  const nodes = [];
  const sectors = [];
  subnets.forEach((s, si) => {
    const a0 = (si / total) * 2 * Math.PI - Math.PI / 2;
    const a1 = ((si + 1) / total) * 2 * Math.PI - Math.PI / 2;
    sectors.push({ subnet: s.subnet, a0, a1, count: s.devices.length });
    const byRing = { 1: [], 2: [], 3: [] };
    s.devices.forEach((d) => {
      let ring = RISK_RING[d.risk] || 3;
      if (d.failed > 0) ring = Math.min(ring, d.failed >= 3 ? 1 : 2);
      if (d.status !== "up") ring = 3;
      byRing[ring].push(d);
    });
    Object.entries(byRing).forEach(([ring, list]) => {
      list.forEach((d, i) => {
        const pad = total > 1 ? 0.12 : 0;
        const a = a0 + pad + ((i + 0.5) / list.length) * (a1 - a0 - 2 * pad) + (Number(ring) % 2 ? 0 : 0.08);
        const r = RINGS[Number(ring)] - 35;
        const color = d.status !== "up" ? "#6f8a91"
          : colorBy === "checks" ? (d.failed > 0 ? "#e34b26" : "#7cc6b3") : RISK_COLOR[d.risk] || RISK_COLOR.info;
        nodes.push({ ...d, x: C + Math.cos(a) * r, y: C + Math.sin(a) * r, color, urgent: d.status === "up" && Number(ring) === 1 });
      });
    });
  });
  return { nodes, sectors };
}

export default function NetworkMap() {
  const navigate = useNavigate();
  const { data, error, loading, reload } = useApi("/api/network/map", { pollMs: 10000 });
  const [hover, setHover] = useState(null);
  const [colorBy, setColorBy] = useState("risk");
  const geo = useMemo(() => (data ? layout(data.subnets, colorBy) : null), [data, colorBy]);

  if (loading && !data) return <Loading />;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Live · refreshed every 10 s</div>
          <h1>Network radar</h1>
          <div className="muted small">The closer to the centre, the more urgent. Click a device to open it.</div>
        </div>
        <select value={colorBy} onChange={(e) => setColorBy(e.target.value)}>
          <option value="risk">Colour by port exposure</option>
          <option value="checks">Colour by failed checks</option>
        </select>
      </div>
      <ErrorBox error={error} onRetry={reload} />
      <div className="card accent">
        <div className="map-legend" style={{ marginBottom: 12 }}>
          {colorBy === "risk"
            ? Object.entries(RISK_COLOR).map(([k, c]) => <span key={k}><span className="dot" style={{ background: c }} />{k}</span>)
            : (<><span><span className="dot" style={{ background: "#7cc6b3" }} />all checks pass</span><span><span className="dot" style={{ background: "#e34b26" }} />failed checks</span></>)}
          <span><span className="dot" style={{ background: "#6f8a91" }} />offline</span>
          <span>▣ server · ▭ workstation · ◈ network · dashed ring = Wazuh agent</span>
        </div>
        {!geo || geo.nodes.length === 0 ? (
          <Empty>No devices yet. Run a network scan first.</Empty>
        ) : (
          <div className="map-wrap" style={{ position: "relative", display: "flex", justifyContent: "center" }}>
            <svg viewBox={`-90 -10 ${SIZE + 180} ${SIZE + 20}`} style={{ width: "100%", maxWidth: 900, height: "auto" }} role="img" aria-label="Network radar">
              <defs>
                <radialGradient id="radar-bg">
                  <stop offset="0" stopColor="var(--primary)" stopOpacity="0.10" />
                  <stop offset="1" stopColor="var(--primary)" stopOpacity="0" />
                </radialGradient>
                <linearGradient id="sweep-g" x1="0" y1="0" x2="1" y2="0">
                  <stop offset="0" stopColor="var(--primary)" stopOpacity="0" />
                  <stop offset="1" stopColor="var(--primary)" stopOpacity="0.22" />
                </linearGradient>
              </defs>
              <circle cx={C} cy={C} r={RINGS[3]} fill="url(#radar-bg)" />
              {RINGS.slice(1).map((r, i) => (
                <g key={r}>
                  <circle cx={C} cy={C} r={r} fill="none" stroke="var(--border-strong)" strokeDasharray={i === 2 ? "0" : "3 6"} />
                  <text x={C + 6} y={C - r + 14} fontSize="11" fill="var(--muted)" fontFamily="var(--font-mono)">
                    {["URGENT", "WATCH", "OK"][i]}
                  </text>
                </g>
              ))}
              {geo.sectors.length > 1 && geo.sectors.map((s) => (
                <line key={s.subnet} x1={C} y1={C} x2={C + Math.cos(s.a0) * RINGS[3]} y2={C + Math.sin(s.a0) * RINGS[3]}
                  stroke="var(--border-strong)" />
              ))}
              {geo.sectors.map((s) => {
                const am = (s.a0 + s.a1) / 2;
                return (
                  <text key={`t${s.subnet}`} x={C + Math.cos(am) * (RINGS[3] + 24)} y={C + Math.sin(am) * (RINGS[3] + 24)}
                    textAnchor="middle" fontSize="12" fill="var(--muted)" fontFamily="var(--font-mono)">
                    {s.subnet} ({s.count})
                  </text>
                );
              })}
              <g className="radar-sweep" style={{ transformOrigin: `${C}px ${C}px` }}>
                <path d={`M${C},${C} L${C + RINGS[3]},${C} A${RINGS[3]},${RINGS[3]} 0 0,0 ${C + Math.cos(-0.35) * RINGS[3]},${C + Math.sin(-0.35) * RINGS[3]} Z`}
                  fill="url(#sweep-g)" />
                <line x1={C} y1={C} x2={C + RINGS[3]} y2={C} stroke="var(--primary)" strokeOpacity="0.7" />
              </g>
              {geo.nodes.map((n) => (
                <line key={`l${n.id}`} x1={C} y1={C} x2={n.x} y2={n.y} stroke={n.color} strokeOpacity="0.12" />
              ))}
              <circle cx={C} cy={C} r="24" fill="var(--panel-solid)" stroke="var(--primary)" strokeWidth="2" />
              <text x={C} y={C + 5} textAnchor="middle" fontSize="15" fill="var(--primary)">◎</text>
              {geo.nodes.map((n) => (
                <g key={n.id} style={{ cursor: "pointer" }} onClick={() => navigate(`/devices/${n.id}`)}
                  onMouseEnter={() => setHover(n)} onMouseLeave={() => setHover(null)}>
                  {n.urgent && <circle className="node-pulse" cx={n.x} cy={n.y} r="15" fill={n.color} />}
                  {n.wazuh && <circle cx={n.x} cy={n.y} r="21" fill="none" stroke="var(--violet)" strokeWidth="1.6" strokeDasharray="3 3" />}
                  <circle cx={n.x} cy={n.y} r="15" fill={n.color} stroke="var(--panel-solid)" strokeWidth="2.5" />
                  <text x={n.x} y={n.y + 4.5} textAnchor="middle" fontSize="12" fill="#003447">{TYPE_GLYPH[n.type] || "●"}</text>
                  <text x={n.x} y={n.y + 36} textAnchor="middle" fontSize="12" fill="var(--text)" fontWeight="600">
                    {n.name.length > 18 ? n.name.slice(0, 17) + "…" : n.name}
                  </text>
                </g>
              ))}
            </svg>
            {hover && (
              <div className="card small" style={{ position: "absolute", top: 12, right: 12, pointerEvents: "none", minWidth: 220, zIndex: 2 }}>
                <strong style={{ fontFamily: "var(--font-display)", fontSize: "1rem" }}>{hover.name}</strong>
                <div className="mono muted">{hover.ip}</div>
                <div style={{ marginTop: 6 }}>{hover.os || hover.type} · {hover.status === "up" ? "online" : "offline"}</div>
                <div>Open ports: <span className="mono">{hover.ports.join(", ") || "none"}</span></div>
                <div>Failed checks: <strong style={{ color: hover.failed ? "var(--fail)" : "var(--pass)" }}>{hover.failed}</strong></div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
