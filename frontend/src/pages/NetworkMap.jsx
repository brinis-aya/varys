import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Empty, ErrorBox, Loading } from "../components/ui";
import { useApi } from "../hooks";

// F20: live network map. Each /24 subnet is a hub; devices orbit around it.
const RISK_COLOR = { critical: "#7a0916", high: "#d92d20", medium: "#f79009", low: "#2f6fed", info: "#12a150" };
const TYPE_ICON = { server: "▣", workstation: "▭", network: "◈", unknown: "●" };

function layout(subnets) {
  const clusters = [];
  let x = 0;
  subnets.forEach((s) => {
    const n = s.devices.length;
    const radius = Math.max(120, Math.min(340, 40 + n * 14));
    const cx = x + radius + 60;
    const cy = radius + 70;
    const nodes = s.devices.map((d, i) => {
      // two rings when crowded
      const ring = n > 18 && i % 2 ? 0.62 : 1;
      const angle = (2 * Math.PI * i) / n - Math.PI / 2;
      return { ...d, x: cx + Math.cos(angle) * radius * ring, y: cy + Math.sin(angle) * radius * ring };
    });
    clusters.push({ subnet: s.subnet, cx, cy, radius, nodes });
    x = cx + radius + 60;
  });
  const height = Math.max(...clusters.map((c) => c.cy + c.radius + 70), 300);
  return { clusters, width: Math.max(x, 600), height };
}

export default function NetworkMap() {
  const navigate = useNavigate();
  const { data, error, loading, reload } = useApi("/api/network/map", { pollMs: 10000 });
  const [hover, setHover] = useState(null);
  const [zoom, setZoom] = useState(1);
  const [colorBy, setColorBy] = useState("risk");
  const geo = useMemo(() => (data ? layout(data.subnets) : null), [data]);

  function color(n) {
    if (n.status !== "up") return "#98a2b3";
    if (colorBy === "checks") return n.failed > 0 ? "#d92d20" : "#12a150";
    return RISK_COLOR[n.risk] || RISK_COLOR.info;
  }

  if (loading && !data) return <Loading />;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Network map</h1>
          <div className="muted small">Live view, refreshed every 10 seconds. Click a device to open it.</div>
        </div>
        <div className="row">
          <select value={colorBy} onChange={(e) => setColorBy(e.target.value)}>
            <option value="risk">Colour by port exposure</option>
            <option value="checks">Colour by failed checks</option>
          </select>
          <button onClick={() => setZoom((z) => Math.max(0.4, z - 0.15))}>−</button>
          <button onClick={() => setZoom(1)}>100%</button>
          <button onClick={() => setZoom((z) => Math.min(2, z + 0.15))}>+</button>
        </div>
      </div>
      <ErrorBox error={error} onRetry={reload} />
      <div className="card">
        <div className="map-legend" style={{ marginBottom: 10 }}>
          {colorBy === "risk"
            ? Object.entries(RISK_COLOR).map(([k, c]) => <span key={k}><span className="dot" style={{ background: c }} />{k}</span>)
            : (<><span><span className="dot" style={{ background: "#12a150" }} />all checks pass</span><span><span className="dot" style={{ background: "#d92d20" }} />failed checks</span></>)}
          <span><span className="dot" style={{ background: "#98a2b3" }} />offline</span>
          <span>▣ server · ▭ workstation · ◈ network device · ● unknown · ring = Wazuh agent</span>
        </div>
        {!geo || geo.clusters.length === 0 ? (
          <Empty>No devices yet. Run a network scan first.</Empty>
        ) : (
          <div className="map-wrap" style={{ position: "relative" }}>
            <svg width={geo.width * zoom} height={geo.height * zoom} viewBox={`0 0 ${geo.width} ${geo.height}`} role="img"
              aria-label="Network map">
              {geo.clusters.map((c) => (
                <g key={c.subnet}>
                  {c.nodes.map((n) => (
                    <line key={`l${n.id}`} x1={c.cx} y1={c.cy} x2={n.x} y2={n.y} stroke="var(--border)" strokeWidth="1.5" />
                  ))}
                  <circle cx={c.cx} cy={c.cy} r="30" fill="var(--panel-2)" stroke="var(--primary)" strokeWidth="2" />
                  <text x={c.cx} y={c.cy + 5} textAnchor="middle" fontSize="18" fill="var(--primary)">⇄</text>
                  <text x={c.cx} y={c.cy + 50} textAnchor="middle" fontSize="12" fill="var(--muted)">{c.subnet}</text>
                  {c.nodes.map((n) => (
                    <g key={n.id} style={{ cursor: "pointer" }} onClick={() => navigate(`/devices/${n.id}`)}
                      onMouseEnter={() => setHover(n)} onMouseLeave={() => setHover(null)}>
                      {n.wazuh && <circle cx={n.x} cy={n.y} r="22" fill="none" stroke="var(--primary)" strokeWidth="2" strokeDasharray="3 3" />}
                      <circle cx={n.x} cy={n.y} r="16" fill={color(n)} stroke="var(--panel)" strokeWidth="2" />
                      <text x={n.x} y={n.y + 5} textAnchor="middle" fontSize="13" fill="#fff">{TYPE_ICON[n.type] || "●"}</text>
                      <text x={n.x} y={n.y + 36} textAnchor="middle" fontSize="11" fill="var(--text)">{n.name.length > 18 ? n.name.slice(0, 17) + "…" : n.name}</text>
                    </g>
                  ))}
                </g>
              ))}
            </svg>
            {hover && (
              <div className="card small" style={{ position: "absolute", left: hover.x * zoom + 24, top: hover.y * zoom - 10, pointerEvents: "none", minWidth: 200, zIndex: 2 }}>
                <strong>{hover.name}</strong>
                <div className="mono">{hover.ip}</div>
                <div>{hover.os || hover.type}</div>
                <div>Open ports: {hover.ports.join(", ") || "none"}</div>
                <div>Failed checks: {hover.failed}</div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
