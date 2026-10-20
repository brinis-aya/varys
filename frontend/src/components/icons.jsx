// Inline stroke icons (no icon font, no external requests).
const P = {
  dashboard: "M4 13h6V4H4zm10 7h6v-9h-6zM4 20h6v-4H4zm10-11h6V4h-6z",
  devices: "M4 5h16v10H4zM8 19h8M12 15v4",
  map: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zm0 4a5 5 0 1 0 0 10 5 5 0 0 0 0-10zm0 4v1M12 12l6-6",
  evidence: "M7 3h7l5 5v13H7zM14 3v5h5M10 13h6M10 17h4",
  scans: "M20 12a8 8 0 1 1-2.3-5.6M20 4v5h-5",
  reports: "M5 4h14v16H5zM9 8h6M9 12h6M9 16h3",
  checks: "M9 11l2 2 4-4M5 4h14v16H5z",
  users: "M16 20v-1a4 4 0 0 0-8 0v1M12 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM20 20v-1a3 3 0 0 0-2-2.8M17 4.2a3 3 0 0 1 0 5.6",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
  sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  moon: "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",
  search: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.3-4.3",
  shield: "M12 2l8 4v6c0 5-3.4 9.3-8 10-4.6-.7-8-5-8-10V6z",
  check: "M20 6L9 17l-5-5",
  alert: "M12 9v4M12 17h.01M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z",
  link: "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7",
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  list: "M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01",
  logout: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9",
};

export default function Icon({ name, size = 18, ...rest }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...rest}>
      <path d={P[name]} />
    </svg>
  );
}

// Shield with a network of linked nodes: the network (scanner) inside the protection
// (evidence). Drawn on a 64x64 grid so it stays sharp from favicon to login screen.
const LOGO_NODES = [
  [31, 6, 3.4], [8, 20, 3.4], [42.5, 14.5, 3.0], [55, 21, 3.4], [22.5, 26.5, 3.6],
  [38, 37, 4.4], [45.5, 41.5, 3.2], [17, 44, 3.4], [32.5, 57.5, 3.2],
];
const LOGO_EDGES = [
  [0, 4], [1, 4], [4, 2], [2, 3], [2, 5], [4, 5], [5, 6], [6, 3], [4, 7], [7, 8], [5, 8], [6, 8],
];
export const LOGO_SHIELD = "M31 6 Q19 11 8 20 C8 38 18 53 32 61 C46 53 56 38 55 21 Q44 12 31 6 Z";

export function LogoMark({ size = 32 }) {
  return (
    <svg className="mark" width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      <defs>
        <linearGradient id="sp-logo" x1="0" y1="0" x2="0.4" y2="1">
          <stop offset="0" stopColor="#f0603a" />
          <stop offset="0.6" stopColor="#e34b26" />
          <stop offset="1" stopColor="#b8361c" />
        </linearGradient>
      </defs>
      <g stroke="url(#sp-logo)" fill="none" strokeLinecap="round" strokeLinejoin="round">
        <path d={LOGO_SHIELD} strokeWidth="2.6" />
        {LOGO_EDGES.map(([a, b]) => (
          <line key={`${a}-${b}`} x1={LOGO_NODES[a][0]} y1={LOGO_NODES[a][1]} x2={LOGO_NODES[b][0]} y2={LOGO_NODES[b][1]} strokeWidth="1.8" />
        ))}
      </g>
      <g fill="url(#sp-logo)">
        {LOGO_NODES.map(([x, y, r]) => <circle key={`${x}-${y}`} cx={x} cy={y} r={r} />)}
      </g>
    </svg>
  );
}
