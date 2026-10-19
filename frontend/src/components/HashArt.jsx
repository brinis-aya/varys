// Visual fingerprint of a SHA-256 hash: a mirrored 7x7 pattern with two colours taken from
// the hash itself. Two records that differ by one character get a completely different
// picture, which makes tampering visible at a glance (the same idea as SSH "randomart").

const SWATCHES = ["#f4efee", "#cdbbb9", "#7fa7b1", "#e34b26", "#f08a6c", "#2f6f86", "#a8433a"];

function bytesOf(hash) {
  const hex = (hash || "").replace("sha256:", "").padEnd(64, "0");
  const out = [];
  for (let i = 0; i < 64; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16) || 0);
  return out;
}

export default function HashArt({ hash, size = 40, title }) {
  const b = bytesOf(hash);
  // Two colours of the product palette, picked by the hash (always two different ones).
  const i1 = b[0] % SWATCHES.length;
  const i2 = (i1 + 1 + (b[1] % (SWATCHES.length - 1))) % SWATCHES.length;
  const c1 = SWATCHES[i1];
  const c2 = SWATCHES[i2];
  const N = 7;
  const half = Math.ceil(N / 2);
  const cells = [];
  let k = 2;
  for (let y = 0; y < N; y++) {
    for (let x = 0; x < half; x++) {
      const v = b[k++ % 32];
      if (v % 3 === 0) continue; // empty cell
      const fill = v % 2 ? c1 : c2;
      cells.push(<rect key={`${x}-${y}`} x={x} y={y} width="1" height="1" fill={fill} />);
      if (x !== N - 1 - x) cells.push(<rect key={`m${x}-${y}`} x={N - 1 - x} y={y} width="1" height="1" fill={fill} />);
    }
  }
  return (
    <svg className="hashart" width={size} height={size} viewBox={`-0.5 -0.5 ${N + 1} ${N + 1}`} role="img"
      aria-label={title || "hash fingerprint"} shapeRendering="crispEdges">
      <title>{title || hash}</title>
      <rect x="-0.5" y="-0.5" width={N + 1} height={N + 1} rx="1" fill="var(--panel-2)" />
      {cells}
    </svg>
  );
}
