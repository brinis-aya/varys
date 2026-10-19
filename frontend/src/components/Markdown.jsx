// Minimal, safe Markdown renderer for AI reports: headings, bullet lists, bold, italics.
// Builds React elements (no innerHTML), so model output can never inject HTML or scripts.

function inline(text, keyBase) {
  const parts = [];
  const re = /(\*\*[^*]+\*\*|_[^_]+_|\*[^*]+\*|`[^`]+`)/g;
  let last = 0;
  let m;
  let i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) parts.push(text.slice(last, m.index));
    const tok = m[0];
    const k = `${keyBase}-${i++}`;
    if (tok.startsWith("**")) parts.push(<strong key={k}>{tok.slice(2, -2)}</strong>);
    else if (tok.startsWith("`")) parts.push(<code key={k}>{tok.slice(1, -1)}</code>);
    else parts.push(<em key={k}>{tok.slice(1, -1)}</em>);
    last = m.index + tok.length;
  }
  if (last < text.length) parts.push(text.slice(last));
  return parts;
}

export default function Markdown({ text }) {
  const lines = (text || "").split(/\r?\n/);
  const out = [];
  let list = [];
  const flush = () => {
    if (list.length) {
      out.push(<ul key={`ul${out.length}`}>{list}</ul>);
      list = [];
    }
  };
  lines.forEach((raw, idx) => {
    const line = raw.trimEnd();
    const bullet = line.match(/^\s*[-*]\s+(.*)$/) || line.match(/^\s*\d+\.\s+(.*)$/);
    if (bullet) {
      list.push(<li key={idx}>{inline(bullet[1], idx)}</li>);
      return;
    }
    flush();
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) {
      const Tag = h[1].length <= 2 ? "h2" : "h3";
      out.push(<Tag key={idx}>{inline(h[2], idx)}</Tag>);
    } else if (line.trim()) {
      out.push(<p key={idx}>{inline(line, idx)}</p>);
    }
  });
  flush();
  return <div className="markdown">{out}</div>;
}
