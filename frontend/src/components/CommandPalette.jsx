// Ctrl+K / Cmd+K: jump to any page, device or evidence record.
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";

const PAGES = [
  ["Dashboard", "/"], ["Devices", "/devices"], ["Network map", "/map"], ["Evidence log", "/evidence"],
  ["Failed evidence", "/evidence?result=fail"], ["Changes: pass → fail", "/evidence?drift=pass_to_fail"],
  ["Scans", "/scans"], ["Reports", "/reports"], ["Check catalogue", "/checks"], ["My account", "/account"],
  ["Remediation", "/remediation"], ["Overdue fixes", "/remediation?filter=overdue"], ["Compliance", "/compliance"],
  ["Vulnerabilities", "/vulnerabilities"],
];
const ADMIN_PAGES = [["Users", "/users"], ["Settings", "/settings"], ["Add a server", "/agents"]];

export default function CommandPalette() {
  const { isAdmin } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const [devices, setDevices] = useState([]);
  const inputRef = useRef(null);

  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      } else if (e.key === "Escape") setOpen(false);
    };
    const onOpen = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener("sp-open-palette", onOpen);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("sp-open-palette", onOpen);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    setQ("");
    setSel(0);
    setTimeout(() => inputRef.current?.focus(), 0);
    api("/api/devices").then(setDevices).catch(() => setDevices([]));
  }, [open]);

  const items = useMemo(() => {
    const term = q.trim().toLowerCase();
    const all = [
      ...[...PAGES, ...(isAdmin ? ADMIN_PAGES : [])].map(([label, to]) => ({ kind: "page", label, to })),
      ...devices.map((d) => ({ kind: "device", label: `${d.wazuh_agent_name || d.hostname || d.ip}  ·  ${d.ip}`, to: `/devices/${d.id}` })),
    ];
    const m = term.match(/^(ev_)?0*(\d+)$/);
    const ev = m ? [{ kind: "evidence", label: `Open evidence ev_${m[2].padStart(6, "0")}`, to: `/evidence/ev_${m[2].padStart(6, "0")}` }] : [];
    return [...ev, ...all.filter((i) => !term || i.label.toLowerCase().includes(term))].slice(0, 12);
  }, [q, devices, isAdmin]);

  if (!open) return null;
  const go = (it) => {
    setOpen(false);
    navigate(it.to);
  };
  return (
    <div className="palette-backdrop" onMouseDown={() => setOpen(false)}>
      <div className="palette" onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-label="Command palette">
        <input ref={inputRef} value={q} placeholder="Jump to a page, a device, or type an evidence number…"
          onChange={(e) => { setQ(e.target.value); setSel(0); }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(items.length - 1, s + 1)); }
            if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(0, s - 1)); }
            if (e.key === "Enter" && items[sel]) go(items[sel]);
          }} />
        <ul>
          {items.length === 0 && <li className="muted">Nothing found</li>}
          {items.map((it, i) => (
            <li key={it.kind + it.to} className={i === sel ? "sel" : ""} onMouseEnter={() => setSel(i)} onClick={() => go(it)}>
              <span>{it.label}</span>
              <span className="kind">{it.kind}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
