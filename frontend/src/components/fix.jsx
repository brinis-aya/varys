// Fix commands with copy buttons, ticket status and asset importance badges.
import { useState } from "react";
import { useT } from "../i18n";
import Icon from "./icons";

export function CopyButton({ text, label }) {
  const { t } = useT();
  const [done, setDone] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard API blocked (e.g. plain http): fall back to a hidden textarea.
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch { /* nothing else to try */ }
      ta.remove();
    }
    setDone(true);
    setTimeout(() => setDone(false), 1500);
  }
  return (
    <button type="button" onClick={copy} className="copy-btn" title={t("Copy")}>
      <span className="row" style={{ gap: 6 }}><Icon name={done ? "check" : "copy"} size={14} /> {done ? t("Copied") : (label || t("Copy"))}</span>
    </button>
  );
}

export function CodeBlock({ code }) {
  return (
    <div className="codeblock">
      <pre className="raw" dir="ltr">{code}</pre>
      <CopyButton text={code} />
    </div>
  );
}

const PLATFORM_LABEL = { linux: "Linux (Debian/Ubuntu)", windows: "Windows (PowerShell, admin)" };

/** `commands`: {linux?: str, windows?: str}. `prefer`: platform to show first (from the device OS). */
export function FixCommands({ commands, prefer }) {
  const { t } = useT();
  const keys = Object.keys(commands || {});
  const first = keys.includes(prefer) ? prefer : keys[0];
  const [tab, setTab] = useState(first);
  if (!keys.length) return <div className="small muted">{t("No fix command for this check yet.")}</div>;
  const current = keys.includes(tab) ? tab : first;
  return (
    <div className="stack" style={{ gap: 8 }}>
      {keys.length > 1 && (
        <div className="seg">
          {keys.map((k) => (
            <button key={k} type="button" className={current === k ? "active" : ""} onClick={() => setTab(k)}>{t(PLATFORM_LABEL[k] || k)}</button>
          ))}
        </div>
      )}
      {keys.length === 1 && <div className="small muted">{t(PLATFORM_LABEL[current] || current)}</div>}
      <CodeBlock code={commands[current]} />
      <div className="small muted">{t("Review the commands before running them. Test on one machine first.")}</div>
    </div>
  );
}

export function platformOf(os) {
  return /windows/i.test(os || "") ? "windows" : "linux";
}

const TICKET_CLASS = { open: "fail", in_progress: "warn", accepted_risk: "na", fixed: "pass" };
const TICKET_LABEL = { open: "Open", in_progress: "In progress", accepted_risk: "Accepted risk", fixed: "Fixed" };

export function TicketBadge({ status }) {
  const { t } = useT();
  if (!status) return null;
  return <span className={`badge ${TICKET_CLASS[status] || "na"}`}>{t(TICKET_LABEL[status] || status)}</span>;
}

const CRIT_CLASS = { critical: "critical", high: "high", normal: "na", low: "low" };

export function CriticalityBadge({ value, showNormal = false }) {
  const { t } = useT();
  if (!value || (value === "normal" && !showNormal)) return null;
  return <span className={`badge ${CRIT_CLASS[value] || "na"}`} title={t("Importance")}>★ {t(value)}</span>;
}

export function ScoreBar({ score }) {
  if (score === null || score === undefined) return <div className="scorebar empty" />;
  const tone = score >= 90 ? "var(--pass)" : score >= 70 ? "var(--warn)" : "var(--fail)";
  return (
    <div className="scorebar" title={`${score}%`}>
      <span style={{ width: `${score}%`, background: tone }} />
    </div>
  );
}
