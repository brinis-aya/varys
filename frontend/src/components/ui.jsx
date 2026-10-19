// Small reusable UI pieces: badges, loading/error/empty states, stat cards, pagination.

const RESULT_LABEL = { pass: "Pass", fail: "Fail", not_applicable: "N/A", error: "Error" };
const RESULT_CLASS = { pass: "pass", fail: "fail", not_applicable: "na", error: "warn" };

export function StatusBadge({ result }) {
  const r = result || "unknown";
  return <span className={`badge ${RESULT_CLASS[r] || "na"}`}>{RESULT_LABEL[r] || "Unknown"}</span>;
}

export function SeverityBadge({ severity }) {
  if (!severity) return null;
  return <span className={`badge ${severity}`}>{severity}</span>;
}

const DRIFT = {
  pass_to_fail: ["Pass → Fail", "fail"],
  fail_to_pass: ["Fail → Pass", "pass"],
  changed: ["Changed", "warn"],
  new: ["First check", "na"],
  unchanged: ["Unchanged", "na"],
};

export function DriftBadge({ drift }) {
  const [label, cls] = DRIFT[drift] || [drift, "na"];
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function DeviceStatus({ status }) {
  return <span className={`badge ${status === "up" ? "up" : "down"}`}>{status === "up" ? "Online" : "Offline"}</span>;
}

export function Loading({ text = "Loading…" }) {
  return (
    <div className="center">
      <span className="spinner" /> {text}
    </div>
  );
}

export function ErrorBox({ error, onRetry }) {
  if (!error) return null;
  return (
    <div className="alert error row">
      <span>{error.message || String(error)}</span>
      {onRetry && (
        <button className="link" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function Empty({ children }) {
  return <div className="empty">{children}</div>;
}

export function Stat({ label, value, sub, tone }) {
  return (
    <div className="card stat">
      <div className="label">{label}</div>
      <div className="value" style={tone ? { color: `var(--${tone})` } : undefined}>
        {value}
      </div>
      {sub && <div className="sub">{sub}</div>}
    </div>
  );
}

export function Pagination({ page, pageSize, total, onPage }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="row small muted" style={{ marginTop: 12 }}>
      <span>
        {total} record{total === 1 ? "" : "s"}
      </span>
      <span className="spacer" />
      <button disabled={page <= 1} onClick={() => onPage(page - 1)}>
        ‹ Prev
      </button>
      <span>
        Page {page} / {pages}
      </span>
      <button disabled={page >= pages} onClick={() => onPage(page + 1)}>
        Next ›
      </button>
    </div>
  );
}

export function fmtDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function shortHash(h) {
  if (!h) return "";
  return h.replace("sha256:", "").slice(0, 12) + "…";
}
