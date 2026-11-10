import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { CriticalityBadge, FixCommands, platformOf, TicketBadge } from "../components/fix";
import { Empty, ErrorBox, fmtDate, Loading, SeverityBadge } from "../components/ui";
import { useApi } from "../hooks";
import { useT } from "../i18n";

const FILTERS = [
  ["active", "Active"], ["overdue", "Overdue"], ["accepted_risk", "Accepted risk"], ["fixed", "Fixed"], ["", "All"],
];

function TicketEditor({ ticket, onSaved }) {
  const { t } = useT();
  const [form, setForm] = useState({
    status: ticket.status === "fixed" ? undefined : ticket.status,
    owner: ticket.owner || "", due_date: ticket.due_date || "", note: ticket.note || "",
    risk_reason: ticket.risk_reason || "", risk_review_date: ticket.risk_review_date || "",
  });
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const fixed = ticket.status === "fixed";

  async function save(e) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      const body = { owner: form.owner, due_date: form.due_date || null, note: form.note };
      if (!fixed) body.status = form.status;
      if (form.status === "accepted_risk") {
        body.risk_reason = form.risk_reason;
        body.risk_review_date = form.risk_review_date || null;
      }
      onSaved(await api(`/api/remediation/${ticket.id}`, { method: "PATCH", body }));
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form stack" onSubmit={save} style={{ gap: 10 }}>
      <div className="form-grid">
        {!fixed && (
          <label>{t("Status")}
            <select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
              <option value="open">{t("Open")}</option>
              <option value="in_progress">{t("In progress")}</option>
              <option value="accepted_risk">{t("Accepted risk")}</option>
            </select>
          </label>
        )}
        <label>{t("Owner")}<input value={form.owner} maxLength={128} onChange={(e) => setForm({ ...form, owner: e.target.value })} /></label>
        <label>{t("Due date")}<input type="date" value={form.due_date} onChange={(e) => setForm({ ...form, due_date: e.target.value })} /></label>
      </div>
      {form.status === "accepted_risk" && (
        <div className="form-grid">
          <label>{t("Reason for accepting the risk")}
            <textarea rows={2} required value={form.risk_reason} maxLength={2000}
              onChange={(e) => setForm({ ...form, risk_reason: e.target.value })} />
          </label>
          <label>{t("Review the decision on")}
            <input type="date" value={form.risk_review_date} onChange={(e) => setForm({ ...form, risk_review_date: e.target.value })} />
          </label>
        </div>
      )}
      <label>{t("Note")}<textarea rows={2} value={form.note} maxLength={4000} onChange={(e) => setForm({ ...form, note: e.target.value })} /></label>
      <ErrorBox error={err} />
      <div><button className="primary" disabled={busy}>{t("Save")}</button></div>
    </form>
  );
}

function TicketDetail({ ticket, isAdmin, onSaved }) {
  const { t } = useT();
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  async function recheck() {
    setErr(null);
    try {
      const r = await api(`/api/remediation/${ticket.id}/recheck`, { method: "POST" });
      setMsg(`${t("Re-check started")} (run #${r.scan_run_id}).`);
    } catch (e) {
      setErr(e);
    }
  }
  return (
    <div className="grid two" style={{ alignItems: "start" }}>
      <div className="stack" style={{ gap: 10 }}>
        <h3 style={{ margin: 0 }}>{t("How to fix")}</h3>
        {ticket.check?.remediation && <div>{ticket.check.remediation}</div>}
        <FixCommands commands={ticket.check?.fix_commands} prefer={platformOf(ticket.device?.os)} />
      </div>
      <div className="stack" style={{ gap: 10 }}>
        <div className="small">
          {ticket.opened_evidence_id && <div>{t("Opened by")} <Link to={`/evidence/${ticket.opened_evidence_id}`} className="mono">{ticket.opened_evidence_id}</Link> · {fmtDate(ticket.opened_at)}</div>}
          {ticket.fixed_evidence_id && <div>{t("Proof of fix")} <Link to={`/evidence/${ticket.fixed_evidence_id}`} className="mono">{ticket.fixed_evidence_id}</Link> · {fmtDate(ticket.fixed_at)}</div>}
          {ticket.reopen_count > 0 && <div style={{ color: "var(--warn)" }}>{t("Reopened {n}×", { n: ticket.reopen_count })}</div>}
          {ticket.risk_reason && <div><strong>{t("Accepted risk")}:</strong> {ticket.risk_reason}{ticket.risk_review_date ? ` (${t("Review the decision on")} ${ticket.risk_review_date})` : ""}</div>}
          {ticket.note && <div className="muted">{ticket.note}</div>}
        </div>
        {isAdmin && ticket.status !== "fixed" && (
          <div className="row">
            <button onClick={recheck}>{t("Re-check now")}</button>
            {msg && <span className="small" style={{ color: "var(--pass)" }}>{msg}</span>}
          </div>
        )}
        <ErrorBox error={err} />
        {isAdmin && <TicketEditor key={ticket.updated_at} ticket={ticket} onSaved={onSaved} />}
      </div>
    </div>
  );
}

export default function Remediation() {
  const { t } = useT();
  const { isAdmin } = useAuth();
  const [params, setParams] = useSearchParams();
  const filter = params.get("filter") ?? "active";
  const [openId, setOpenId] = useState(Number(params.get("ticket")) || null);
  const query = filter === "overdue" ? { status: "active", overdue: true } : filter ? { status: filter } : {};
  const { data, error, loading, reload, setData } = useApi("/api/remediation", { params: query, pollMs: 30000 });

  function saved(updated) {
    setData((d) => ({ ...d, items: d.items.map((i) => (i.id === updated.id ? updated : i)) }));
    reload(true);
  }

  const c = data?.counts;
  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">{t("Fix tracking")}</div>
          <h1>{t("Remediation")}</h1>
          <div className="muted small" style={{ maxWidth: 720 }}>
            {t("Every failed check becomes a fix to track. A fix is closed only when a new scan proves it: the passing evidence record is the proof.")}
          </div>
        </div>
      </div>
      {c && (
        <div className="grid stats">
          <div className="card stat"><div className="label">{t("Open")}</div><div className="value" style={{ color: c.open ? "var(--fail)" : undefined }}>{c.open}</div></div>
          <div className="card stat"><div className="label">{t("In progress")}</div><div className="value">{c.in_progress}</div></div>
          <div className="card stat"><div className="label">{t("Overdue")}</div><div className="value" style={{ color: c.overdue ? "var(--warn)" : undefined }}>{c.overdue}</div></div>
          <div className="card stat"><div className="label">{t("Accepted risk")}</div><div className="value">{c.accepted_risk}</div></div>
          <div className="card stat"><div className="label">{t("Fixed")}</div><div className="value" style={{ color: "var(--pass)" }}>{c.fixed}</div></div>
        </div>
      )}
      <div className="card stack">
        <div className="seg">
          {FILTERS.map(([k, l]) => (
            <button key={k || "all"} className={filter === k ? "active" : ""}
              onClick={() => setParams(k === "active" ? {} : { filter: k })}>{t(l)}</button>
          ))}
        </div>
        <ErrorBox error={error} onRetry={reload} />
        {loading && !data ? <Loading /> : !data?.items.length ? <Empty><div className="empty-icon">🛡</div>{t("Nothing to fix here.")}</Empty> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>{t("Priority")}</th><th>{t("Check")}</th><th>{t("Device")}</th><th>{t("Severity")}</th><th>{t("Status")}</th><th>{t("Owner")}</th><th>{t("Due date")}</th></tr></thead>
              <tbody>
                {data.items.map((tk) => (
                  <FragmentRow key={tk.id} tk={tk} open={openId === tk.id} onToggle={() => setOpenId(openId === tk.id ? null : tk.id)}
                    isAdmin={isAdmin} onSaved={saved} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

function FragmentRow({ tk, open, onToggle, isAdmin, onSaved }) {
  return (
    <>
      <tr className="clickable" onClick={onToggle} aria-expanded={open}>
        <td className="mono"><span className="prio">{tk.priority}</span></td>
        <td>{tk.check?.title}<div className="small muted mono">{tk.check?.check_id}</div></td>
        <td>
          <Link to={`/devices/${tk.device?.id}`} onClick={(e) => e.stopPropagation()}>{tk.device?.name}</Link>
          <div className="row small" style={{ gap: 6 }}><span className="mono muted">{tk.device?.ip}</span><CriticalityBadge value={tk.device?.criticality} /></div>
        </td>
        <td><SeverityBadge severity={tk.check?.severity} /></td>
        <td><TicketBadge status={tk.status} /></td>
        <td className="small">{tk.owner || <span className="muted">—</span>}</td>
        <td className="small" style={tk.overdue ? { color: "var(--warn)", fontWeight: 600 } : undefined}>{tk.status === "fixed" ? fmtDate(tk.fixed_at) : tk.due_date || "—"}</td>
      </tr>
      {open && (
        <tr className="detail-row">
          <td colSpan={7}><TicketDetail ticket={tk} isAdmin={isAdmin} onSaved={onSaved} /></td>
        </tr>
      )}
    </>
  );
}
