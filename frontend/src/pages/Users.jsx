import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { ErrorBox, fmtDate, Loading } from "../components/ui";
import { useApi } from "../hooks";

export default function Users() {
  const { user: me } = useAuth();
  const { data, error, loading, reload } = useApi("/api/users");
  const [form, setForm] = useState({ username: "", password: "", role: "viewer" });
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);

  async function act(fn, ok) {
    setErr(null);
    setMsg(null);
    try {
      await fn();
      setMsg(ok);
      reload();
      return true;
    } catch (e) {
      setErr(e);
      return false;
    }
  }

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <div className="eyebrow">Administration</div>
          <h1>Users</h1>
          <div className="muted small">Admins manage everything; viewers (managers, auditors) can only read. No self-signup.</div>
        </div>
      </div>
      <ErrorBox error={err || error} />
      {msg && <div className="alert ok">{msg}</div>}
      <div className="card">
        <h2>Add a user</h2>
        <form className="row" onSubmit={(e) => {
          e.preventDefault();
          act(() => api("/api/users", { method: "POST", body: form }), `User ${form.username} created`).then((ok) =>
            ok && setForm({ username: "", password: "", role: "viewer" }));
        }}>
          <input placeholder="Username" value={form.username} required minLength={3} onChange={(e) => setForm({ ...form, username: e.target.value })} />
          <input placeholder="Initial password (10+ chars)" type="password" autoComplete="new-password" value={form.password} required minLength={10}
            onChange={(e) => setForm({ ...form, password: e.target.value })} />
          <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            <option value="viewer">Viewer (read only)</option>
            <option value="admin">Admin</option>
          </select>
          <button className="primary">Add user</button>
        </form>
      </div>
      <div className="card">
        {loading && !data ? <Loading /> : (
          <table>
            <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Created</th><th>Last login</th><th /></tr></thead>
            <tbody>
              {(data || []).map((u) => (
                <tr key={u.id}>
                  <td><strong>{u.username}</strong>{u.id === me.id && <span className="muted small"> (you)</span>}</td>
                  <td>
                    <select value={u.role} disabled={u.id === me.id}
                      onChange={(e) => act(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { role: e.target.value } }), "Role updated")}>
                      <option value="viewer">viewer</option>
                      <option value="admin">admin</option>
                    </select>
                  </td>
                  <td>
                    <label className="check">
                      <input type="checkbox" checked={u.is_active} disabled={u.id === me.id}
                        onChange={(e) => act(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { is_active: e.target.checked } }), "Status updated")} />
                      {u.is_active ? "active" : "disabled"}
                    </label>
                  </td>
                  <td className="small">{fmtDate(u.created_at)}</td>
                  <td className="small">{fmtDate(u.last_login_at)}</td>
                  <td className="row">
                    <button disabled={u.id === me.id} onClick={() => {
                      const pw = window.prompt(`New password for ${u.username} (10+ characters, letters and digits):`);
                      if (pw) act(() => api(`/api/users/${u.id}`, { method: "PATCH", body: { password: pw } }), "Password reset");
                    }}>Reset password</button>
                    <button className="danger" disabled={u.id === me.id} onClick={() => {
                      if (window.confirm(`Delete user ${u.username}?`)) act(() => api(`/api/users/${u.id}`, { method: "DELETE" }), "User deleted");
                    }}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
