import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { ErrorBox } from "../components/ui";

export default function Account() {
  const { user, signIn } = useAuth();
  const [form, setForm] = useState({ current_password: "", new_password: "", confirm: "" });
  const [err, setErr] = useState(null);
  const [ok, setOk] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setErr(null);
    setOk(false);
    if (form.new_password !== form.confirm) return setErr(new Error("Passwords do not match"));
    try {
      const tok = await api("/api/auth/change-password", {
        method: "POST",
        body: { current_password: form.current_password, new_password: form.new_password },
      });
      signIn(tok); // all other sessions are now signed out
      setOk(true);
      setForm({ current_password: "", new_password: "", confirm: "" });
    } catch (e2) {
      setErr(e2);
    }
  }

  return (
    <div className="stack" style={{ maxWidth: 520 }}>
      <div className="eyebrow">Profile</div>
      <h1>My account</h1>
      <div className="card">
        <div><strong>{user.username}</strong> · {user.role}</div>
      </div>
      <form className="card form" onSubmit={submit}>
        <h2>Change password</h2>
        <label>Current password<input type="password" autoComplete="current-password" value={form.current_password} required
          onChange={(e) => setForm({ ...form, current_password: e.target.value })} /></label>
        <label>New password<input type="password" autoComplete="new-password" value={form.new_password} required minLength={10}
          onChange={(e) => setForm({ ...form, new_password: e.target.value })} /></label>
        <label>Confirm<input type="password" autoComplete="new-password" value={form.confirm} required
          onChange={(e) => setForm({ ...form, confirm: e.target.value })} /></label>
        <ErrorBox error={err} />
        {ok && <div className="alert ok">Password changed. Other sessions were signed out.</div>}
        <button className="primary">Change password</button>
      </form>
    </div>
  );
}
