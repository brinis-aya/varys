import { useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { ErrorBox } from "../components/ui";
import { AuthShell } from "../components/Layout";
import { LogoMark } from "../components/icons";
import { LanguagePicker, useT } from "../i18n";

export default function Login() {
  const { user, signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [form, setForm] = useState({ username: "", password: "" });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const { t } = useT();

  if (user) return <Navigate to="/" replace />;

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      signIn(await api("/api/auth/login", { method: "POST", body: form }));
      navigate(location.state?.from || "/", { replace: true });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell>
      <form className="card accent auth-card form" onSubmit={submit}>
        <div className="brand">
          <LogoMark size={44} /> Varys
        </div>
        <p className="tagline">Timestamped, tamper-evident proof of every security check.</p>
        <div className="row"><h2 style={{ margin: 0 }}>{t("Sign in")}</h2><span className="spacer" /><LanguagePicker compact /></div>
        <label>
          {t("Username")}
          <input autoFocus autoComplete="username" value={form.username} required
            onChange={(e) => setForm({ ...form, username: e.target.value })} />
        </label>
        <label>
          {t("Password")}
          <input type="password" autoComplete="current-password" value={form.password} required
            onChange={(e) => setForm({ ...form, password: e.target.value })} />
        </label>
        <ErrorBox error={error} />
        <button className="primary" disabled={busy}>
          {busy ? t("Signing in…") : t("Sign in")}
        </button>
      </form>
    </AuthShell>
  );
}
