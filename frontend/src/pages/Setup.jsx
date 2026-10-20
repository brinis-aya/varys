import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { ErrorBox } from "../components/ui";
import { AuthShell } from "../components/Layout";
import { LogoMark } from "../components/icons";

// Scenario 1: first installation. Create the admin, then enter the network range.
export default function Setup({ onDone }) {
  const { signIn } = useAuth();
  const navigate = useNavigate();
  const [step, setStep] = useState(1);
  const [form, setForm] = useState({ username: "admin", password: "", confirm: "" });
  const [target, setTarget] = useState("192.168.56.0/24");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function createAdmin(e) {
    e.preventDefault();
    setError(null);
    if (form.password !== form.confirm) return setError(new Error("Passwords do not match"));
    setBusy(true);
    try {
      const tok = await api("/api/setup/admin", {
        method: "POST",
        body: { username: form.username, password: form.password },
      });
      signIn(tok);
      setStep(2);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  async function firstScan(e) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api("/api/settings", { method: "PUT", body: { "scan.default_target": target } });
      await api("/api/scans/network", { method: "POST", body: { target } });
      onDone();
      navigate("/scans");
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell>
      <div className="card accent auth-card">
        <div className="brand">
          <LogoMark size={44} /> SentinelProof
        </div>
        {step === 1 ? (
          <form className="form" onSubmit={createAdmin}>
            <div>
              <div className="eyebrow">Step 1 of 2 · first run</div>
              <h2>Create your admin account</h2>
              <p className="muted small">
                No account exists yet. This screen works only once: it disappears after the first admin is created.
              </p>
            </div>
            <label>
              Username
              <input value={form.username} autoComplete="username" required minLength={3} maxLength={64}
                onChange={(e) => setForm({ ...form, username: e.target.value })} />
            </label>
            <label>
              Password (10+ characters, letters and digits)
              <input type="password" value={form.password} autoComplete="new-password" required minLength={10}
                onChange={(e) => setForm({ ...form, password: e.target.value })} />
            </label>
            <label>
              Confirm password
              <input type="password" value={form.confirm} autoComplete="new-password" required
                onChange={(e) => setForm({ ...form, confirm: e.target.value })} />
            </label>
            <ErrorBox error={error} />
            <button className="primary" disabled={busy}>
              {busy ? "Creating…" : "Create admin"}
            </button>
          </form>
        ) : (
          <form className="form" onSubmit={firstScan}>
            <div>
              <div className="eyebrow">Step 2 of 2</div>
              <h2>Network to monitor</h2>
              <p className="muted small">
                Enter the range of your network in CIDR notation. Scan only networks you own or are authorised to
                scan.
              </p>
            </div>
            <label>
              Network range
              <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.1.0/24" required />
            </label>
            <ErrorBox error={error} />
            <button className="primary" disabled={busy}>
              {busy ? "Starting…" : "Start the first scan"}
            </button>
            <button type="button" onClick={() => { onDone(); navigate("/"); }}>
              Skip for now
            </button>
          </form>
        )}
      </div>
    </AuthShell>
  );
}
