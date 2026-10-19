import { useEffect, useState } from "react";
import { api } from "../api";
import { ErrorBox } from "./ui";

// Manual scan trigger (F13). Visible to admins only; the backend refuses viewers anyway.
export default function ScanButtons({ onStarted }) {
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api("/api/settings")
      .then((s) => setTarget(s.values["scan.default_target"] || ""))
      .catch(() => {});
  }, []);

  async function start(kind) {
    setBusy(kind);
    setError(null);
    try {
      const run = await api(`/api/scans/${kind}`, { method: "POST", body: kind === "network" ? { target } : undefined });
      onStarted?.(run);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="row">
        <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="192.168.1.0/24"
          aria-label="Network range" style={{ width: 170 }} />
        <button className="primary" disabled={!!busy || !target} onClick={() => start("network")}>
          {busy === "network" ? "Starting…" : "Scan network"}
        </button>
        <button disabled={!!busy} onClick={() => start("wazuh")}>
          {busy === "wazuh" ? "Starting…" : "Pull Wazuh checks"}
        </button>
      </div>
      <ErrorBox error={error} />
    </div>
  );
}
