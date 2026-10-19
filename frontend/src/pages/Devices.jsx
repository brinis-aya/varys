import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { DeviceStatus, Empty, ErrorBox, fmtDate, Loading, SeverityBadge } from "../components/ui";
import { useApi } from "../hooks";

export function DeviceTable({ devices }) {
  const navigate = useNavigate();
  if (!devices.length) return <Empty>No devices found yet. Start a network scan or a Wazuh collection.</Empty>;
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Device</th>
            <th>IP / MAC</th>
            <th>Type / OS</th>
            <th>Status</th>
            <th>Exposure</th>
            <th>Checks</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id} className="clickable" onClick={() => navigate(`/devices/${d.id}`)}>
              <td>
                <strong>{d.wazuh_agent_name || d.hostname || d.ip}</strong>
                {d.wazuh_agent_id && <div className="small muted">Wazuh agent {d.wazuh_agent_id} ({d.wazuh_status})</div>}
              </td>
              <td className="mono">
                {d.ip}
                {d.mac && <div className="small muted">{d.mac}</div>}
              </td>
              <td>
                <span style={{ textTransform: "capitalize" }}>{d.type}</span>
                <div className="small muted">{d.os || d.vendor || ""}</div>
              </td>
              <td><DeviceStatus status={d.status} /></td>
              <td>
                <SeverityBadge severity={d.risk_level} /> <span className="small muted">{d.open_ports} open</span>
              </td>
              <td>
                <span style={{ color: "var(--pass)" }}>{d.passed} ✓</span>{" "}
                <span style={{ color: d.failed ? "var(--fail)" : "var(--muted)" }}>{d.failed} ✗</span>
              </td>
              <td className="small muted">{fmtDate(d.last_seen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Devices() {
  const { data, error, loading, reload } = useApi("/api/devices", { pollMs: 20000 });
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [onlyFailing, setOnlyFailing] = useState(false);

  const filtered = useMemo(() => {
    const term = q.toLowerCase();
    return (data || []).filter(
      (d) =>
        (!term || [d.ip, d.hostname, d.mac, d.os, d.wazuh_agent_name].some((v) => v && v.toLowerCase().includes(term))) &&
        (!status || d.status === status) &&
        (!onlyFailing || d.failed > 0)
    );
  }, [data, q, status, onlyFailing]);

  return (
    <div className="stack">
      <div className="page-head">
        <div>
          <h1>Devices</h1>
          <div className="muted small">Everything found on the network and every Wazuh agent.</div>
        </div>
      </div>
      <div className="card stack">
        <div className="row">
          <input placeholder="Search IP, name, MAC, OS…" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 260 }} />
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            <option value="up">Online</option>
            <option value="down">Offline</option>
          </select>
          <label className="check">
            <input type="checkbox" checked={onlyFailing} onChange={(e) => setOnlyFailing(e.target.checked)} /> Only with failed checks
          </label>
        </div>
        <ErrorBox error={error} onRetry={reload} />
        {loading && !data ? <Loading /> : <DeviceTable devices={filtered} />}
      </div>
    </div>
  );
}
