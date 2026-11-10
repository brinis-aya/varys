import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import Icon from "../components/icons";
import { DeviceStatus, Empty, ErrorBox, fmtDate, Loading, SeverityBadge } from "../components/ui";
import { RiskRing } from "../components/viz";
import { CriticalityBadge } from "../components/fix";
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
                <strong>{d.wazuh_agent_name || d.hostname || d.ip}</strong> <CriticalityBadge value={d.criticality} />
                {d.owner && <div className="small muted">{d.owner}</div>}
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
                {d.vulns > 0 && <div className="small" style={{ color: "var(--fail)" }}>{d.vulns} CVE</div>}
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

function DeviceCards({ devices }) {
  const navigate = useNavigate();
  if (!devices.length) return <Empty>No devices found yet. Start a network scan or a Wazuh collection.</Empty>;
  return (
    <div className="device-grid">
      {devices.map((d) => (
        <div key={d.id} className="card device-card" onClick={() => navigate(`/devices/${d.id}`)}>
          <div className="top">
            <RiskRing passed={d.passed} failed={d.failed} risk={d.status === "up" ? d.risk_level : "info"} />
            <div style={{ minWidth: 0 }}>
              <div className="name">{d.wazuh_agent_name || d.hostname || d.ip}</div>
              <div className="mono small muted">{d.ip} <CriticalityBadge value={d.criticality} /></div>
              {d.vulns > 0 && <div className="small" style={{ color: "var(--fail)" }}>{d.vulns} CVE</div>}
            </div>
          </div>
          <div className="row" style={{ marginTop: 14 }}>
            <DeviceStatus status={d.status} />
            <SeverityBadge severity={d.risk_level} />
            {d.wazuh_agent_id && <span className="badge na">Wazuh</span>}
          </div>
          <div className="row small" style={{ marginTop: 12, justifyContent: "space-between" }}>
            <span className="muted" style={{ textTransform: "capitalize" }}>{d.type}{d.os ? ` · ${d.os}` : ""}</span>
          </div>
          <div className="row small" style={{ marginTop: 6 }}>
            <span style={{ color: "var(--pass)" }}>{d.passed} passed</span>
            <span style={{ color: d.failed ? "var(--fail)" : "var(--muted)" }}>{d.failed} failed</span>
            <span className="muted">{d.open_ports} open ports</span>
          </div>
        </div>
      ))}
    </div>
  );
}

export default function Devices() {
  const { data, error, loading, reload } = useApi("/api/devices", { pollMs: 20000 });
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [onlyFailing, setOnlyFailing] = useState(false);
  const [view, setView] = useState("cards");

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
          <div className="eyebrow">Inventory</div>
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
          <span className="spacer" />
          <div className="seg" role="group" aria-label="View">
            <button className={view === "cards" ? "active" : ""} onClick={() => setView("cards")} title="Cards"><Icon name="grid" size={16} /></button>
            <button className={view === "table" ? "active" : ""} onClick={() => setView("table")} title="Table"><Icon name="list" size={16} /></button>
          </div>
        </div>
        <ErrorBox error={error} onRetry={reload} />
        {loading && !data ? <Loading /> : view === "cards" ? <DeviceCards devices={filtered} /> : <DeviceTable devices={filtered} />}
      </div>
    </div>
  );
}
