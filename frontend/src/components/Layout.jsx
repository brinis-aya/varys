import { NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../auth";

const ICONS = {
  dashboard: "▦", devices: "🖥", evidence: "🧾", scans: "⟳", map: "🗺", reports: "✎", checks: "☑",
  users: "👥", settings: "⚙",
};

export default function Layout({ children }) {
  const { user, isAdmin, signOut } = useAuth();
  const navigate = useNavigate();
  const link = (to, label, icon, end = false) => (
    <NavLink to={to} end={end} className={({ isActive }) => (isActive ? "active" : "")}>
      <span aria-hidden="true">{ICONS[icon]}</span> {label}
    </NavLink>
  );
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <img src="/favicon.svg" alt="" /> SentinelProof
        </div>
        <nav className="nav">
          <div className="section">Monitor</div>
          {link("/", "Dashboard", "dashboard", true)}
          {link("/devices", "Devices", "devices")}
          {link("/map", "Network map", "map")}
          {link("/evidence", "Evidence", "evidence")}
          <div className="section">Operate</div>
          {link("/scans", "Scans", "scans")}
          {link("/reports", "Reports", "reports")}
          {link("/checks", "Check catalogue", "checks")}
          {isAdmin && (
            <>
              <div className="section">Administration</div>
              {link("/users", "Users", "users")}
              {link("/settings", "Settings", "settings")}
            </>
          )}
        </nav>
        <div className="me">
          <div>
            <NavLink to="/account" style={{ color: "#fff" }}>{user?.username}</NavLink>{" "}
            <span className="badge na">{user?.role}</span>
          </div>
          <button
            onClick={async () => {
              await signOut();
              navigate("/login");
            }}
          >
            Sign out
          </button>
        </div>
      </aside>
      <main className="main">{children}</main>
    </div>
  );
}
