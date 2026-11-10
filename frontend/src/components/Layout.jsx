import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../auth";
import { useTheme } from "../theme";
import CommandPalette from "./CommandPalette";
import Icon, { LogoMark } from "./icons";
import { LanguagePicker, useT } from "../i18n";

export default function Layout({ children }) {
  const { user, isAdmin, signOut } = useAuth();
  const [theme, toggleTheme] = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const { t } = useT();
  const link = (to, label, icon, end = false) => (
    <NavLink to={to} end={end} className={({ isActive }) => (isActive ? "active" : "")}>
      <Icon name={icon} /> {t(label)}
    </NavLink>
  );
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <LogoMark size={38} />
          <div>
            Varys
            <small>{t("evidence, not screenshots")}</small>
          </div>
        </div>
        <nav className="nav">
          <div className="section">{t("Monitor")}</div>
          {link("/", "Dashboard", "dashboard", true)}
          {link("/devices", "Devices", "devices")}
          {link("/map", "Network map", "map")}
          {link("/evidence", "Evidence", "evidence")}
          {link("/compliance", "Compliance", "badge")}
          <div className="section">{t("Operate")}</div>
          {link("/remediation", "Remediation", "wrench")}
          {link("/vulnerabilities", "Vulnerabilities", "bug")}
          {link("/scans", "Scans", "scans")}
          {link("/reports", "Reports", "reports")}
          {link("/checks", "Check catalogue", "checks")}
          {isAdmin && (
            <>
              <div className="section">{t("Administration")}</div>
              {link("/agents", "Add a server", "plus")}
              {link("/users", "Users", "users")}
              {link("/settings", "Settings", "settings")}
            </>
          )}
        </nav>
        <button className="kbd-hint" onClick={() => window.dispatchEvent(new Event("sp-open-palette"))}>
          <span className="row" style={{ gap: 8 }}><Icon name="search" size={15} /> {t("Jump to…")}</span>
          <kbd>Ctrl K</kbd>
        </button>
        <div className="me">
          <div className="who">
            <div className="avatar">{(user?.username || "?").slice(0, 1).toUpperCase()}</div>
            <div style={{ minWidth: 0 }}>
              <NavLink to="/account" style={{ color: "var(--text)", fontWeight: 600 }}>{user?.username}</NavLink>
              <div className="small muted">{t(user?.role === "admin" ? "Administrator" : "Viewer (read only)")}</div>
            </div>
          </div>
          <LanguagePicker />
          <div className="row">
            <button className="icon" onClick={toggleTheme} title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              aria-label="Toggle theme">
              <Icon name={theme === "dark" ? "sun" : "moon"} />
            </button>
            <button onClick={async () => { await signOut(); navigate("/login"); }}>
              <span className="row" style={{ gap: 6, justifyContent: "center" }}><Icon name="logout" size={15} /> {t("Sign out")}</span>
            </button>
          </div>
        </div>
      </aside>
      <main className="main fade-in" key={location.pathname}>{children}</main>
      <CommandPalette />
    </div>
  );
}

/** Background for the login and setup screens: drifting glow orbs and a scan line. */
export function AuthShell({ children }) {
  useTheme();
  return (
    <div className="auth-screen">
      <div className="scan-bg" />
      <div className="orb" style={{ width: 420, height: 420, background: "var(--primary)", top: "-120px", right: "-80px" }} />
      <div className="orb" style={{ width: 380, height: 380, background: "var(--violet)", bottom: "-140px", left: "-100px" }} />
      {children}
    </div>
  );
}
