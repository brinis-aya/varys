import { useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { api } from "./api";
import { useAuth } from "./auth";
import Layout from "./components/Layout";
import { ErrorBox, Loading } from "./components/ui";
import Account from "./pages/Account";
import AddServer from "./pages/AddServer";
import Compliance from "./pages/Compliance";
import Remediation from "./pages/Remediation";
import SharedView from "./pages/SharedView";
import Vulnerabilities from "./pages/Vulnerabilities";
import Checks from "./pages/Checks";
import Dashboard from "./pages/Dashboard";
import DeviceDetail from "./pages/DeviceDetail";
import Devices from "./pages/Devices";
import Evidence from "./pages/Evidence";
import EvidenceDetail from "./pages/EvidenceDetail";
import Login from "./pages/Login";
import NetworkMap from "./pages/NetworkMap";
import Reports from "./pages/Reports";
import Scans from "./pages/Scans";
import Settings from "./pages/Settings";
import Setup from "./pages/Setup";
import Users from "./pages/Users";

function Protected({ children, admin = false }) {
  const { user, isAdmin } = useAuth();
  const location = useLocation();
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  // Display only: the backend enforces the role on every request anyway.
  if (admin && !isAdmin) return <Navigate to="/" replace />;
  return <Layout>{children}</Layout>;
}

export default function App() {
  const [setup, setSetup] = useState(null);
  const [error, setError] = useState(null);
  const location = useLocation();
  const onSetupPage = location.pathname === "/setup";

  useEffect(() => {
    api("/api/setup/status")
      .then((s) => setSetup(s))
      .catch((e) => setError(e));
  }, [onSetupPage]);

  // The auditor view is public (its link is the credential) and has its own layout.
  if (location.pathname.startsWith("/share/")) {
    return <Routes><Route path="/share/:token" element={<SharedView />} /></Routes>;
  }

  if (error)
    return (
      <div className="auth-screen">
        <div className="card auth-card stack">
          <h2>Varys</h2>
          <ErrorBox error={error} onRetry={() => window.location.reload()} />
        </div>
      </div>
    );
  if (!setup) return <Loading />;

  if (!setup.admin_exists && location.pathname !== "/setup") return <Navigate to="/setup" replace />;

  return (
    <Routes>
      <Route
        path="/setup"
        element={setup.admin_exists ? <Navigate to="/login" replace /> : <Setup onDone={() => setSetup({ admin_exists: true })} />}
      />
      <Route path="/login" element={<Login />} />
      <Route path="/" element={<Protected><Dashboard /></Protected>} />
      <Route path="/devices" element={<Protected><Devices /></Protected>} />
      <Route path="/devices/:id" element={<Protected><DeviceDetail /></Protected>} />
      <Route path="/evidence" element={<Protected><Evidence /></Protected>} />
      <Route path="/evidence/:id" element={<Protected><EvidenceDetail /></Protected>} />
      <Route path="/scans" element={<Protected><Scans /></Protected>} />
      <Route path="/map" element={<Protected><NetworkMap /></Protected>} />
      <Route path="/reports" element={<Protected><Reports /></Protected>} />
      <Route path="/checks" element={<Protected><Checks /></Protected>} />
      <Route path="/remediation" element={<Protected><Remediation /></Protected>} />
      <Route path="/compliance" element={<Protected><Compliance /></Protected>} />
      <Route path="/vulnerabilities" element={<Protected><Vulnerabilities /></Protected>} />
      <Route path="/agents" element={<Protected admin><AddServer /></Protected>} />
      <Route path="/account" element={<Protected><Account /></Protected>} />
      <Route path="/users" element={<Protected admin><Users /></Protected>} />
      <Route path="/settings" element={<Protected admin><Settings /></Protected>} />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
