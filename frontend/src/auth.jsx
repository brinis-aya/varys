import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, session, setUnauthorizedHandler } from "./api";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(session.user);

  const signIn = useCallback((tokenResponse) => {
    session.save(tokenResponse.access_token, tokenResponse.user);
    setUser(tokenResponse.user);
  }, []);

  const signOut = useCallback(async () => {
    try {
      if (session.token) await api("/api/auth/logout", { method: "POST" });
    } catch {
      /* already invalid */
    }
    session.clear();
    setUser(null);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => setUser(null));
  }, []);

  const value = useMemo(
    () => ({ user, isAdmin: user?.role === "admin", signIn, signOut }),
    [user, signIn, signOut]
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  return useContext(AuthContext);
}
