import { useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, refreshSession, setAccessToken, setSessionExpiredHandler } from "@/api/client";
import type { TokenResponse, User } from "@/api/types";

interface AuthCtx {
  user: User | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, password: string, name: string) => Promise<void>;
  logout: () => Promise<void>;
}

const Ctx = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const qc = useQueryClient();

  const adopt = useCallback((tok: TokenResponse) => {
    setAccessToken(tok.access_token);
    setUser(tok.user);
  }, []);

  // restore the session from the httpOnly refresh cookie
  useEffect(() => {
    let alive = true;
    refreshSession().then((tok) => {
      if (!alive) return;
      if (tok) setUser(tok.user);
      setLoading(false);
    });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    setSessionExpiredHandler(() => {
      setAccessToken(null);
      setUser(null);
      qc.clear();
    });
    return () => setSessionExpiredHandler(null);
  }, [qc]);

  const login = useCallback(async (email: string, password: string) => adopt(await api.login(email, password)), [adopt]);
  const register = useCallback(
    async (email: string, password: string, name: string) => adopt(await api.register(email, password, name)),
    [adopt],
  );
  const logout = useCallback(async () => {
    await api.logout();
    setAccessToken(null);
    setUser(null);
    qc.clear();
  }, [qc]);

  const value = useMemo(() => ({ user, loading, login, register, logout }), [user, loading, login, register, logout]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
