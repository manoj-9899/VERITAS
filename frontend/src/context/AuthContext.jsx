import { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  fetchCurrentSession,
  loginWithCredentials,
  logoutSession,
} from "../api/authApi.js";
import { clearAuthToken, setUnauthorizedHandler } from "../api/client.js";

const AuthContext = createContext({
  authState: "unauthenticated",
  authUser: null,
  signIn: async () => {},
  signOut: async () => {},
  refreshSession: async () => {},
});

export function AuthProvider({ children, initialUser = null }) {
  const [authState, setAuthState] = useState(
    initialUser ? "authenticated" : "checking"
  );
  const [authUser, setAuthUser] = useState(initialUser);

  const refreshSession = useCallback(async () => {
    setAuthState("checking");
    try {
      const user = await fetchCurrentSession();
      setAuthUser(user);
      setAuthState("authenticated");
      return user;
    } catch {
      clearAuthToken();
      setAuthUser(null);
      setAuthState("unauthenticated");
      return null;
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthUser(null);
      setAuthState("unauthenticated");
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    if (!initialUser) {
      refreshSession();
    }
  }, [initialUser, refreshSession]);

  const signIn = useCallback(async (credentials) => {
    const result = await loginWithCredentials(credentials);
    setAuthUser(result.user);
    setAuthState("authenticated");
    return result.user;
  }, []);

  const signOut = useCallback(async () => {
    try {
      await logoutSession();
    } catch {
      // Clear local client state even if backend is already unreachable.
    } finally {
      clearAuthToken();
      setAuthUser(null);
      setAuthState("unauthenticated");
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{ authState, authUser, signIn, signOut, refreshSession }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
