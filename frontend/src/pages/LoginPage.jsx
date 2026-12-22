import { Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { useState } from "react";

/**
 * Minimal Light Editorial offline sign-in view verifying credentials
 * against FastAPI (/api/auth/login) for strict server-side RBAC.
 */
export function LoginPage({
  onSignIn,
  connectionState = "checking",
  onRefreshHealth,
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState(null);

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!username.trim() || !password) {
      setErrorMessage("Enter both username and password.");
      return;
    }
    setSubmitting(true);
    setErrorMessage(null);
    try {
      await onSignIn({ username: username.trim(), password });
    } catch (err) {
      setErrorMessage(err?.message || "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#F7F6F2] px-4 py-12 text-[#202824]">
      <div className="w-full max-w-md transition-all duration-200">
        {/* Editorial Brand Mark */}
        <div className="mb-8 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-md border border-[#347A6A]/25 bg-[#E8F1ED] text-[#347A6A]">
              <ShieldCheck aria-hidden="true" className="h-5 w-5" />
            </div>
            <div>
              <h1 className="font-headline text-xl font-medium tracking-tight text-[#202824]">
                VERITAS
              </h1>
              <p className="text-[11px] font-medium uppercase tracking-[0.12em] text-[#69736D]">
                Local Enclave Sign In
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onRefreshHealth}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#E5E5DE] bg-[#FFFFFF] px-2.5 py-1 text-[11px] font-medium text-[#69736D] transition-colors hover:bg-[#F0EFE9] hover:text-[#202824]"
          >
            <span
              aria-hidden="true"
              className={`h-1.5 w-1.5 rounded-full ${
                connectionState === "connected"
                  ? "bg-[#27845B]"
                  : connectionState === "disconnected"
                    ? "bg-[#C34D4D]"
                    : "bg-[#4779A8] animate-pulse"
              }`}
            />
            <span>
              {connectionState === "connected"
                ? "Backend Online"
                : connectionState === "disconnected"
                  ? "Backend Offline"
                  : "Checking"}
            </span>
            <RefreshCw aria-hidden="true" className="h-3 w-3 opacity-70" />
          </button>
        </div>

        {/* Sign-in Card */}
        <div className="rounded-lg border border-[#E5E5DE] bg-[#FFFFFF] p-7 shadow-xs">
          <div className="border-b border-[#E5E5DE] pb-4">
            <h2 className="font-headline text-lg font-medium text-[#202824]">
              Authenticate Operator Role
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-[#69736D]">
              Access is scoped server-side to either{" "}
              <strong className="font-medium text-[#202824]">Administrator</strong> or{" "}
              <strong className="font-medium text-[#202824]">Investigator</strong>{" "}
              capabilities via short-lived signed sessions.
            </p>
          </div>

          {errorMessage && (
            <div
              role="alert"
              className="mt-4 rounded-md border border-[#C34D4D]/30 bg-[#FCEAEA] px-3.5 py-2.5 text-xs text-[#C34D4D]"
            >
              {errorMessage}
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            <div>
              <label
                htmlFor="veritas-username"
                className="block text-xs font-medium text-[#202824]"
              >
                Username
              </label>
              <input
                id="veritas-username"
                name="username"
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin or investigator"
                className="vt-input mt-1.5 block w-full px-3 py-2 text-sm"
                disabled={submitting}
              />
            </div>

            <div>
              <label
                htmlFor="veritas-password"
                className="block text-xs font-medium text-[#202824]"
              >
                Password
              </label>
              <input
                id="veritas-password"
                name="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter enclave passphrase"
                className="vt-input mt-1.5 block w-full px-3 py-2 text-sm"
                disabled={submitting}
              />
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="vt-btn-primary mt-2 inline-flex w-full items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium"
            >
              <Lock aria-hidden="true" className="h-3.5 w-3.5" />
              <span>{submitting ? "Verifying Session..." : "Sign In to VERITAS"}</span>
            </button>
          </form>

          {/* Local Offline Reference */}
          <div className="mt-6 rounded-md border border-[#E5E5DE] bg-[#F7F6F2] px-3.5 py-3 text-[11px] text-[#69736D]">
            <p className="font-medium text-[#202824]">
              Offline Local Development Accounts
            </p>
            <div className="mt-1.5 grid grid-cols-1 gap-1 font-mono text-[11px] sm:grid-cols-2">
              <span>admin / veritas-admin-local</span>
              <span>investigator / veritas-investigator-local</span>
            </div>
          </div>
        </div>

        <p className="mt-5 text-center font-mono text-[11px] text-[#929A94]">
          127.0.0.1 · Air-Gapped RBAC · Argon2id + HMAC-SHA256 Sessions
        </p>
      </div>
    </div>
  );
}
