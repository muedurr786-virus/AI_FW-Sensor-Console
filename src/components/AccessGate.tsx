import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Moon,
  Shield,
  ShieldCheck,
  Sun,
  UserCheck,
} from 'lucide-react';

interface AccessGateProps {
  configured: boolean;
  envManaged: boolean;
  darkMode: boolean;
  onToggleTheme: () => void;
  onAuthenticated: (token: string, operatorId: string, role: 'admin' | 'operator') => void;
}

type GateMode = 'login' | 'setup';

export const AccessGate: React.FC<AccessGateProps> = ({
  configured,
  envManaged,
  darkMode,
  onToggleTheme,
  onAuthenticated,
}) => {
  const canSetup = !configured && !envManaged;
  const [mode, setMode] = useState<GateMode>('login');

  const [operatorId, setOperatorId] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [confirmPassword, setConfirmPassword] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // If credentials become configured, lock mode to 'login'
  useEffect(() => {
    if (!canSetup && mode === 'setup') {
      setMode('login');
    }
  }, [canSetup, mode]);

  const switchMode = (next: GateMode) => {
    if (next === 'setup' && !canSetup) return;
    setMode(next);
    setError(null);
    setPassword('');
    setConfirmPassword('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const trimmedId = operatorId.trim();
    if (!trimmedId) {
      setError('Enter your Operator ID.');
      return;
    }
    if (!password) {
      setError('Enter your password.');
      return;
    }

    if (mode === 'setup') {
      if (!/^[a-zA-Z0-9._@-]{3,64}$/.test(trimmedId)) {
        setError('Operator ID must be 3–64 characters (letters, numbers, ., _, @, -).');
        return;
      }
      if (password.length < 8) {
        setError('Password must be at least 8 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = mode === 'setup' ? '/api/auth/setup' : '/api/auth/login';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: trimmedId, password }),
      });

      const data = (await res.json().catch(() => ({}))) as {
        token?: string;
        operatorId?: string;
        role?: 'admin' | 'operator';
        error?: string;
      };

      if (!res.ok || !data.token || !data.operatorId) {
        setError(data.error || 'Authentication failed.');
        return;
      }

      setPassword('');
      setConfirmPassword('');
      onAuthenticated(data.token, data.operatorId, data.role === 'admin' ? 'admin' : 'operator');
    } catch {
      setError('Unable to reach authentication server.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <header className="flex h-14 items-center justify-between border-b border-slate-200 bg-white px-6 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2.5">
          <Shield className="h-5 w-5 text-slate-900 dark:text-slate-100" />
          <span className="font-display text-base font-bold tracking-tight whitespace-nowrap">
            AI_FW Sensor
          </span>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label="Toggle color theme"
          className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
        >
          {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>
      </header>

      <main className="mx-auto flex w-full max-w-5xl flex-1 items-center justify-center p-4 sm:p-8">
        <div className="grid w-full grid-cols-1 items-stretch gap-8 lg:grid-cols-12">
          {/* Left Context Column */}
          <div className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 sm:p-8 lg:col-span-6">
            <div>
              <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Defensive Host Firewall Console
              </span>
              <h1 className="mt-2 font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100 sm:text-3xl">
                Protected Operator Access
              </h1>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Sign in with your Operator ID and password to inspect packet flows, adjust{' '}
                <code className="font-mono text-xs">AI_FW</code> enforcement rules, manage CIDR whitelists, and export the
                hardened Linux deployment bundle.
              </p>

              <dl className="mt-8 space-y-4 border-t border-slate-200 pt-6 text-xs dark:border-slate-800">
                <div className="flex items-start justify-between gap-4">
                  <dt className="font-medium text-slate-900 dark:text-slate-100">Access Method</dt>
                  <dd className="font-mono text-slate-500 dark:text-slate-400">Operator ID + Password</dd>
                </div>
                <div className="flex items-start justify-between gap-4">
                  <dt className="font-medium text-slate-900 dark:text-slate-100">Credential Verification</dt>
                  <dd className="font-mono text-slate-500 dark:text-slate-400">Server-side scrypt</dd>
                </div>
                <div className="flex items-start justify-between gap-4">
                  <dt className="font-medium text-slate-900 dark:text-slate-100">Session Storage</dt>
                  <dd className="font-mono text-slate-500 dark:text-slate-400">In-memory Bearer token</dd>
                </div>
                <div className="flex items-start justify-between gap-4">
                  <dt className="font-medium text-slate-900 dark:text-slate-100">Credential Source</dt>
                  <dd className="font-mono text-slate-500 dark:text-slate-400">
                    {envManaged
                      ? 'Environment Secrets'
                      : configured
                      ? 'Claimed Operator'
                      : 'Awaiting First-Time Setup'}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="mt-8 flex items-center gap-2 border-t border-slate-200 pt-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>Brute-force rate limiting active · Monitor mode safe by default</span>
            </div>
          </div>

          {/* Right Login / Setup Card */}
          <div className="flex flex-col justify-center rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900 sm:p-8 lg:col-span-6">
            {canSetup && (
              <div className="mb-6 flex items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800">
                <button
                  type="button"
                  onClick={() => switchMode('login')}
                  className={`flex-1 rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    mode === 'login'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  Operator Login
                </button>
                <button
                  type="button"
                  onClick={() => switchMode('setup')}
                  className={`flex-1 rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    mode === 'setup'
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  First-Time Setup
                </button>
              </div>
            )}

            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200">
                {mode === 'setup' ? <KeyRound className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
              </div>
              <div>
                <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {mode === 'setup' ? 'Create Operator Credentials' : 'Operator Login'}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {mode === 'setup'
                    ? 'Claim a single Operator ID and password to lock console access.'
                    : 'Enter your Operator ID and password to unlock the console.'}
                </p>
              </div>
            </div>

            {mode === 'login' && canSetup && (
              <div className="mt-4 flex items-center justify-between gap-3 rounded-md border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-300">
                <span>No operator credentials claimed yet.</span>
                <button
                  type="button"
                  onClick={() => switchMode('setup')}
                  className="inline-flex items-center gap-1 font-semibold underline-offset-2 hover:underline whitespace-nowrap shrink-0"
                >
                  <span>Set ID & Password</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            <form onSubmit={handleSubmit} className="mt-6 space-y-4">
              <div>
                <label
                  htmlFor="operator-id"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Operator ID
                </label>
                <input
                  id="operator-id"
                  type="text"
                  autoComplete="username"
                  autoFocus
                  value={operatorId}
                  onChange={(e) => setOperatorId(e.target.value)}
                  placeholder={mode === 'setup' ? 'e.g. secops-admin' : 'Enter Operator ID'}
                  className="mt-1.5 w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>

              <div>
                <label
                  htmlFor="operator-password"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Password
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="operator-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete={mode === 'setup' ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === 'setup' ? 'Minimum 8 characters' : 'Enter password'}
                    className="w-full rounded-md border border-slate-200 bg-white py-2 pr-10 pl-3 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((s) => !s)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>

              {mode === 'setup' && (
                <div>
                  <label
                    htmlFor="operator-password-confirm"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Confirm Password
                  </label>
                  <input
                    id="operator-password-confirm"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                    className="mt-1.5 w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                  />
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
                >
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200"
              >
                <UserCheck className="h-4 w-4" />
                <span>
                  {submitting
                    ? 'Verifying...'
                    : mode === 'setup'
                    ? 'Create Operator & Sign In'
                    : 'Sign In to Console'}
                </span>
              </button>
            </form>

            <p className="mt-5 border-t border-slate-200 pt-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {envManaged
                ? 'Credentials are currently set via server Secrets (OPERATOR_ID / OPERATOR_PASSWORD). Update them in Settings → Secrets to change the active ID or password.'
                : mode === 'setup'
                ? 'Setup locks automatically once claimed. Set OPERATOR_ID and OPERATOR_PASSWORD in Secrets for persistent deployments.'
                : 'Sign in requires an exact match against the configured Operator ID and password.'}
            </p>
          </div>
        </div>
      </main>
    </div>
  );
};
