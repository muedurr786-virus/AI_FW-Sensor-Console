import { useEffect, useState } from 'react';
import {
  Activity,
  FileCode2,
  FolderArchive,
  FlaskConical,
  Globe,
  LogOut,
  Moon,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
  Users,
  Wrench,
} from 'lucide-react';
import { AccessGate } from './components/AccessGate';
import { AdminAccessPanel, Fail2BanConfig } from './components/AdminAccessPanel';
import { ConfigWhitelist } from './components/ConfigWhitelist';
import { DeploymentBundle } from './components/DeploymentBundle';
import { ModelSelfTestLab } from './components/ModelSelfTestLab';
import { SensorSimulator } from './components/SensorSimulator';
import { EdgeDefenseOptions, ServerDefensePanel } from './components/ServerDefensePanel';
import { ServerMaintenance } from './components/ServerMaintenance';
import { buildCodeBundle } from './lib/codeBundle';
import {
  DEFAULT_CONFIG,
  DEFAULT_WHITELIST_TEXT,
  FirewallConfig,
  sanitizeConfig,
} from './lib/firewallEngine';
import { buildZipBlob } from './lib/zipBuilder';

type NavTab = 'simulator' | 'defense' | 'maintenance' | 'config' | 'model' | 'bundle' | 'admin';

const NAV_ITEMS: { id: NavTab; label: string; icon: typeof Activity; adminOnly?: boolean }[] = [
  { id: 'simulator', label: 'Sensor & Simulator', icon: Activity },
  { id: 'defense', label: 'Log & Edge Defense', icon: Globe },
  { id: 'maintenance', label: 'Server Maintenance', icon: Wrench },
  { id: 'config', label: 'Config & Whitelist', icon: SlidersHorizontal },
  { id: 'model', label: 'Model & Self-Test', icon: FlaskConical },
  { id: 'bundle', label: 'Code & Deployment', icon: FileCode2 },
  { id: 'admin', label: 'Operators & Server IPs', icon: Users, adminOnly: true },
];

const STORAGE_CONFIG_KEY = 'aifw_config_v2';
const STORAGE_WHITELIST_KEY = 'aifw_whitelist_v2';
const STORAGE_THEME_KEY = 'aifw_theme_v2';

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('simulator');
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem(STORAGE_THEME_KEY) === 'dark';
    } catch {
      return false;
    }
  });

  const [config, setConfig] = useState<FirewallConfig>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_CONFIG_KEY);
      if (saved) return sanitizeConfig(JSON.parse(saved));
    } catch {
      // Fallback to defaults
    }
    return DEFAULT_CONFIG;
  });

  const [whitelistText, setWhitelistText] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_WHITELIST_KEY) || DEFAULT_WHITELIST_TEXT;
    } catch {
      return DEFAULT_WHITELIST_TEXT;
    }
  });

  const [enforceMode, setEnforceMode] = useState<boolean>(false);
  const [enforceModalOpen, setEnforceModalOpen] = useState<boolean>(false);
  const [enforceConfirmText, setEnforceConfirmText] = useState<string>('');
  const [modelVerified, setModelVerified] = useState<boolean>(true);

  // In-memory session state only (never persisted to localStorage/sessionStorage)
  const [authStatusLoading, setAuthStatusLoading] = useState<boolean>(true);
  const [authConfigured, setAuthConfigured] = useState<boolean>(false);
  const [envManaged, setEnvManaged] = useState<boolean>(false);
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [operatorId, setOperatorId] = useState<string | null>(null);
  const [operatorRole, setOperatorRole] = useState<'admin' | 'operator' | null>(null);
  const [fail2banPolicy, setFail2banPolicy] = useState<Fail2BanConfig>({
    bantime: '1d',
    findtime: '10m',
    maxretry: 3,
  });
  const [sshPort, setSshPort] = useState<number>(2222);
  const [edgeOptions, setEdgeOptions] = useState<EdgeDefenseOptions>({
    rps: 10,
    burst: 20,
    authRpm: 3,
    upstreamPort: 8000,
  });

  const refreshAuthStatus = async () => {
    setAuthStatusLoading(true);
    try {
      const res = await fetch('/api/auth/status');
      if (res.ok) {
        const data = (await res.json()) as { configured: boolean; envManaged: boolean };
        setAuthConfigured(Boolean(data.configured));
        setEnvManaged(Boolean(data.envManaged));
      }
    } catch {
      // Keep safe locked state if backend is unreachable
    } finally {
      setAuthStatusLoading(false);
    }
  };

  useEffect(() => {
    void refreshAuthStatus();
  }, []);

  useEffect(() => {
    if (authStatusLoading) return;
    if (!authToken || !operatorId) {
      if (window.location.pathname !== '/login') {
        window.history.replaceState(null, '', '/login');
      }
    } else if (window.location.pathname === '/login') {
      window.history.replaceState(null, '', '/');
    }
  }, [authStatusLoading, authToken, operatorId]);

  // Periodic server session check & 15-minute idle auto-lock
  useEffect(() => {
    if (!authToken) return;

    let idleTimer: number | undefined;
    const lockForInactivity = () => {
      setAuthToken(null);
      setOperatorId(null);
      setOperatorRole(null);
      setEnforceMode(false);
      void fetch('/api/auth/logout', {
        method: 'POST',
        headers: { Authorization: `Bearer ${authToken}` },
      }).catch(() => {});
    };

    const resetIdleTimer = () => {
      if (idleTimer !== undefined) window.clearTimeout(idleTimer);
      idleTimer = window.setTimeout(lockForInactivity, 15 * 60 * 1000);
    };

    resetIdleTimer();
    const events: (keyof WindowEventMap)[] = ['mousedown', 'keydown', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, resetIdleTimer, { passive: true }));

    const heartbeat = window.setInterval(async () => {
      try {
        const res = await fetch('/api/auth/me', {
          headers: { Authorization: `Bearer ${authToken}` },
        });
        if (!res.ok) {
          setAuthToken(null);
          setOperatorId(null);
          setOperatorRole(null);
          setEnforceMode(false);
        }
      } catch {
        // Retain state on transient offline glitch; server still rejects expired tokens
      }
    }, 5 * 60 * 1000);

    return () => {
      if (idleTimer !== undefined) window.clearTimeout(idleTimer);
      window.clearInterval(heartbeat);
      events.forEach((ev) => window.removeEventListener(ev, resetIdleTimer));
    };
  }, [authToken]);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
    try {
      localStorage.setItem(STORAGE_THEME_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage errors
    }
  }, [darkMode]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_CONFIG_KEY, JSON.stringify(config));
    } catch {
      // Ignore storage errors
    }
  }, [config]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_WHITELIST_KEY, whitelistText);
    } catch {
      // Ignore storage errors
    }
  }, [whitelistText]);

  const handleRequestEnforceChange = (next: boolean) => {
    if (!next) {
      setEnforceMode(false);
      return;
    }
    setEnforceConfirmText('');
    setEnforceModalOpen(true);
  };

  const handleConfirmEnforce = (e: React.FormEvent) => {
    e.preventDefault();
    if (enforceConfirmText.trim() !== 'ENFORCE') return;
    setEnforceMode(true);
    setEnforceModalOpen(false);
    setEnforceConfirmText('');
  };

  const handleDownloadZip = () => {
    const files = buildCodeBundle(config, whitelistText, fail2banPolicy, {
      sshPort,
      ...edgeOptions,
    });
    const blob = buildZipBlob(files.map((f) => ({ name: f.name, content: f.content })));
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ai-firewall-v2.zip';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleAuthenticated = (token: string, id: string, role: 'admin' | 'operator') => {
    setAuthToken(token);
    setOperatorId(id);
    setOperatorRole(role);
    setAuthConfigured(true);
    if (role !== 'admin' && activeTab === 'admin') {
      setActiveTab('simulator');
    }
  };

  const handleSignOut = async () => {
    const token = authToken;
    setAuthToken(null);
    setOperatorId(null);
    setOperatorRole(null);
    setEnforceMode(false);
    setActiveTab('simulator');
    if (token) {
      try {
        await fetch('/api/auth/logout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${token}` },
        });
      } catch {
        // Ignore network errors on sign-out
      }
    }
    void refreshAuthStatus();
  };

  const visibleNavItems = NAV_ITEMS.filter((item) => !item.adminOnly || operatorRole === 'admin');
  const activeNavLabel = visibleNavItems.find((n) => n.id === activeTab)?.label ?? 'Sensor & Simulator';

  if (authStatusLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-50 text-xs text-slate-500 dark:bg-slate-950 dark:text-slate-400">
        Verifying access state...
      </div>
    );
  }

  if (!authToken || !operatorId) {
    return (
      <AccessGate
        configured={authConfigured}
        envManaged={envManaged}
        darkMode={darkMode}
        onToggleTheme={() => setDarkMode((d) => !d)}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Left Sidebar (Desktop) */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:flex">
        <div className="flex h-14 items-center border-b border-slate-200 px-5 dark:border-slate-800">
          <div className="flex items-center gap-2.5">
            <Shield className="h-5 w-5 text-slate-900 dark:text-slate-100" />
            <span className="font-display text-base font-bold tracking-tight whitespace-nowrap">
              AI_FW Sensor
            </span>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {visibleNavItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 p-4 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[11px] text-slate-400 dark:text-slate-500">
                {operatorRole === 'admin' ? 'Admin' : 'Operator'}
              </div>
              <div className="truncate font-mono font-medium text-slate-900 dark:text-slate-100">
                {operatorId}
              </div>
            </div>
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
          <p className="mt-3 leading-relaxed">
            Monitor-first · Dedicated AI_FW chain · Loopback & LAN protected
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Bar */}
        <header className="flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white px-4 dark:border-slate-800 dark:bg-slate-900 sm:px-6">
          <div className="flex items-center gap-2 text-sm">
            <span className="font-medium text-slate-500 dark:text-slate-400">AI_FW Console</span>
            <span className="text-slate-300 dark:text-slate-700">/</span>
            <span className="font-semibold text-slate-900 dark:text-slate-100">{activeNavLabel}</span>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label="Toggle color theme"
              className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>

            <button
              type="button"
              onClick={handleSignOut}
              aria-label="Sign out"
              className="inline-flex h-9 items-center gap-1.5 rounded-md border border-slate-200 px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 lg:hidden whitespace-nowrap shrink-0"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign Out</span>
            </button>

            <button
              type="button"
              onClick={handleDownloadZip}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
            >
              <FolderArchive className="h-3.5 w-3.5" />
              <span>Export Bundle</span>
            </button>
          </div>
        </header>

        {/* Mobile Tab Switcher */}
        <div className="flex overflow-x-auto border-b border-slate-200 bg-white px-4 py-2 dark:border-slate-800 dark:bg-slate-900 lg:hidden">
          <div className="flex items-center gap-1">
            {visibleNavItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                      : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Workspace Viewport */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6">
          {activeTab === 'simulator' && (
            <SensorSimulator
              config={config}
              whitelistText={whitelistText}
              enforceMode={enforceMode}
              onRequestEnforceChange={handleRequestEnforceChange}
              modelVerified={modelVerified}
              onToggleModelVerified={setModelVerified}
            />
          )}

          {activeTab === 'defense' && (
            <ServerDefensePanel
              authToken={authToken}
              operatorRole={operatorRole}
              whitelistText={whitelistText}
              maxretry={fail2banPolicy.maxretry}
              bantime={fail2banPolicy.bantime}
              findtime={fail2banPolicy.findtime}
              edgeOptions={edgeOptions}
              onChangeEdgeOptions={setEdgeOptions}
            />
          )}

          {activeTab === 'maintenance' && (
            <ServerMaintenance
              sshPort={sshPort}
              onChangeSshPort={setSshPort}
            />
          )}

          {activeTab === 'config' && (
            <ConfigWhitelist
              config={config}
              onChangeConfig={setConfig}
              whitelistText={whitelistText}
              onChangeWhitelist={setWhitelistText}
            />
          )}

          {activeTab === 'model' && (
            <ModelSelfTestLab
              config={config}
              whitelistText={whitelistText}
              modelVerified={modelVerified}
              onToggleModelVerified={setModelVerified}
            />
          )}

          {activeTab === 'bundle' && (
            <DeploymentBundle
              config={config}
              whitelistText={whitelistText}
              fail2ban={fail2banPolicy}
              edgeOptions={{ sshPort, ...edgeOptions }}
              onDownloadZip={handleDownloadZip}
            />
          )}

          {activeTab === 'admin' && operatorRole === 'admin' && (
            <AdminAccessPanel
              authToken={authToken}
              onFail2BanSync={setFail2banPolicy}
            />
          )}
        </main>
      </div>

      {/* ENFORCE Mode Confirmation Modal (Mirrors CLI confirmation prompt) */}
      {enforceModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 p-4">
          <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-lg dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2.5 text-red-700 dark:text-red-400">
              <ShieldAlert className="h-5 w-5 shrink-0" />
              <h2 className="text-base font-semibold">Confirm ENFORCE Mode</h2>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              ENFORCE mode will insert active DROP rules into the <code className="font-mono">AI_FW</code> chain for
              non-whitelisted IPs exceeding confidence <code className="font-mono">{config.confidence}</code> or port-scan
              thresholds. Type <code className="font-mono font-semibold">ENFORCE</code> to continue.
            </p>

            <form onSubmit={handleConfirmEnforce} className="mt-4 space-y-4">
              <input
                type="text"
                autoFocus
                value={enforceConfirmText}
                onChange={(e) => setEnforceConfirmText(e.target.value)}
                placeholder="Type ENFORCE"
                className="w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setEnforceModalOpen(false)}
                  className="rounded-md border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  Stay in Monitor
                </button>
                <button
                  type="submit"
                  disabled={enforceConfirmText.trim() !== 'ENFORCE'}
                  className="rounded-md bg-red-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-red-700 disabled:opacity-40"
                >
                  Enable Enforce
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
