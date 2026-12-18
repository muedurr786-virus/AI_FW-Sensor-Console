import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Ban,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Globe,
  Monitor,
  Play,
  Plus,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  buildNginx401403Filter,
  buildNginxEdgeWaf,
  buildWindowsFail2BanPs1,
} from '../lib/codeBundle';
import { formatTime, isWhitelisted } from '../lib/firewallEngine';

export interface EdgeDefenseOptions {
  rps: number;
  burst: number;
  authRpm: number;
  upstreamPort: number;
}

interface ServerDefensePanelProps {
  authToken: string;
  operatorRole: 'admin' | 'operator' | null;
  whitelistText: string;
  maxretry: number;
  bantime: string;
  findtime: string;
  edgeOptions: EdgeDefenseOptions;
  onChangeEdgeOptions: (next: EdgeDefenseOptions) => void;
}

type LogService = 'SSH' | 'Nginx' | 'Apache' | 'FTP';
type TargetPlatform = 'linux' | 'windows';

interface ThreatIndicator {
  ip: string;
  category: 'ssh-bruteforce' | 'http-flood' | 'ftp-spray' | 'scanner';
  reports: number;
  confidence: number;
  source: 'community' | 'local-sensor';
  addedAt: number;
  active: boolean;
}

interface ServerDefensePolicy {
  proactiveIntelEnabled: boolean;
  shareAnonymizedSignals: boolean;
  edgeBurstEnabled: boolean;
  maxHitsPer10s: number;
  autoBanOnBurst: boolean;
}

interface LogEventRow {
  id: string;
  timestamp: number;
  service: LogService;
  sourceIp: string;
  detail: string;
  strikeCount: number;
  outcome: 'monitored' | 'auto-blocked' | 'whitelisted' | 'proactive-blocked';
}

const DEFAULT_INDICATORS: ThreatIndicator[] = [
  {
    ip: '185.220.101.47',
    category: 'ssh-bruteforce',
    reports: 1420,
    confidence: 0.99,
    source: 'community',
    addedAt: Date.now() - 86_400_000,
    active: true,
  },
  {
    ip: '45.155.205.233',
    category: 'http-flood',
    reports: 874,
    confidence: 0.97,
    source: 'community',
    addedAt: Date.now() - 43_200_000,
    active: true,
  },
  {
    ip: '91.240.118.172',
    category: 'ftp-spray',
    reports: 519,
    confidence: 0.96,
    source: 'community',
    addedAt: Date.now() - 21_600_000,
    active: true,
  },
  {
    ip: '194.26.135.84',
    category: 'scanner',
    reports: 2310,
    confidence: 0.99,
    source: 'community',
    addedAt: Date.now() - 7_200_000,
    active: true,
  },
];

const SERVICE_META: Record<
  LogService,
  { logPathLinux: string; logPathWindows: string; sampleIp: string; sampleDetail: string }
> = {
  SSH: {
    logPathLinux: '/var/log/auth.log',
    logPathWindows: 'Security Event ID 4625 (RDP/OpenSSH)',
    sampleIp: '203.0.113.44',
    sampleDetail: 'Failed password for invalid user admin port 22 ssh2',
  },
  Nginx: {
    logPathLinux: '/var/log/nginx/access.log (nginx-401-403)',
    logPathWindows: 'C:\\nginx\\logs\\access.log',
    sampleIp: '198.51.100.72',
    sampleDetail:
      '198.51.100.72 - - [18/Dec/2026:07:01:46 +0000] "POST /api/auth/login HTTP/1.1" 401 128',
  },
  Apache: {
    logPathLinux: '/var/log/apache2/error.log',
    logPathWindows: 'C:\\Apache24\\logs\\error.log',
    sampleIp: '198.51.100.91',
    sampleDetail: 'AH01617: user root: authentication failure for "/wp-login.php"',
  },
  FTP: {
    logPathLinux: '/var/log/vsftpd.log',
    logPathWindows: 'IIS FTP / FileZilla Logon Failure',
    sampleIp: '203.0.113.88',
    sampleDetail: 'FAIL LOGIN: Client "203.0.113.88" user "backup" 530 Login incorrect',
  },
};

export const ServerDefensePanel: React.FC<ServerDefensePanelProps> = ({
  authToken,
  operatorRole,
  whitelistText,
  maxretry,
  bantime,
  findtime,
  edgeOptions,
  onChangeEdgeOptions,
}) => {
  const [targetOs, setTargetOs] = useState<TargetPlatform>('linux');
  const [enabledServices, setEnabledServices] = useState<Record<LogService, boolean>>({
    SSH: true,
    Nginx: true,
    Apache: true,
    FTP: true,
  });

  const [logEvents, setLogEvents] = useState<LogEventRow[]>([]);
  const [strikeMap, setStrikeMap] = useState<Record<string, number>>({});
  const [bannedIps, setBannedIps] = useState<Record<string, { service: LogService; at: number }>>({});

  // Live server policy + collaborative threat intel
  const [policy, setPolicy] = useState<ServerDefensePolicy>({
    proactiveIntelEnabled: true,
    shareAnonymizedSignals: true,
    edgeBurstEnabled: true,
    maxHitsPer10s: 40,
    autoBanOnBurst: true,
  });
  const [indicators, setIndicators] = useState<ThreatIndicator[]>(DEFAULT_INDICATORS);
  const [newThreatIp, setNewThreatIp] = useState<string>('');
  const [newThreatCat, setNewThreatCat] = useState<ThreatIndicator['category']>('ssh-bruteforce');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [burstRunning, setBurstRunning] = useState<boolean>(false);
  const [burstResult, setBurstResult] = useState<{
    total: number;
    liveOk: number;
    live429: number;
    nginxSimulatedOk: number;
    nginxSimulated429: number;
  } | null>(null);

  const fetchDefenseState = useCallback(async () => {
    if (operatorRole !== 'admin') return;
    try {
      const res = await fetch('/api/admin/defense', {
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (!res.ok) return;
      const data = (await res.json()) as {
        policy: ServerDefensePolicy;
        indicators: ThreatIndicator[];
      };
      setPolicy(data.policy);
      setIndicators(data.indicators);
    } catch {
      // Keep local fallback state if request fails
    }
  }, [authToken, operatorRole]);

  useEffect(() => {
    void fetchDefenseState();
  }, [fetchDefenseState]);

  const updatePolicy = async (patch: Partial<ServerDefensePolicy>) => {
    const next = { ...policy, ...patch };
    setPolicy(next);
    setError(null);
    setFeedback(null);

    if (operatorRole !== 'admin') {
      setFeedback('Updated simulation defense toggles (Admin sign-in required to persist on server).');
      return;
    }

    try {
      const res = await fetch('/api/admin/defense', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify(next),
      });
      const data = (await res.json().catch(() => ({}))) as {
        error?: string;
        policy?: ServerDefensePolicy;
      };
      if (!res.ok || !data.policy) {
        setError(data.error || 'Could not update defense policy.');
        return;
      }
      setPolicy(data.policy);
      setFeedback('Server defense policy updated.');
    } catch {
      setError('Unable to reach server.');
    }
  };

  const handleAddThreatIndicator = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setFeedback(null);
    const cleaned = newThreatIp.trim();
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(cleaned)) {
      setError('Enter a valid IPv4 address.');
      return;
    }
    if (isWhitelisted(cleaned, whitelistText).matched) {
      setError('Protected by whitelist.txt — cannot add whitelisted IP to threat blocklist.');
      return;
    }

    if (operatorRole === 'admin') {
      try {
        const res = await fetch('/api/admin/threat-intel', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authToken}`,
          },
          body: JSON.stringify({ ip: cleaned, category: newThreatCat, active: true }),
        });
        const data = (await res.json().catch(() => ({}))) as {
          error?: string;
          indicator?: ThreatIndicator;
        };
        if (!res.ok) {
          setError(data.error || 'Could not publish indicator.');
          return;
        }
        await fetchDefenseState();
      } catch {
        setError('Unable to reach server.');
        return;
      }
    } else {
      setIndicators((prev) => [
        {
          ip: cleaned,
          category: newThreatCat,
          reports: 1,
          confidence: 0.96,
          source: 'local-sensor',
          addedAt: Date.now(),
          active: true,
        },
        ...prev.filter((item) => item.ip !== cleaned),
      ]);
    }
    setNewThreatIp('');
    setFeedback(`Proactive block active for ${cleaned} (${newThreatCat}).`);
  };

  const simulateServiceHit = (service: LogService, overrideIp?: string) => {
    if (!enabledServices[service]) return;
    const meta = SERVICE_META[service];
    const ip = overrideIp ?? meta.sampleIp;
    const now = Date.now();
    const wl = isWhitelisted(ip, whitelistText);

    if (wl.matched) {
      setLogEvents((prev) => [
        {
          id: `log-${now}-${Math.random().toString(16).slice(2, 6)}`,
          timestamp: now,
          service,
          sourceIp: ip,
          detail: meta.sampleDetail,
          strikeCount: 0,
          outcome: 'whitelisted',
        },
        ...prev.slice(0, 39),
      ]);
      return;
    }

    const proactiveHit =
      policy.proactiveIntelEnabled && indicators.some((ind) => ind.active && ind.ip === ip);
    if (proactiveHit) {
      setLogEvents((prev) => [
        {
          id: `log-${now}-${Math.random().toString(16).slice(2, 6)}`,
          timestamp: now,
          service,
          sourceIp: ip,
          detail: `Pre-blocked via global threat intel before ${service} handshake`,
          strikeCount: maxretry,
          outcome: 'proactive-blocked',
        },
        ...prev.slice(0, 39),
      ]);
      return;
    }

    const nextCount = (strikeMap[ip] ?? 0) + 1;
    const triggeredBan = nextCount >= maxretry;

    setStrikeMap((prev) => ({ ...prev, [ip]: nextCount }));
    if (triggeredBan) {
      setBannedIps((prev) => ({
        ...prev,
        [ip]: { service, at: now },
      }));
    }

    setLogEvents((prev) => [
      {
        id: `log-${now}-${Math.random().toString(16).slice(2, 6)}`,
        timestamp: now,
        service,
        sourceIp: ip,
        detail: meta.sampleDetail,
        strikeCount: nextCount,
        outcome: triggeredBan ? 'auto-blocked' : 'monitored',
      },
      ...prev.slice(0, 39),
    ]);
  };

  const simulateThreeStrikeBurst = (service: LogService) => {
    const ip = SERVICE_META[service].sampleIp;
    const startCount = strikeMap[ip] ?? 0;
    const wl = isWhitelisted(ip, whitelistText);
    const now = Date.now();

    if (wl.matched) {
      simulateServiceHit(service, ip);
      return;
    }

    const newRows: LogEventRow[] = [];
    let finalCount = startCount;
    for (let step = 1; step <= maxretry; step++) {
      finalCount = startCount + step;
      const isBan = finalCount >= maxretry;
      newRows.unshift({
        id: `log-${now}-${step}-${Math.random().toString(16).slice(2, 6)}`,
        timestamp: now + step * 150,
        service,
        sourceIp: ip,
        detail: SERVICE_META[service].sampleDetail,
        strikeCount: finalCount,
        outcome: isBan ? 'auto-blocked' : 'monitored',
      });
    }

    setStrikeMap((prev) => ({ ...prev, [ip]: finalCount }));
    setBannedIps((prev) => ({ ...prev, [ip]: { service, at: now } }));
    setLogEvents((prev) => [...newRows, ...prev].slice(0, 40));
  };

  const resetLogWatcher = () => {
    setLogEvents([]);
    setStrikeMap({});
    setBannedIps({});
  };

  const nginxConfigPreview = useMemo(
    () =>
      buildNginxEdgeWaf(
        edgeOptions.rps,
        edgeOptions.burst,
        edgeOptions.authRpm,
        edgeOptions.upstreamPort
      ),
    [edgeOptions]
  );

  const nginxFilterDeploySnippet = useMemo(
    () => `sudo tee /etc/fail2ban/filter.d/nginx-401-403.conf > /dev/null <<'EOF'
${buildNginx401403Filter().trimEnd()}
EOF
sudo tee -a /etc/fail2ban/jail.local > /dev/null <<'EOF'

[nginx-401-403]
enabled  = true
port     = http,https
filter   = nginx-401-403
logpath  = /var/log/nginx/access.log
maxretry = ${maxretry}
findtime = ${findtime}
bantime  = ${bantime}
EOF
sudo systemctl restart fail2ban
sudo fail2ban-client status nginx-401-403`,
    [maxretry, findtime, bantime]
  );

  const windowsScriptPreview = useMemo(
    () => buildWindowsFail2BanPs1(maxretry, 10, bantime === '-1' ? -1 : 24),
    [maxretry, bantime]
  );

  const handleRunHealthBurstTest = async () => {
    setBurstRunning(true);
    setError(null);
    const total = 35;
    try {
      const statuses = await Promise.all(
        Array.from({ length: total }, () =>
          fetch('/api/health')
            .then((r) => r.status)
            .catch(() => 0)
        )
      );
      const liveOk = statuses.filter((s) => s === 200).length;
      const live429 = statuses.filter((s) => s === 429).length;
      // Under concurrent wave (~0.1s), Nginx leaky-bucket allows burst + ceil(0.1 * rps) then returns 429
      const nginxCapacity = Math.min(total, edgeOptions.burst + Math.max(1, Math.round(edgeOptions.rps * 0.1)));
      setBurstResult({
        total,
        liveOk,
        live429,
        nginxSimulatedOk: nginxCapacity,
        nginxSimulated429: total - nginxCapacity,
      });
    } finally {
      setBurstRunning(false);
    }
  };

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(null), 2000);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const handleDownloadText = (filename: string, text: string) => {
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {error && (
        <div
          role="alert"
          className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-xs font-medium text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300"
        >
          {error}
        </div>
      )}

      {feedback && (
        <div className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs font-medium text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      {/* 01. Multi-Service Log Watcher (SSH, Nginx, Apache, FTP) */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Multi-Service Log Monitor & {maxretry}-Strike Auto-Blocker
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Watches SSH, Nginx, Apache, and FTP authentication logs and auto-blocks IPs after{' '}
              <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                {maxretry}
              </span>{' '}
              failed hits within{' '}
              <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                {findtime}
              </span>{' '}
              (ban TTL:{' '}
              <span className="font-mono font-medium text-slate-700 dark:text-slate-200">
                {bantime === '-1' ? 'permanent' : bantime}
              </span>
              ).
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setTargetOs('linux')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  targetOs === 'linux'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                <Terminal className="h-3.5 w-3.5" />
                <span>Linux (iptables / UFW)</span>
              </button>
              <button
                type="button"
                onClick={() => setTargetOs('windows')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  targetOs === 'windows'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                <Monitor className="h-3.5 w-3.5" />
                <span>Windows Server (Firewall)</span>
              </button>
            </div>

            <button
              type="button"
              onClick={resetLogWatcher}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset Stream</span>
            </button>
          </div>
        </div>

        {/* Service Watchers Grid (hairline cells, no nested bordered cards) */}
        <div className="mt-4 grid grid-cols-1 divide-y divide-slate-200 rounded-md border border-slate-200 dark:divide-slate-800 dark:border-slate-800 md:grid-cols-2 md:divide-x md:divide-y-0 xl:grid-cols-4">
          {(['SSH', 'Nginx', 'Apache', 'FTP'] as LogService[]).map((svc) => {
            const enabled = enabledServices[svc];
            const meta = SERVICE_META[svc];
            const isBanned = Boolean(bannedIps[meta.sampleIp]);
            const strikes = strikeMap[meta.sampleIp] ?? 0;

            return (
              <div key={svc} className="flex flex-col justify-between p-4">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {svc} Log Jail
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        setEnabledServices((prev) => ({ ...prev, [svc]: !prev[svc] }))
                      }
                      className={`rounded px-2 py-0.5 text-[11px] font-medium transition-colors ${
                        enabled
                          ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                          : 'bg-slate-200 text-slate-700 hover:bg-slate-300 dark:bg-slate-800 dark:text-slate-300'
                      }`}
                    >
                      {enabled ? 'Watching' : 'Paused'}
                    </button>
                  </div>
                  <p className="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {targetOs === 'linux' ? meta.logPathLinux : meta.logPathWindows}
                  </p>
                  <div className="mt-2 flex items-center justify-between text-xs text-slate-600 dark:text-slate-300">
                    <span className="font-mono">{meta.sampleIp}</span>
                    <span className="font-mono tabular-nums">
                      {isBanned ? (
                        <span className="font-semibold text-red-700 dark:text-red-400">
                          BLOCKED ({strikes}/{maxretry})
                        </span>
                      ) : (
                        <span>
                          {strikes}/{maxretry} hits
                        </span>
                      )}
                    </span>
                  </div>
                </div>

                <div className="mt-3 flex items-center gap-2">
                  <button
                    type="button"
                    disabled={!enabled}
                    onClick={() => simulateServiceHit(svc)}
                    className="flex-1 rounded border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    +1 Hit
                  </button>
                  <button
                    type="button"
                    disabled={!enabled}
                    onClick={() => simulateThreeStrikeBurst(svc)}
                    className="flex-1 rounded bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-40 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap"
                  >
                    Test {maxretry}x Burst
                  </button>
                </div>
              </div>
            );
          })}
        </div>

        {/* Simulated Log Stream Table */}
        <div className="mt-4 overflow-x-auto">
          {logEvents.length === 0 ? (
            <div className="rounded-md border border-dashed border-slate-200 py-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              Trigger a single hit or {maxretry}x burst above to inspect automatic SSH, Nginx, Apache, or FTP firewall enforcement.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="py-2 pr-4 font-medium">Time</th>
                  <th className="py-2 pr-4 font-medium">Service</th>
                  <th className="py-2 pr-4 font-medium">Source IP</th>
                  <th className="py-2 pr-4 text-right font-medium">Hits</th>
                  <th className="py-2 pr-4 font-medium">Log Signal</th>
                  <th className="py-2 text-right font-medium">Firewall Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                {logEvents.slice(0, 12).map((ev) => (
                  <tr key={ev.id} className="h-9 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-1.5 pr-4 font-mono whitespace-nowrap text-slate-500 dark:text-slate-400 tabular-nums">
                      {formatTime(ev.timestamp)}
                    </td>
                    <td className="py-1.5 pr-4 font-medium text-slate-900 dark:text-slate-100">
                      {ev.service}
                    </td>
                    <td className="py-1.5 pr-4 font-mono whitespace-nowrap text-slate-800 dark:text-slate-200">
                      {ev.sourceIp}
                    </td>
                    <td className="py-1.5 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {ev.strikeCount}/{maxretry}
                    </td>
                    <td className="max-w-md truncate py-1.5 pr-4 font-mono text-slate-600 dark:text-slate-300">
                      {ev.detail}
                    </td>
                    <td className="py-1.5 text-right whitespace-nowrap">
                      {ev.outcome === 'auto-blocked' && (
                        <span className="inline-flex items-center gap-1 font-medium text-red-700 dark:text-red-400">
                          <Ban className="h-3.5 w-3.5" />
                          <span>
                            {targetOs === 'linux' ? 'iptables DROP' : 'Defender Block'}
                          </span>
                        </span>
                      )}
                      {ev.outcome === 'proactive-blocked' && (
                        <span className="inline-flex items-center gap-1 font-medium text-red-700 dark:text-red-400">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          <span>Proactive Pre-Block</span>
                        </span>
                      )}
                      {ev.outcome === 'whitelisted' && (
                        <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                          <ShieldCheck className="h-3.5 w-3.5" />
                          <span>Whitelisted</span>
                        </span>
                      )}
                      {ev.outcome === 'monitored' && (
                        <span className="text-slate-500 dark:text-slate-400">Logged</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* 02. Collaborative Threat Intelligence (Proactive Global Blocking) */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-slate-700 dark:text-slate-300" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Collaborative Threat Intelligence (Proactive Feed)
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Blocks known attacker IPs proactively before they complete a handshake, while sharing anonymized bans back to the community feed.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() =>
                void updatePolicy({ proactiveIntelEnabled: !policy.proactiveIntelEnabled })
              }
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                policy.proactiveIntelEnabled
                  ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                  : 'border border-slate-200 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'
              }`}
            >
              Proactive Block: {policy.proactiveIntelEnabled ? 'On' : 'Off'}
            </button>

            <button
              type="button"
              onClick={() =>
                void updatePolicy({ shareAnonymizedSignals: !policy.shareAnonymizedSignals })
              }
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                policy.shareAnonymizedSignals
                  ? 'bg-slate-900 text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200'
                  : 'border border-slate-200 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'
              }`}
            >
              Signal Sharing: {policy.shareAnonymizedSignals ? 'On' : 'Off'}
            </button>
          </div>
        </div>

        <form onSubmit={handleAddThreatIndicator} className="mt-4 flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={newThreatIp}
            onChange={(e) => setNewThreatIp(e.target.value)}
            placeholder="Add attacker IP (e.g. 203.0.113.99)"
            className="min-w-[200px] flex-1 rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          />
          <select
            value={newThreatCat}
            onChange={(e) => setNewThreatCat(e.target.value as ThreatIndicator['category'])}
            className="rounded-md border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          >
            <option value="ssh-bruteforce">ssh-bruteforce</option>
            <option value="http-flood">http-flood</option>
            <option value="ftp-spray">ftp-spray</option>
            <option value="scanner">scanner</option>
          </select>
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Pre-Block & Share</span>
          </button>
        </form>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="py-2 pr-4 font-medium">Attacker IP</th>
                <th className="py-2 pr-4 font-medium">Threat Category</th>
                <th className="py-2 pr-4 text-right font-medium">Global Reports</th>
                <th className="py-2 pr-4 text-right font-medium">Confidence</th>
                <th className="py-2 pr-4 font-medium">Feed Source</th>
                <th className="py-2 text-right font-medium">Test Simulation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
              {indicators.map((ind) => (
                <tr key={ind.ip} className="h-10 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-2 pr-4 font-mono font-medium text-slate-900 dark:text-slate-100">
                    {ind.ip}
                  </td>
                  <td className="py-2 pr-4 font-mono text-slate-600 dark:text-slate-300">
                    {ind.category}
                  </td>
                  <td className="py-2 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {ind.reports.toLocaleString()}
                  </td>
                  <td className="py-2 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                    {(ind.confidence * 100).toFixed(0)}%
                  </td>
                  <td className="py-2 pr-4 text-slate-500 dark:text-slate-400">
                    {ind.source === 'community' ? 'Global Community' : 'Local Sensor Share'}
                  </td>
                  <td className="py-2 text-right">
                    <button
                      type="button"
                      onClick={() => simulateServiceHit('Nginx', ind.ip)}
                      className="rounded border border-slate-200 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      Simulate Probe
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 03. Website/API Edge WAF & Windows Server PowerShell Watcher */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Left: Edge API Rate Limit & DDoS */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Website & API Edge DDoS Limiter
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Blocks excessive HTTP hits and auth brute-force bursts before traffic reaches your app server.
              </p>
            </div>
            <button
              type="button"
              onClick={() => handleCopy('nginx', nginxConfigPreview)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              {copiedId === 'nginx' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  <span>Copy nginx-edge-waf.conf</span>
                </>
              )}
            </button>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                API Rate (req/sec)
              </label>
              <input
                type="number"
                min={1}
                max={500}
                value={edgeOptions.rps}
                onChange={(e) =>
                  onChangeEdgeOptions({
                    ...edgeOptions,
                    rps: Math.max(1, Number(e.target.value) || 1),
                  })
                }
                className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 tabular-nums focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Burst Queue
              </label>
              <input
                type="number"
                min={1}
                max={500}
                value={edgeOptions.burst}
                onChange={(e) =>
                  onChangeEdgeOptions({
                    ...edgeOptions,
                    burst: Math.max(1, Number(e.target.value) || 1),
                  })
                }
                className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 tabular-nums focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Login Rate (req/min)
              </label>
              <input
                type="number"
                min={1}
                max={120}
                value={edgeOptions.authRpm}
                onChange={(e) =>
                  onChangeEdgeOptions({
                    ...edgeOptions,
                    authRpm: Math.max(1, Number(e.target.value) || 1),
                  })
                }
                className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 tabular-nums focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Upstream Port
              </label>
              <input
                type="number"
                min={1}
                max={65535}
                value={edgeOptions.upstreamPort}
                onChange={(e) =>
                  onChangeEdgeOptions({
                    ...edgeOptions,
                    upstreamPort: Math.min(65535, Math.max(1, Number(e.target.value) || 8000)),
                  })
                }
                className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 tabular-nums focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 dark:border-slate-800">
            <div className="text-xs text-slate-600 dark:text-slate-300">
              Live server burst cap:{' '}
              <span className="font-mono font-medium tabular-nums">
                {policy.maxHitsPer10s} req / 10s
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={burstRunning}
                onClick={handleRunHealthBurstTest}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <Play className="h-3 w-3" />
                <span>{burstRunning ? 'Sending 35...' : 'Test 35x /api/health Burst'}</span>
              </button>
              <button
                type="button"
                onClick={() => void updatePolicy({ edgeBurstEnabled: !policy.edgeBurstEnabled })}
                className={`rounded-md px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  policy.edgeBurstEnabled
                    ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                    : 'bg-slate-200 text-slate-700 hover:bg-slate-300 dark:bg-slate-800 dark:text-slate-300'
                }`}
              >
                Server Burst Shield: {policy.edgeBurstEnabled ? 'Active' : 'Paused'}
              </button>
            </div>
          </div>

          {burstResult && (
            <div className="mt-3 rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-300">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono tabular-nums">
                <span>
                  Live /api/health ({burstResult.total} req): {burstResult.liveOk} x 200 OK ·{' '}
                  {burstResult.live429} x 429
                </span>
                <span className="text-amber-700 dark:text-amber-400">
                  Nginx api_limit ({edgeOptions.rps}r/s, burst={edgeOptions.burst}):{' '}
                  {burstResult.nginxSimulatedOk} x 200 · {burstResult.nginxSimulated429} x 429
                </span>
              </div>
            </div>
          )}

          <pre className="mt-3 max-h-56 overflow-auto rounded-md bg-slate-50 p-3 font-mono text-[11px] leading-5 text-slate-800 dark:bg-slate-950 dark:text-slate-200">
            {nginxConfigPreview}
          </pre>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 pt-3 text-[11px] text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <code className="truncate font-mono">
              sudo nginx -t && sudo systemctl reload nginx · seq 1 35 /api/health
            </code>
            <button
              type="button"
              onClick={() =>
                handleCopy(
                  'nginx-test',
                  `sudo nginx -t\nsudo systemctl reload nginx\nfor i in $(seq 1 35); do curl -s -o /dev/null -w "%{http_code}\\n" http://127.0.0.1/api/health; done`
                )
              }
              className="inline-flex items-center gap-1 font-medium text-slate-700 hover:text-slate-900 dark:text-slate-300 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
            >
              {copiedId === 'nginx-test' ? (
                <>
                  <Check className="h-3 w-3 text-emerald-600" />
                  <span>Copied CLI test</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  <span>Copy CLI verify</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Right: Windows Server Fail2Ban */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Windows Server Protection (win_fail2ban.ps1)
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Monitors Security Event ID 4625 (RDP / SMB / IIS) and blocks repeat offenders via Windows Defender Firewall.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopy('winps1', windowsScriptPreview)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                {copiedId === 'winps1' ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() => handleDownloadText('win_fail2ban.ps1', windowsScriptPreview)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Download .ps1</span>
              </button>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
            <span>MaxRetry: {maxretry}</span>
            <span aria-hidden="true">·</span>
            <span>Window: {findtime}</span>
            <span aria-hidden="true">·</span>
            <span>Ban Duration: {bantime === '-1' ? 'Permanent (-1)' : bantime}</span>
            <span aria-hidden="true">·</span>
            <span>Monitor mode by default (pass -Enforce to block)</span>
          </div>

          <pre className="mt-3 max-h-72 overflow-auto rounded-md bg-slate-50 p-3 font-mono text-[11px] leading-5 text-slate-800 dark:bg-slate-950 dark:text-slate-200">
            {windowsScriptPreview}
          </pre>
        </div>
      </div>

      {/* 04. Fail2Ban Nginx 401/403 Filter & Jail Provisioning */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Fail2Ban Nginx 401/403 Filter (<span className="font-mono text-sm">nginx-401-403.conf</span>)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Bans clients hitting HTTP 401 or 403 {maxretry} times in {findtime} on{' '}
              <code className="font-mono">/var/log/nginx/access.log</code>.
            </p>
          </div>
          <button
            type="button"
            onClick={() => handleCopy('f2b-nginx-401', nginxFilterDeploySnippet)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            {copiedId === 'f2b-nginx-401' ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-600" />
                <span>Copied Setup Commands</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                <span>Copy Filter & Jail Setup</span>
              </>
            )}
          </button>
        </div>

        <pre className="mt-3 overflow-x-auto rounded-md bg-slate-50 p-3 font-mono text-[11px] leading-5 text-slate-800 dark:bg-slate-950 dark:text-slate-200">
          {nginxFilterDeploySnippet}
        </pre>
      </div>
    </div>
  );
};
