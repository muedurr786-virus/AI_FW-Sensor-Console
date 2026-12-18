import React, { useMemo, useState } from 'react';
import {
  Activity,
  Check,
  CheckSquare,
  Copy,
  DatabaseBackup,
  Download,
  Flame,
  KeyRound,
  Lock,
  RefreshCw,
  RotateCcw,
  Square,
} from 'lucide-react';
import { buildServerHardeningSh } from '../lib/codeBundle';

interface ServerMaintenanceProps {
  sshPort: number;
  onChangeSshPort: (port: number) => void;
}

type MaintenanceTaskId = 'firewall' | 'backups' | 'updates' | 'monitoring' | 'ssh' | 'ssl';
type MonitoringStack = 'grafana-prometheus' | 'zabbix' | 'uptime-kuma';
type PlatformMode = 'linux' | 'windows';

const STORAGE_MAINT_KEY = 'aifw_maintenance_checks_v1';

const INITIAL_CHECKS: Record<MaintenanceTaskId, boolean> = {
  firewall: false,
  backups: false,
  updates: false,
  monitoring: false,
  ssh: false,
  ssl: false,
};

export const ServerMaintenance: React.FC<ServerMaintenanceProps> = ({
  sshPort,
  onChangeSshPort,
}) => {
  const [platform, setPlatform] = useState<PlatformMode>('linux');
  const [domain, setDomain] = useState<string>('api.example.com');
  const [monitoringStack, setMonitoringStack] = useState<MonitoringStack>('grafana-prometheus');
  const [allowHttp, setAllowHttp] = useState<boolean>(true);
  const [allowHttps, setAllowHttps] = useState<boolean>(true);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [checks, setChecks] = useState<Record<MaintenanceTaskId, boolean>>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_MAINT_KEY);
      if (saved) {
        return { ...INITIAL_CHECKS, ...(JSON.parse(saved) as Partial<Record<MaintenanceTaskId, boolean>>) };
      }
    } catch {
      // Ignore storage error
    }
    return INITIAL_CHECKS;
  });

  const toggleCheck = (id: MaintenanceTaskId) => {
    setChecks((prev) => {
      const next = { ...prev, [id]: !prev[id] };
      try {
        localStorage.setItem(STORAGE_MAINT_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage error
      }
      return next;
    });
  };

  const resetChecks = () => {
    setChecks(INITIAL_CHECKS);
    try {
      localStorage.setItem(STORAGE_MAINT_KEY, JSON.stringify(INITIAL_CHECKS));
    } catch {
      // Ignore storage error
    }
  };

  const completedCount = useMemo(
    () => Object.values(checks).filter(Boolean).length,
    [checks]
  );

  const safeDomain = domain.trim().replace(/[^a-zA-Z0-9.-]/g, '') || 'example.com';

  const firewallSnippet = useMemo(() => {
    if (platform === 'windows') {
      const ports = [String(sshPort)];
      if (allowHttp) ports.push('80');
      if (allowHttps) ports.push('443');
      return `# Windows Defender Firewall: block unsolicited inbound, allow required ports only
Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block -DefaultOutboundAction Allow
New-NetFirewallRule -DisplayName "Allow Required Inbound" -Direction Inbound -Action Allow -Protocol TCP -LocalPort ${ports.join(',')}`;
    }
    const lines = [
      'sudo ufw default deny incoming',
      'sudo ufw default allow outgoing',
      `sudo ufw allow ${sshPort}/tcp comment "Custom SSH"`,
    ];
    if (allowHttp) lines.push('sudo ufw allow 80/tcp comment "HTTP ACME"');
    if (allowHttps) lines.push('sudo ufw allow 443/tcp comment "HTTPS"');
    lines.push('sudo ufw --force enable && sudo ufw status verbose');
    return lines.join('\n');
  }, [platform, sshPort, allowHttp, allowHttps]);

  const backupSnippet = useMemo(() => {
    if (platform === 'windows') {
      return `# Daily encrypted backup & PostgreSQL dump to cloud/external storage (Task Scheduler)
$Date = Get-Date -Format "yyyy-MM-dd"
pg_dump -U postgres -Fc appdb > "D:\\Backups\\appdb_$Date.dump"
rclone sync D:\\Backups remote:server-backups --transfers 4`;
    }
    return `# /etc/cron.d/daily-offsite-backup (Database + /etc + /opt/ai-firewall -> encrypted remote)
0 2 * * * root pg_dump -U postgres -Fc appdb > /var/backups/appdb.dump && restic -r s3:s3.example.com/srv-backups backup /var/backups /etc /opt/ai-firewall --prune`;
  }, [platform]);

  const updatesSnippet = useMemo(() => {
    if (platform === 'windows') {
      return `# Automated Windows Server OS & runtime security patching
Install-Module PSWindowsUpdate -Force
Get-WindowsUpdate -AcceptAll -Install -AutoReboot`;
    }
    return `# Unattended OS security updates + runtime/database patch check
sudo apt-get update && sudo apt-get upgrade -y
sudo apt-get install -y unattended-upgrades && sudo dpkg-reconfigure -f noninteractive unattended-upgrades`;
  }, [platform]);

  const monitoringSnippet = useMemo(() => {
    if (monitoringStack === 'uptime-kuma') {
      return `# Uptime Kuma: HTTP/TCP/SSL expiry & status alerts
docker run -d --restart=unless-stopped -p 3001:3001 -v uptime-kuma:/app/data --name uptime-kuma louislam/uptime-kuma:1`;
    }
    if (monitoringStack === 'zabbix') {
      return `# Zabbix Agent 2: CPU, RAM, disk, and service log telemetry
sudo apt-get install -y zabbix-agent2
sudo systemctl enable --now zabbix-agent2`;
    }
    return `# Prometheus Node Exporter + Grafana stack (CPU, RAM, disk, I/O)
docker run -d --restart=unless-stopped --net=host --pid=host -v /:/host:ro,rslave quay.io/prometheus/node-exporter:latest --path.rootfs=/host
docker run -d --restart=unless-stopped -p 3005:3000 --name grafana grafana/grafana-oss`;
  }, [monitoringStack]);

  const sshSnippet = useMemo(() => {
    if (platform === 'windows') {
      return `# Windows OpenSSH hardening (C:\\ProgramData\\ssh\\sshd_config)
Port ${sshPort}
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
Restart-Service sshd`;
    }
    return `# /etc/ssh/sshd_config.d/99-hardening.conf (Disable root login, keys only, custom port)
Port ${sshPort}
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
# Verify syntax before reloading:
sudo sshd -t && sudo systemctl reload ssh`;
  }, [platform, sshPort]);

  const sslSnippet = useMemo(() => {
    if (platform === 'windows') {
      return `# Auto-renewing Let's Encrypt SSL on Windows (win-acme)
wacs.exe --target iis --siteid 1 --accepttos --emailaddress admin@${safeDomain}`;
    }
    return `# Auto-renewing Let's Encrypt SSL certificate + systemd renewal timer
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d ${safeDomain} --redirect --agree-tos -m admin@${safeDomain}
sudo certbot renew --dry-run`;
  }, [platform, safeDomain]);

  const hardeningScript = useMemo(
    () => buildServerHardeningSh(sshPort, safeDomain),
    [sshPort, safeDomain]
  );

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const handleDownloadHardening = () => {
    const blob = new Blob([hardeningScript], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'server_hardening.sh';
    a.click();
    URL.revokeObjectURL(url);
  };

  const cards: {
    id: MaintenanceTaskId;
    title: string;
    subtitle: string;
    icon: typeof Flame;
    snippet: string;
    controls?: React.ReactNode;
  }[] = [
    {
      id: 'firewall',
      title: '01. Firewall & Port Lockdown',
      subtitle: 'Close unused inbound ports using UFW or iptables on Linux, or Windows Defender Firewall.',
      icon: Flame,
      snippet: firewallSnippet,
      controls: (
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <button
            type="button"
            onClick={() => setAllowHttp((v) => !v)}
            className={`rounded px-2.5 py-1 font-medium transition-colors ${
              allowHttp
                ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                : 'border border-slate-200 text-slate-600 dark:border-slate-700 dark:text-slate-300'
            }`}
          >
            Port 80 (HTTP): {allowHttp ? 'Open' : 'Closed'}
          </button>
          <button
            type="button"
            onClick={() => setAllowHttps((v) => !v)}
            className={`rounded px-2.5 py-1 font-medium transition-colors ${
              allowHttps
                ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                : 'border border-slate-200 text-slate-600 dark:border-slate-700 dark:text-slate-300'
            }`}
          >
            Port 443 (HTTPS): {allowHttps ? 'Open' : 'Closed'}
          </button>
          <span className="font-mono text-slate-500 dark:text-slate-400">
            SSH Port: {sshPort}
          </span>
        </div>
      ),
    },
    {
      id: 'ssh',
      title: '02. SSH Security Hardening',
      subtitle: 'Disable direct root login, require SSH public keys, and move SSH off default port 22.',
      icon: KeyRound,
      snippet: sshSnippet,
      controls: (
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label className="font-medium text-slate-700 dark:text-slate-300">
            Custom SSH Port:
          </label>
          <input
            type="number"
            min={1024}
            max={65535}
            value={sshPort}
            onChange={(e) => {
              const val = Number(e.target.value);
              if (Number.isInteger(val) && val >= 22 && val <= 65535) {
                onChangeSshPort(val);
              }
            }}
            className="w-24 rounded-md border border-slate-200 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 tabular-nums focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          />
          <span className="text-slate-500 dark:text-slate-400">
            Synced with jail.local & hardening script
          </span>
        </div>
      ),
    },
    {
      id: 'ssl',
      title: '03. Auto-Renewing SSL Certificate',
      subtitle: "Encrypt all HTTP traffic using auto-renewing Let's Encrypt TLS certificates.",
      icon: Lock,
      snippet: sslSnippet,
      controls: (
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label className="font-medium text-slate-700 dark:text-slate-300">
            Server Domain:
          </label>
          <input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="api.example.com"
            className="min-w-[180px] rounded-md border border-slate-200 bg-white px-2.5 py-1 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          />
        </div>
      ),
    },
    {
      id: 'backups',
      title: '04. Automated Offsite Backups',
      subtitle: 'Schedule automated database dumps and encrypted file backups to cloud or external storage.',
      icon: DatabaseBackup,
      snippet: backupSnippet,
    },
    {
      id: 'updates',
      title: '05. OS, Runtime & DB Patching',
      subtitle: 'Keep the operating system kernel, language runtimes, and databases continuously patched.',
      icon: RefreshCw,
      snippet: updatesSnippet,
    },
    {
      id: 'monitoring',
      title: '06. Resource Monitoring & Alerts',
      subtitle: 'Track CPU, RAM, disk saturation, and auth logs via Grafana, Prometheus, Zabbix, or Uptime Kuma.',
      icon: Activity,
      snippet: monitoringSnippet,
      controls: (
        <div className="flex flex-wrap items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800">
          {(
            [
              { id: 'grafana-prometheus', label: 'Grafana + Prometheus' },
              { id: 'zabbix', label: 'Zabbix Agent' },
              { id: 'uptime-kuma', label: 'Uptime Kuma' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setMonitoringStack(item.id)}
              className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                monitoringStack === item.id
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header Summary Strip */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Essentials for Server Maintenance & Hardening
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Baseline checklist and copy-ready commands across firewall, backups, patching, monitoring, SSH, and SSL.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setPlatform('linux')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  platform === 'linux'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                Linux Server
              </button>
              <button
                type="button"
                onClick={() => setPlatform('windows')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap ${
                  platform === 'windows'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                Windows Server
              </button>
            </div>

            <button
              type="button"
              onClick={resetChecks}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>Reset Checklist</span>
            </button>

            <button
              type="button"
              onClick={handleDownloadHardening}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Download server_hardening.sh</span>
            </button>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-3 text-xs dark:border-slate-800">
          <span className="font-medium text-slate-700 dark:text-slate-300">
            Hardening Progress
          </span>
          <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {completedCount} / {cards.length} verified
          </span>
        </div>
      </div>

      {/* 6 Maintenance Pillars */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        {cards.map((card) => {
          const Icon = card.icon;
          const done = checks[card.id];
          return (
            <div
              key={card.id}
              className="flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
            >
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-start gap-2.5">
                    <Icon className="mt-0.5 h-4 w-4 shrink-0 text-slate-700 dark:text-slate-300" />
                    <div>
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {card.title}
                      </h3>
                      <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                        {card.subtitle}
                      </p>
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={() => toggleCheck(card.id)}
                    className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                      done
                        ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                        : 'border border-slate-200 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'
                    }`}
                  >
                    {done ? (
                      <CheckSquare className="h-3.5 w-3.5" />
                    ) : (
                      <Square className="h-3.5 w-3.5" />
                    )}
                    <span>{done ? 'Completed' : 'Mark Done'}</span>
                  </button>
                </div>

                {card.controls && <div className="mt-3">{card.controls}</div>}
              </div>

              <div className="mt-4">
                <div className="flex items-center justify-between gap-2 pb-1.5">
                  <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    {platform === 'linux' ? 'Linux Command' : 'Windows PowerShell'}
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy(card.id, card.snippet)}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                  >
                    {copiedKey === card.id ? (
                      <>
                        <Check className="h-3 w-3 text-emerald-600" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto rounded-md bg-slate-50 p-3 font-mono text-[11px] leading-5 text-slate-800 dark:bg-slate-950 dark:text-slate-200">
                  {card.snippet}
                </pre>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
