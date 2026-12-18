import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Ban,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  UserPlus,
  Users,
  XCircle,
} from 'lucide-react';
import { buildJailLocal } from '../lib/codeBundle';
import { formatTime } from '../lib/firewallEngine';

export interface Fail2BanConfig {
  bantime: string;
  findtime: string;
  maxretry: number;
}

interface AdminAccessPanelProps {
  authToken: string;
  onFail2BanSync?: (policy: Fail2BanConfig) => void;
}

interface OperatorRow {
  id: string;
  role: 'operator';
  note: string;
  createdBy: string;
  createdAt: number;
  active: boolean;
}

interface IpHitStat {
  ip: string;
  totalHits: number;
  authFailures: number;
  rateLimitedCount: number;
  blockedHits: number;
  lastMethod: string;
  lastPath: string;
  lastStatus: number;
  lastUserAgent: string;
  firstSeenAt: number;
  lastSeenAt: number;
}

interface RecentHitEvent {
  id: string;
  timestamp: number;
  ip: string;
  method: string;
  path: string;
  status: number;
  userAgent: string;
  operatorId: string | null;
}

interface BlockedIpEntry {
  ip: string;
  reason: string;
  blockedBy: string;
  blockedAt: number;
  expiresAt: number | null;
}

interface HitResponse {
  currentAdminIp: string;
  fail2ban: Fail2BanConfig;
  summary: {
    totalRequests: number;
    uniqueIps: number;
    authFailures: number;
    blockedIpsCount: number;
  };
  ipStats: IpHitStat[];
  recentHits: RecentHitEvent[];
  blockedIps: BlockedIpEntry[];
}

export const AdminAccessPanel: React.FC<AdminAccessPanelProps> = ({
  authToken,
  onFail2BanSync,
}) => {
  const [operators, setOperators] = useState<OperatorRow[]>([]);
  const [hitsData, setHitsData] = useState<HitResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  // Create Operator form
  const [newOpId, setNewOpId] = useState<string>('');
  const [newOpPassword, setNewOpPassword] = useState<string>('');
  const [newOpNote, setNewOpNote] = useState<string>('');
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [creating, setCreating] = useState<boolean>(false);
  const [createFeedback, setCreateFeedback] = useState<string | null>(null);

  // Fail2Ban auto-ban policy form
  const [bantimeInput, setBantimeInput] = useState<string>('1d');
  const [findtimeInput, setFindtimeInput] = useState<string>('10m');
  const [maxretryInput, setMaxretryInput] = useState<string>('3');
  const [policyDirty, setPolicyDirty] = useState<boolean>(false);
  const [savingPolicy, setSavingPolicy] = useState<boolean>(false);
  const [policyFeedback, setPolicyFeedback] = useState<string | null>(null);
  const [copiedJail, setCopiedJail] = useState<boolean>(false);

  // Hit tracker filters & view
  const [hitTab, setHitTab] = useState<'ips' | 'stream' | 'blocked'>('ips');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);

  const fetchAdminData = useCallback(async () => {
    try {
      const headers = { Authorization: `Bearer ${authToken}` };
      const [opRes, hitRes] = await Promise.all([
        fetch('/api/admin/operators', { headers }),
        fetch('/api/admin/hits', { headers }),
      ]);

      if (!opRes.ok || !hitRes.ok) {
        const msg = opRes.status === 403 || hitRes.status === 403
          ? 'Administrator privileges required.'
          : 'Failed to load admin access data.';
        setError(msg);
        return;
      }

      const opJson = (await opRes.json()) as { operators: OperatorRow[] };
      const hitJson = (await hitRes.json()) as HitResponse;
      setOperators(opJson.operators);
      setHitsData(hitJson);
      if (hitJson.fail2ban) {
        onFail2BanSync?.(hitJson.fail2ban);
        if (!policyDirty) {
          setBantimeInput(hitJson.fail2ban.bantime);
          setFindtimeInput(hitJson.fail2ban.findtime);
          setMaxretryInput(String(hitJson.fail2ban.maxretry));
        }
      }
      setError(null);
    } catch {
      setError('Unable to reach server.');
    } finally {
      setLoading(false);
    }
  }, [authToken, onFail2BanSync, policyDirty]);

  useEffect(() => {
    void fetchAdminData();
  }, [fetchAdminData]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => {
      void fetchAdminData();
    }, 5000);
    return () => window.clearInterval(id);
  }, [autoRefresh, fetchAdminData]);

  const handleCreateOperator = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateFeedback(null);
    setError(null);

    const idTrimmed = newOpId.trim();
    if (!/^[a-zA-Z0-9._@-]{3,64}$/.test(idTrimmed)) {
      setError('Operator ID must be 3–64 characters (letters, numbers, ., _, @, -).');
      return;
    }
    if (newOpPassword.length < 8 || newOpPassword.length > 128) {
      setError('Operator password must be 8–128 characters.');
      return;
    }

    setCreating(true);
    try {
      const res = await fetch('/api/admin/operators', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          id: idTrimmed,
          password: newOpPassword,
          note: newOpNote.trim(),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setError(data.error || 'Could not create operator ID.');
        return;
      }
      setNewOpId('');
      setNewOpPassword('');
      setNewOpNote('');
      setCreateFeedback(`Operator ID "${idTrimmed}" created.`);
      await fetchAdminData();
    } catch {
      setError('Unable to reach server.');
    } finally {
      setCreating(false);
    }
  };

  const handleToggleOperator = async (op: OperatorRow) => {
    try {
      const res = await fetch(`/api/admin/operators/${encodeURIComponent(op.id)}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ active: !op.active }),
      });
      if (res.ok) {
        await fetchAdminData();
      }
    } catch {
      setError('Failed to update operator status.');
    }
  };

  const handleDeleteOperator = async (id: string) => {
    try {
      const res = await fetch(`/api/admin/operators/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.ok) {
        await fetchAdminData();
      }
    } catch {
      setError('Failed to delete operator.');
    }
  };

  const handleBlockIp = async (ip: string) => {
    setError(null);
    try {
      const res = await fetch('/api/admin/hits/block', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({ ip, reason: 'Blocked from Server Hit Tracker' }),
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setError(data.error || 'Failed to block IP.');
        return;
      }
      await fetchAdminData();
    } catch {
      setError('Unable to reach server.');
    }
  };

  const handleUnblockIp = async (ip: string) => {
    setError(null);
    try {
      const res = await fetch(`/api/admin/hits/block/${encodeURIComponent(ip)}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.ok) {
        await fetchAdminData();
      }
    } catch {
      setError('Unable to reach server.');
    }
  };

  const handleClearHits = async () => {
    try {
      const res = await fetch('/api/admin/hits', {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${authToken}` },
      });
      if (res.ok) {
        await fetchAdminData();
      }
    } catch {
      setError('Failed to clear hit history.');
    }
  };

  const handleSaveFail2Ban = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setPolicyFeedback(null);

    const parsedRetry = Number(maxretryInput.trim());
    if (!Number.isInteger(parsedRetry) || parsedRetry < 1 || parsedRetry > 1000) {
      setError('maxretry must be a whole number between 1 and 1000.');
      return;
    }

    setSavingPolicy(true);
    try {
      const res = await fetch('/api/admin/fail2ban', {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authToken}`,
        },
        body: JSON.stringify({
          bantime: bantimeInput.trim(),
          findtime: findtimeInput.trim(),
          maxretry: parsedRetry,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        error?: string;
        fail2ban?: Fail2BanConfig;
      };
      if (!res.ok || !data.fail2ban) {
        setError(data.error || 'Could not update auto-ban policy.');
        return;
      }

      setBantimeInput(data.fail2ban.bantime);
      setFindtimeInput(data.fail2ban.findtime);
      setMaxretryInput(String(data.fail2ban.maxretry));
      setPolicyDirty(false);
      onFail2BanSync?.(data.fail2ban);
      setPolicyFeedback(
        `Policy saved: bantime=${data.fail2ban.bantime}, findtime=${data.fail2ban.findtime}, maxretry=${data.fail2ban.maxretry}.`
      );
      await fetchAdminData();
    } catch {
      setError('Unable to reach server.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleCopyJailLocal = async () => {
    const parsedRetry = Number(maxretryInput.trim());
    const content = buildJailLocal(
      bantimeInput.trim() || '1d',
      findtimeInput.trim() || '10m',
      Number.isInteger(parsedRetry) && parsedRetry > 0 ? parsedRetry : 3
    );
    try {
      await navigator.clipboard.writeText(content);
      setCopiedJail(true);
      window.setTimeout(() => setCopiedJail(false), 2000);
    } catch {
      // Clipboard fallback ignored if blocked
    }
  };

  const handleExportCsv = () => {
    if (!hitsData) return;
    const header = 'ip,total_hits,auth_failures,rate_limited,blocked_hits,last_method,last_path,last_status,last_seen\n';
    const rows = hitsData.ipStats
      .map(
        (row) =>
          `"${row.ip}",${row.totalHits},${row.authFailures},${row.rateLimitedCount},${row.blockedHits},"${row.lastMethod}","${row.lastPath.replace(/"/g, '""')}",${row.lastStatus},"${formatTime(row.lastSeenAt)}"`
      )
      .join('\n');
    const blob = new Blob([header + rows + '\n'], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'server-ip-hits.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const blockedSet = useMemo(
    () => new Set((hitsData?.blockedIps ?? []).map((b) => b.ip)),
    [hitsData]
  );

  const filteredIpStats = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (hitsData?.ipStats ?? []).filter((row) => {
      if (!q) return true;
      return (
        row.ip.toLowerCase().includes(q) ||
        row.lastPath.toLowerCase().includes(q) ||
        row.lastUserAgent.toLowerCase().includes(q)
      );
    });
  }, [hitsData, searchQuery]);

  const filteredRecentHits = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (hitsData?.recentHits ?? []).filter((row) => {
      if (!q) return true;
      return (
        row.ip.toLowerCase().includes(q) ||
        row.path.toLowerCase().includes(q) ||
        (row.operatorId && row.operatorId.toLowerCase().includes(q)) ||
        row.userAgent.toLowerCase().includes(q)
      );
    });
  }, [hitsData, searchQuery]);

  const isLoopback = (ip: string) => ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.');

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

      {/* Server Traffic KPI Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Server Requests</span>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {hitsData ? hitsData.summary.totalRequests.toLocaleString() : '—'}
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Tracked HTTP hits since boot</p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Unique Client IPs</span>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {hitsData ? hitsData.summary.uniqueIps.toLocaleString() : '—'}
          </div>
          <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
            Your IP: {hitsData?.currentAdminIp ?? '—'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Auth Failures</span>
          <div className="mt-2 font-mono text-2xl font-semibold text-amber-700 dark:text-amber-400 tabular-nums">
            {hitsData ? hitsData.summary.authFailures.toLocaleString() : '—'}
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Rejected login/setup attempts</p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Operator Accounts</span>
          <div className="mt-2 font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
            {operators.length}
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {operators.filter((o) => o.active).length} active · Created by Admin only
          </p>
        </div>
      </div>

      {/* Admin-Only Operator ID Management */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-5">
          <div className="flex items-center gap-2">
            <UserPlus className="h-4 w-4 text-slate-700 dark:text-slate-300" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Create Operator ID (Admin Only)
            </h2>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Provision additional operator credentials. Operators can access the console but cannot create accounts or view IP hit logs.
          </p>

          <form onSubmit={handleCreateOperator} className="mt-4 space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                New Operator ID
              </label>
              <input
                type="text"
                value={newOpId}
                onChange={(e) => setNewOpId(e.target.value)}
                placeholder="e.g. IT002 or analyst-01"
                className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Initial Password
              </label>
              <div className="relative mt-1">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={newOpPassword}
                  onChange={(e) => setNewOpPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="w-full rounded-md border border-slate-200 bg-white py-2 pr-9 pl-3 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((s) => !s)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute top-1/2 right-2.5 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                >
                  {showPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Role Note (Optional)
              </label>
              <input
                type="text"
                value={newOpNote}
                onChange={(e) => setNewOpNote(e.target.value)}
                placeholder="e.g. Night shift SOC monitor"
                className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-2 text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            {createFeedback && (
              <div className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
                <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                <span>{createFeedback}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={creating}
              className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200"
            >
              <UserPlus className="h-3.5 w-3.5" />
              <span>{creating ? 'Creating...' : 'Create Operator ID'}</span>
            </button>
          </form>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-7">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Users className="h-4 w-4 text-slate-700 dark:text-slate-300" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Provisioned Operator IDs
              </h2>
            </div>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {operators.length} accounts
            </span>
          </div>

          {loading ? (
            <div className="mt-4 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
              Loading operators...
            </div>
          ) : operators.length === 0 ? (
            <div className="mt-4 rounded-md border border-dashed border-slate-200 py-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              No operator IDs created yet. Use the form on the left to provision an operator account.
            </div>
          ) : (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-2 pr-3 font-medium">Operator ID</th>
                    <th className="py-2 pr-3 font-medium">Note</th>
                    <th className="py-2 pr-3 font-medium">Created</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                  {operators.map((op) => (
                    <tr key={op.id} className="h-10 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-2 pr-3 font-mono font-medium text-slate-900 dark:text-slate-100">
                        {op.id}
                      </td>
                      <td className="py-2 pr-3 text-slate-600 dark:text-slate-300">{op.note || '—'}</td>
                      <td className="py-2 pr-3 font-mono whitespace-nowrap text-slate-500 dark:text-slate-400 tabular-nums">
                        {formatTime(op.createdAt)}
                      </td>
                      <td className="py-2 pr-3 whitespace-nowrap">
                        {op.active ? (
                          <span className="inline-flex items-center gap-1 font-medium text-emerald-700 dark:text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>Active</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 font-medium text-amber-700 dark:text-amber-400">
                            <XCircle className="h-3.5 w-3.5" />
                            <span>Disabled</span>
                          </span>
                        )}
                      </td>
                      <td className="py-2 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => handleToggleOperator(op)}
                            className="rounded border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                          >
                            {op.active ? 'Disable' : 'Enable'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDeleteOperator(op.id)}
                            aria-label={`Delete ${op.id}`}
                            className="rounded border border-slate-200 p-1 text-red-600 hover:bg-red-50 dark:border-slate-700 dark:text-red-400 dark:hover:bg-red-950/40"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Auto-Ban Policy ([DEFAULT]) */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <SlidersHorizontal className="h-4 w-4 text-slate-700 dark:text-slate-300" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Auto-Ban Policy (<span className="font-mono text-sm">[DEFAULT]</span>)
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Automatically bans non-loopback IPs after repeated login failures or unauthorized admin probes within the tracking window.
            </p>
          </div>

          <button
            type="button"
            onClick={handleCopyJailLocal}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            {copiedJail ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-600" />
                <span>Copied jail.local</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                <span>Copy jail.local</span>
              </>
            )}
          </button>
        </div>

        <form onSubmit={handleSaveFail2Ban} className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-4 md:items-end">
          <div>
            <label className="block font-mono text-xs font-medium text-slate-700 dark:text-slate-300">
              bantime
            </label>
            <input
              type="text"
              value={bantimeInput}
              onChange={(e) => {
                setBantimeInput(e.target.value);
                setPolicyDirty(true);
                setPolicyFeedback(null);
              }}
              placeholder="1d"
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              Block duration (<code className="font-mono">-1</code> for permanent)
            </p>
          </div>

          <div>
            <label className="block font-mono text-xs font-medium text-slate-700 dark:text-slate-300">
              findtime
            </label>
            <input
              type="text"
              value={findtimeInput}
              onChange={(e) => {
                setFindtimeInput(e.target.value);
                setPolicyDirty(true);
                setPolicyFeedback(null);
              }}
              placeholder="10m"
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              Time window to count hits (<code className="font-mono">10s</code>–<code className="font-mono">7d</code>)
            </p>
          </div>

          <div>
            <label className="block font-mono text-xs font-medium text-slate-700 dark:text-slate-300">
              maxretry
            </label>
            <input
              type="number"
              min={1}
              max={1000}
              value={maxretryInput}
              onChange={(e) => {
                setMaxretryInput(e.target.value);
                setPolicyDirty(true);
                setPolicyFeedback(null);
              }}
              placeholder="3"
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-900 tabular-nums focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              Max hits/attempts before blocking
            </p>
          </div>

          <div className="md:pb-5">
            <button
              type="submit"
              disabled={savingPolicy}
              className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200"
            >
              <Save className="h-3.5 w-3.5" />
              <span>{savingPolicy ? 'Saving...' : 'Save Policy'}</span>
            </button>
          </div>
        </form>

        {policyFeedback && (
          <div className="mt-3 flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            <span>{policyFeedback}</span>
          </div>
        )}
      </div>

      {/* Live Server IP Hit Tracker */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Server IP Hit Tracker
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Monitors every client IP address hitting the server, authentication failures, and server-level IP blocks.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800">
              <button
                type="button"
                onClick={() => setHitTab('ips')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  hitTab === 'ips'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                IP Summary ({hitsData?.ipStats.length ?? 0})
              </button>
              <button
                type="button"
                onClick={() => setHitTab('stream')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  hitTab === 'stream'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                Request Log ({hitsData?.recentHits.length ?? 0})
              </button>
              <button
                type="button"
                onClick={() => setHitTab('blocked')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  hitTab === 'blocked'
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                }`}
              >
                Blocked IPs ({hitsData?.blockedIps.length ?? 0})
              </button>
            </div>

            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search IP or path..."
                className="w-44 rounded-md border border-slate-200 bg-white py-1.5 pr-2.5 pl-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <button
              type="button"
              onClick={() => setAutoRefresh((a) => !a)}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 ${
                autoRefresh
                  ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                  : 'border border-slate-200 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800'
              }`}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{autoRefresh ? 'Live (5s)' : 'Paused'}</span>
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              <span>CSV</span>
            </button>

            <button
              type="button"
              onClick={handleClearHits}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Clear</span>
            </button>
          </div>
        </div>

        {/* Tab 1: Unique IPs */}
        {hitTab === 'ips' && (
          <div className="mt-4 overflow-x-auto">
            {filteredIpStats.length === 0 ? (
              <div className="rounded-md border border-dashed border-slate-200 py-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                No matching client IP traffic recorded yet.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-2 pr-4 font-medium">Client IP</th>
                    <th className="py-2 pr-4 text-right font-medium">Total Hits</th>
                    <th className="py-2 pr-4 text-right font-medium">Auth Fails</th>
                    <th className="py-2 pr-4 font-medium">Last Request</th>
                    <th className="py-2 pr-4 text-right font-medium">Status</th>
                    <th className="py-2 pr-4 font-medium">Last Seen</th>
                    <th className="py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                  {filteredIpStats.map((row) => {
                    const isSelf = row.ip === hitsData?.currentAdminIp || isLoopback(row.ip);
                    const isBlocked = blockedSet.has(row.ip);
                    return (
                      <tr key={row.ip} className="h-10 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                        <td className="py-2 pr-4 font-mono font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {row.ip}
                          {row.ip === hitsData?.currentAdminIp && (
                            <span className="ml-2 font-sans text-[11px] font-normal text-slate-500 dark:text-slate-400">
                              (You)
                            </span>
                          )}
                        </td>
                        <td className="py-2 pr-4 text-right font-mono tabular-nums text-slate-800 dark:text-slate-200">
                          {row.totalHits.toLocaleString()}
                        </td>
                        <td className="py-2 pr-4 text-right font-mono tabular-nums text-amber-700 dark:text-amber-400">
                          {row.authFailures}
                        </td>
                        <td className="py-2 pr-4 font-mono text-slate-600 dark:text-slate-300">
                          {row.lastMethod} {row.lastPath}
                        </td>
                        <td className="py-2 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                          {row.lastStatus}
                        </td>
                        <td className="py-2 pr-4 font-mono whitespace-nowrap text-slate-500 dark:text-slate-400 tabular-nums">
                          {formatTime(row.lastSeenAt)}
                        </td>
                        <td className="py-2 text-right whitespace-nowrap">
                          {isBlocked ? (
                            <button
                              type="button"
                              onClick={() => handleUnblockIp(row.ip)}
                              className="inline-flex items-center gap-1 rounded border border-emerald-200 px-2 py-1 text-[11px] font-medium text-emerald-700 hover:bg-emerald-50 dark:border-emerald-900/60 dark:text-emerald-400 dark:hover:bg-emerald-950/40"
                            >
                              <ShieldCheck className="h-3 w-3" />
                              <span>Unblock</span>
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={isSelf}
                              onClick={() => handleBlockIp(row.ip)}
                              title={isSelf ? 'Protected: cannot block loopback or current IP' : 'Block IP at server'}
                              className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-1 text-[11px] font-medium text-red-700 hover:bg-red-50 disabled:opacity-40 dark:border-slate-700 dark:text-red-400 dark:hover:bg-red-950/40"
                            >
                              <Ban className="h-3 w-3" />
                              <span>{isSelf ? 'Protected' : 'Block IP'}</span>
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* Tab 2: Recent Request Stream */}
        {hitTab === 'stream' && (
          <div className="mt-4 overflow-x-auto">
            {filteredRecentHits.length === 0 ? (
              <div className="rounded-md border border-dashed border-slate-200 py-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                No recent HTTP hits match your filter.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-2 pr-4 font-medium">Time</th>
                    <th className="py-2 pr-4 font-medium">IP Address</th>
                    <th className="py-2 pr-4 font-medium">Request</th>
                    <th className="py-2 pr-4 text-right font-medium">Status</th>
                    <th className="py-2 pr-4 font-medium">Account</th>
                    <th className="py-2 font-medium">User-Agent</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                  {filteredRecentHits.slice(0, 80).map((hit) => (
                    <tr key={hit.id} className="h-9 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-2 pr-4 font-mono whitespace-nowrap text-slate-500 dark:text-slate-400 tabular-nums">
                        {formatTime(hit.timestamp)}
                      </td>
                      <td className="py-2 pr-4 font-mono whitespace-nowrap text-slate-900 dark:text-slate-100">
                        {hit.ip}
                      </td>
                      <td className="py-2 pr-4 font-mono text-slate-700 dark:text-slate-300">
                        {hit.method} {hit.path}
                      </td>
                      <td
                        className={`py-2 pr-4 text-right font-mono tabular-nums ${
                          hit.status >= 400
                            ? 'font-semibold text-red-700 dark:text-red-400'
                            : 'text-emerald-700 dark:text-emerald-400'
                        }`}
                      >
                        {hit.status}
                      </td>
                      <td className="py-2 pr-4 font-mono text-slate-600 dark:text-slate-300">
                        {hit.operatorId ?? 'anonymous'}
                      </td>
                      <td className="max-w-xs truncate py-2 text-slate-500 dark:text-slate-400">
                        {hit.userAgent}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* Tab 3: Blocked Server IPs */}
        {hitTab === 'blocked' && (
          <div className="mt-4 overflow-x-auto">
            {(hitsData?.blockedIps.length ?? 0) === 0 ? (
              <div className="rounded-md border border-dashed border-slate-200 py-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                No server-level IP blocks active. Use Block IP in the IP Summary tab to deny abusive sources.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                    <th className="py-2 pr-4 font-medium">Blocked IP</th>
                    <th className="py-2 pr-4 font-medium">Reason</th>
                    <th className="py-2 pr-4 font-medium">Blocked By</th>
                    <th className="py-2 pr-4 font-medium">Blocked At</th>
                    <th className="py-2 pr-4 font-medium">Expires</th>
                    <th className="py-2 text-right font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                  {hitsData?.blockedIps.map((b) => (
                    <tr key={b.ip} className="h-10 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-2 pr-4 font-mono font-medium text-red-700 dark:text-red-400">
                        <span className="inline-flex items-center gap-1.5">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          <span>{b.ip}</span>
                        </span>
                      </td>
                      <td className="py-2 pr-4 text-slate-600 dark:text-slate-300">{b.reason}</td>
                      <td className="py-2 pr-4 font-mono text-slate-600 dark:text-slate-300">{b.blockedBy}</td>
                      <td className="py-2 pr-4 font-mono whitespace-nowrap text-slate-500 dark:text-slate-400 tabular-nums">
                        {formatTime(b.blockedAt)}
                      </td>
                      <td className="py-2 pr-4 font-mono whitespace-nowrap tabular-nums">
                        {b.expiresAt === null ? (
                          <span className="font-medium text-red-700 dark:text-red-400">
                            Permanent (-1)
                          </span>
                        ) : (
                          <span className="text-slate-500 dark:text-slate-400">
                            {formatTime(b.expiresAt)}
                          </span>
                        )}
                      </td>
                      <td className="py-2 text-right">
                        <button
                          type="button"
                          onClick={() => handleUnblockIp(b.ip)}
                          className="rounded border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                        >
                          Unblock
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
