import React, { useMemo, useState } from 'react';
import { CheckCircle2, Plus, RotateCcw, Search, ShieldCheck, XCircle } from 'lucide-react';
import {
  DEFAULT_CONFIG,
  DEFAULT_WHITELIST_TEXT,
  FirewallConfig,
  isWhitelisted,
  parseCIDR,
  parseWhitelistLines,
} from '../lib/firewallEngine';

interface ConfigWhitelistProps {
  config: FirewallConfig;
  onChangeConfig: (next: FirewallConfig) => void;
  whitelistText: string;
  onChangeWhitelist: (next: string) => void;
}

export const ConfigWhitelist: React.FC<ConfigWhitelistProps> = ({
  config,
  onChangeConfig,
  whitelistText,
  onChangeWhitelist,
}) => {
  const [testIp, setTestIp] = useState<string>('192.168.1.50');
  const [newCidr, setNewCidr] = useState<string>('');
  const [newComment, setNewComment] = useState<string>('');
  const [sighupFeedback, setSighupFeedback] = useState<string | null>(null);

  const parsedEntries = useMemo(() => parseWhitelistLines(whitelistText), [whitelistText]);
  const ipTestResult = useMemo(() => isWhitelisted(testIp, whitelistText), [testIp, whitelistText]);

  const updateField = <K extends keyof FirewallConfig>(key: K, value: FirewallConfig[K]) => {
    onChangeConfig({ ...config, [key]: value });
  };

  const updateScanField = (key: keyof FirewallConfig['scan'], value: number) => {
    onChangeConfig({
      ...config,
      scan: { ...config.scan, [key]: value },
    });
  };

  const handleAddWhitelistEntry = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newCidr.trim();
    if (!cleaned) return;
    const line = newComment.trim() ? `${cleaned} # ${newComment.trim()}` : cleaned;
    const base = whitelistText.trimEnd();
    onChangeWhitelist(base ? `${base}\n${line}\n` : `${line}\n`);
    setNewCidr('');
    setNewComment('');
  };

  const handleSimulateSighup = () => {
    setSighupFeedback(`WHITELIST_RELOADED · ${parsedEntries.filter((e) => e.valid).length} active networks`);
    window.setTimeout(() => setSighupFeedback(null), 4000);
  };

  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
      {/* Left: config.json Editor */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-7">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Sensor Configuration (config.json)
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              All values sync directly into the downloadable config.json and live simulator.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onChangeConfig(DEFAULT_CONFIG)}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset Defaults</span>
          </button>
        </div>

        <div className="mt-5 space-y-6">
          {/* Detection & ML */}
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Detection & Classification
            </h3>
            <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Confidence Threshold
                </label>
                <input
                  type="number"
                  step="0.01"
                  min={0.5}
                  max={0.999}
                  value={config.confidence}
                  onChange={(e) => updateField('confidence', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
                <span className="mt-1 block text-[11px] text-slate-500 dark:text-slate-400">Default: 0.97</span>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Analysis Window (s)
                </label>
                <input
                  type="number"
                  min={1}
                  max={300}
                  value={config.window_sec}
                  onChange={(e) => updateField('window_sec', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
                <span className="mt-1 block text-[11px] text-slate-500 dark:text-slate-400">Default: 10s</span>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Min Packets / Flow
                </label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  value={config.min_packets}
                  onChange={(e) => updateField('min_packets', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
                <span className="mt-1 block text-[11px] text-slate-500 dark:text-slate-400">Default: 4</span>
              </div>
            </div>
          </div>

          {/* Port-Scan Heuristic */}
          <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Port-Scan Heuristic
            </h3>
            <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  SYN Count Threshold
                </label>
                <input
                  type="number"
                  min={5}
                  value={config.scan.syn}
                  onChange={(e) => updateScanField('syn', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Distinct Ports
                </label>
                <input
                  type="number"
                  min={2}
                  value={config.scan.ports}
                  onChange={(e) => updateScanField('ports', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Scan Window (s)
                </label>
                <input
                  type="number"
                  min={5}
                  value={config.scan.window}
                  onChange={(e) => updateScanField('window', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
            </div>
          </div>

          {/* Safety Rails & Memory Caps */}
          <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Safety Rails & Resource Bounds
            </h3>
            <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Block TTL (s)
                </label>
                <input
                  type="number"
                  min={10}
                  value={config.block_seconds}
                  onChange={(e) => updateField('block_seconds', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Max Blocks / Min
                </label>
                <input
                  type="number"
                  min={1}
                  value={config.max_blocks_per_min}
                  onChange={(e) => updateField('max_blocks_per_min', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Max Active Blocks
                </label>
                <input
                  type="number"
                  min={1}
                  value={config.max_active_blocks}
                  onChange={(e) => updateField('max_active_blocks', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Alert Cooldown (s)
                </label>
                <input
                  type="number"
                  min={1}
                  value={config.alert_cooldown_sec}
                  onChange={(e) => updateField('alert_cooldown_sec', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Max Flows in RAM
                </label>
                <input
                  type="number"
                  min={100}
                  value={config.max_flows}
                  onChange={(e) => updateField('max_flows', Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  BPF Capture Filter
                </label>
                <input
                  type="text"
                  value={config.bpf}
                  onChange={(e) => updateField('bpf', e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="mt-4 flex items-center justify-between rounded-md border border-slate-200 px-3.5 py-2.5 dark:border-slate-800">
              <div>
                <span className="text-xs font-medium text-slate-900 dark:text-slate-100">
                  Require SHA-256 Model Hash Verification
                </span>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Refuses to load model.pkl if model.sha256 is missing or mismatched.
                </p>
              </div>
              <button
                type="button"
                onClick={() => updateField('require_model_hash', !config.require_model_hash)}
                className={`rounded-md px-3 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  config.require_model_hash
                    ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                    : 'bg-slate-200 text-slate-700 hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-200'
                }`}
              >
                {config.require_model_hash ? 'Required' : 'Bypassed'}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Right: whitelist.txt Editor + Live IP Checker */}
      <div className="space-y-6 xl:col-span-5">
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Whitelist Manager (whitelist.txt)
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Whitelist always wins. Invalid formats fail closed (never blocked).
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleSimulateSighup}
                className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                Test SIGHUP Reload
              </button>
              <button
                type="button"
                onClick={() => onChangeWhitelist(DEFAULT_WHITELIST_TEXT)}
                className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                Reset
              </button>
            </div>
          </div>

          {sighupFeedback && (
            <div className="mt-3 flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-800 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-300">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
              <span className="font-mono">{sighupFeedback}</span>
            </div>
          )}

          {/* Add Entry Form */}
          <form onSubmit={handleAddWhitelistEntry} className="mt-4 flex flex-wrap gap-2">
            <input
              type="text"
              placeholder="CIDR or IP (e.g. 10.0.0.0/8)"
              value={newCidr}
              onChange={(e) => setNewCidr(e.target.value)}
              className="min-w-[160px] flex-1 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
            <input
              type="text"
              placeholder="Comment"
              value={newComment}
              onChange={(e) => setNewComment(e.target.value)}
              className="w-32 rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={newCidr.trim().length > 0 && parseCIDR(newCidr) === null}
              className="inline-flex items-center gap-1 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-40 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>Add</span>
            </button>
          </form>

          <textarea
            rows={5}
            value={whitelistText}
            onChange={(e) => onChangeWhitelist(e.target.value)}
            spellCheck={false}
            className="mt-3 w-full rounded-md border border-slate-200 bg-slate-50 p-3 font-mono text-xs leading-relaxed text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
          />

          {/* Parsed Networks Table */}
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="py-1.5 pr-3 font-medium">Network</th>
                  <th className="py-1.5 pr-3 font-medium">Note</th>
                  <th className="py-1.5 text-right font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                {parsedEntries.map((entry, idx) => (
                  <tr key={`${entry.raw}-${idx}`} className="h-8">
                    <td className="py-1.5 pr-3 font-mono text-slate-900 dark:text-slate-100">{entry.cidr}</td>
                    <td className="py-1.5 pr-3 text-slate-500 dark:text-slate-400">{entry.comment || '—'}</td>
                    <td className="py-1.5 text-right">
                      {entry.valid ? (
                        <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="h-3 w-3" />
                          <span>{entry.builtin ? 'Protected' : 'Active'}</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-red-700 dark:text-red-400">
                          <XCircle className="h-3 w-3" />
                          <span>Invalid CIDR</span>
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Live IP Checker */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Live Whitelist Lookup</h3>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Verify how <code className="font-mono">whitelisted(ip)</code> evaluates any address.
          </p>
          <div className="relative mt-3">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={testIp}
              onChange={(e) => setTestIp(e.target.value)}
              placeholder="Enter IPv4 address..."
              className="w-full rounded-md border border-slate-200 bg-white py-2 pr-3 pl-8 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>
          <div className="mt-3 flex items-center justify-between rounded-md border border-slate-200 px-3 py-2 text-xs dark:border-slate-800">
            {ipTestResult.matched ? (
              <>
                <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                  <ShieldCheck className="h-4 w-4" />
                  <span>Protected (Never Blocked)</span>
                </span>
                <span className="font-mono text-slate-500 dark:text-slate-400">{ipTestResult.matchedRule}</span>
              </>
            ) : (
              <>
                <span className="inline-flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400">
                  <XCircle className="h-4 w-4" />
                  <span>Not Whitelisted (Eligible for DROP)</span>
                </span>
                <span className="font-mono text-slate-500 dark:text-slate-400">no match</span>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
