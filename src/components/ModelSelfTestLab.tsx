import React, { useMemo, useState } from 'react';
import { CheckCircle2, FileCheck2, Play, ShieldAlert, XCircle } from 'lucide-react';
import {
  computeFlowVector,
  FEATURE_NAMES,
  FirewallConfig,
  RawFlowStats,
  runOfflineSelfTest,
  scoreFlowVector,
} from '../lib/firewallEngine';

interface ModelSelfTestLabProps {
  config: FirewallConfig;
  whitelistText: string;
  modelVerified: boolean;
  onToggleModelVerified: (next: boolean) => void;
}

const CIC_MAPPING: { feature: string; csvColumns: string; derivation: string }[] = [
  { feature: 'duration', csvColumns: 'Flow Duration', derivation: 'Flow Duration / 1e6 (seconds)' },
  { feature: 'packets', csvColumns: 'Tot Fwd Pkts + Tot Bwd Pkts', derivation: 'Total packet count in 5-tuple flow' },
  { feature: 'bytes', csvColumns: 'TotLen Fwd Pkts + TotLen Bwd Pkts', derivation: 'Total wire length in bytes' },
  { feature: 'bytes_per_sec', csvColumns: 'Flow Bytes/s', derivation: 'bytes / max(dur, 1e-6)' },
  { feature: 'packets_per_sec', csvColumns: 'Flow Pkts/s, Flow Packets/s', derivation: 'pkts / max(dur, 1e-6)' },
  { feature: 'syn', csvColumns: 'SYN Flag Count, SYN Flag Cnt', derivation: 'TCP SYN without ACK count' },
  { feature: 'rst', csvColumns: 'RST Flag Count, RST Flag Cnt', derivation: 'TCP RST flag count' },
  { feature: 'psh', csvColumns: 'PSH Flag Count, PSH Flag Cnt', derivation: 'TCP PSH flag count' },
  { feature: 'ack', csvColumns: 'ACK Flag Count, ACK Flag Cnt', derivation: 'TCP ACK flag count' },
  { feature: 'mean_size', csvColumns: 'Packet Length Mean', derivation: 's / n' },
  { feature: 'size_std', csvColumns: 'Packet Length Std', derivation: 'sqrt(max(ss / n - mean^2, 0))' },
];

export const ModelSelfTestLab: React.FC<ModelSelfTestLabProps> = ({
  config,
  whitelistText,
  modelVerified,
  onToggleModelVerified,
}) => {
  const [flowInput, setFlowInput] = useState<RawFlowStats>({
    t0: 0.0,
    t1: 10.0,
    pkts: 100,
    bytes: 60000,
    syn: 95,
    rst: 2,
    psh: 3,
    ack: 0,
    n: 100,
    s: 60000.0,
    ss: 60000.0 * 600,
  });

  const [selftestLog, setSelftestLog] = useState(() =>
    runOfflineSelfTest(config, whitelistText, modelVerified)
  );

  const vector = useMemo(
    () => computeFlowVector(flowInput, config.feature_clip_max),
    [flowInput, config.feature_clip_max]
  );
  const prediction = useMemo(() => scoreFlowVector(vector), [vector]);

  const applyPreset = (preset: 'selftest' | 'benign' | 'dos') => {
    if (preset === 'selftest') {
      setFlowInput({
        t0: 0.0,
        t1: 10.0,
        pkts: 100,
        bytes: 60000,
        syn: 95,
        rst: 2,
        psh: 3,
        ack: 0,
        n: 100,
        s: 60000.0,
        ss: 60000.0 * 600,
      });
    } else if (preset === 'benign') {
      setFlowInput({
        t0: 0.0,
        t1: 4.5,
        pkts: 34,
        bytes: 19040,
        syn: 1,
        rst: 0,
        psh: 9,
        ack: 32,
        n: 34,
        s: 19040.0,
        ss: 34 * (560 * 560 + 210 * 210),
      });
    } else {
      setFlowInput({
        t0: 0.0,
        t1: 1.5,
        pkts: 420,
        bytes: 25200,
        syn: 410,
        rst: 4,
        psh: 0,
        ack: 2,
        n: 420,
        s: 25200.0,
        ss: 420 * 60 * 60,
      });
    }
  };

  const handleRunSelftest = () => {
    setSelftestLog(runOfflineSelfTest(config, whitelistText, modelVerified));
  };

  const expectedHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const actualHash = modelVerified
    ? expectedHash
    : '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

  return (
    <div className="space-y-6">
      {/* Top Grid: Offline Self-Test & SHA-256 Integrity */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Offline Self-Test Runner (ai_firewall.py --selftest)
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Executes the 4 assertions from test_smoke.py against your active configuration and whitelist.
              </p>
            </div>
            <button
              type="button"
              onClick={handleRunSelftest}
              className="inline-flex items-center gap-1.5 rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run --selftest</span>
            </button>
          </div>

          <div className="mt-4 divide-y divide-slate-100 rounded-md border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
            {selftestLog.map((item) => (
              <div key={item.id} className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-center gap-2">
                  {item.passed ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400" />
                  )}
                  <span className="text-xs font-medium text-slate-900 dark:text-slate-100">{item.name}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{item.output}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              SHA-256 Model Integrity Check
            </h2>
            <button
              type="button"
              onClick={() => onToggleModelVerified(!modelVerified)}
              className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              {modelVerified ? 'Test Mismatch' : 'Restore Digest'}
            </button>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Prevents tampered joblib pickles from executing before load. Falls back to port-scan detection on failure.
          </p>

          <div className="mt-4 space-y-2.5 rounded-md border border-slate-200 bg-slate-50 p-3.5 font-mono text-[11px] dark:border-slate-800 dark:bg-slate-950">
            <div>
              <span className="text-slate-500 dark:text-slate-400">Expected (model.sha256):</span>
              <div className="mt-0.5 break-all text-slate-900 dark:text-slate-100">{expectedHash}</div>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400">Computed (model.pkl):</span>
              <div
                className={`mt-0.5 break-all ${
                  modelVerified ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-700 dark:text-red-400'
                }`}
              >
                {actualHash}
              </div>
            </div>
          </div>

          <div className="mt-3 flex items-center gap-2 text-xs">
            {modelVerified ? (
              <>
                <FileCheck2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
                <span className="font-medium text-emerald-700 dark:text-emerald-400">
                  Digest verified · RandomForestClassifier (200 trees) active
                </span>
              </>
            ) : (
              <>
                <ShieldAlert className="h-4 w-4 text-amber-600 dark:text-amber-400" />
                <span className="font-medium text-amber-700 dark:text-amber-400">
                  Hash mismatch · ML disabled, heuristic port-scan active
                </span>
              </>
            )}
          </div>
        </div>
      </div>

      {/* 11-Feature Vector Inspector */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              11-Feature Flow Vector & CIC-IDS2017 Alignment
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Inspect how live packet counters in <code className="font-mono">flow_vector(f)</code> align with{' '}
              <code className="font-mono">train_model.py</code>.
            </p>
          </div>
          <div className="flex items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800">
            <button
              type="button"
              onClick={() => applyPreset('selftest')}
              className="rounded px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-white dark:text-slate-200 dark:hover:bg-slate-900 whitespace-nowrap shrink-0"
            >
              Selftest Vector
            </button>
            <button
              type="button"
              onClick={() => applyPreset('benign')}
              className="rounded px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-white dark:text-slate-200 dark:hover:bg-slate-900 whitespace-nowrap shrink-0"
            >
              Benign TLS
            </button>
            <button
              type="button"
              onClick={() => applyPreset('dos')}
              className="rounded px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-white dark:text-slate-200 dark:hover:bg-slate-900 whitespace-nowrap shrink-0"
            >
              SYN Flood
            </button>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-6">
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">Duration (s)</label>
            <input
              type="number"
              step="0.1"
              min={0.01}
              value={Number((flowInput.t1 - flowInput.t0).toFixed(2))}
              onChange={(e) => setFlowInput({ ...flowInput, t1: flowInput.t0 + Math.max(0.01, Number(e.target.value)) })}
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">Packets</label>
            <input
              type="number"
              min={1}
              value={flowInput.pkts}
              onChange={(e) => {
                const pkts = Math.max(1, Number(e.target.value));
                setFlowInput({ ...flowInput, pkts, n: pkts });
              }}
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">Bytes</label>
            <input
              type="number"
              min={40}
              value={flowInput.bytes}
              onChange={(e) => {
                const bytes = Math.max(40, Number(e.target.value));
                const mean = bytes / Math.max(flowInput.n, 1);
                setFlowInput({ ...flowInput, bytes, s: bytes, ss: flowInput.n * mean * mean });
              }}
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">SYN Flags</label>
            <input
              type="number"
              min={0}
              value={flowInput.syn}
              onChange={(e) => setFlowInput({ ...flowInput, syn: Number(e.target.value) })}
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">ACK Flags</label>
            <input
              type="number"
              min={0}
              value={flowInput.ack}
              onChange={(e) => setFlowInput({ ...flowInput, ack: Number(e.target.value) })}
              className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">Decision Output</label>
            <div className="mt-1 flex h-[30px] items-center justify-between rounded-md border border-slate-200 bg-slate-50 px-2.5 font-mono text-xs dark:border-slate-700 dark:bg-slate-800">
              <span
                className={`font-semibold tabular-nums ${
                  prediction.probability >= config.confidence
                    ? 'text-red-700 dark:text-red-400'
                    : 'text-emerald-700 dark:text-emerald-400'
                }`}
              >
                {prediction.probability.toFixed(4)}
              </span>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                {prediction.probability >= config.confidence ? 'FLAG' : 'PASS'}
              </span>
            </div>
          </div>
        </div>

        <div className="mt-5 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="py-2 pr-4 font-medium">#</th>
                <th className="py-2 pr-4 font-medium">Feature Name</th>
                <th className="py-2 pr-4 text-right font-medium">Computed Value</th>
                <th className="py-2 pr-4 font-medium">CIC-IDS2017 CSV Columns</th>
                <th className="py-2 font-medium">Formula</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
              {CIC_MAPPING.map((row, idx) => (
                <tr key={row.feature} className="h-9 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-2 pr-4 font-mono text-slate-400 tabular-nums">{idx + 1}</td>
                  <td className="py-2 pr-4 font-mono font-medium text-slate-900 dark:text-slate-100">
                    {FEATURE_NAMES[idx]}
                  </td>
                  <td className="py-2 pr-4 text-right font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                    {vector[idx].toLocaleString(undefined, { maximumFractionDigits: 2 })}
                  </td>
                  <td className="py-2 pr-4 font-mono text-slate-600 dark:text-slate-300">{row.csvColumns}</td>
                  <td className="py-2 text-slate-500 dark:text-slate-400">{row.derivation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
