import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, FolderArchive, Wrench } from 'lucide-react';
import { buildCodeBundle, BundleFile } from '../lib/codeBundle';
import { FirewallConfig } from '../lib/firewallEngine';

interface DeploymentBundleProps {
  config: FirewallConfig;
  whitelistText: string;
  fail2ban?: { bantime: string; findtime: string; maxretry: number };
  edgeOptions?: { sshPort?: number; rps?: number; burst?: number; authRpm?: number; upstreamPort?: number };
  onDownloadZip: () => void;
}

export const DeploymentBundle: React.FC<DeploymentBundleProps> = ({
  config,
  whitelistText,
  fail2ban,
  edgeOptions,
  onDownloadZip,
}) => {
  const files = useMemo(
    () => buildCodeBundle(config, whitelistText, fail2ban, edgeOptions),
    [config, whitelistText, fail2ban, edgeOptions]
  );
  const [selectedName, setSelectedName] = useState<string>('ai_firewall.py');
  const [copiedName, setCopiedName] = useState<string | null>(null);

  const activeFile: BundleFile = useMemo(
    () => files.find((f) => f.name === selectedName) ?? files[0],
    [files, selectedName]
  );

  const handleCopy = async (file: BundleFile) => {
    try {
      await navigator.clipboard.writeText(file.content);
      setCopiedName(file.name);
      window.setTimeout(() => setCopiedName(null), 2000);
    } catch {
      // Clipboard fallback ignored if blocked in restricted context
    }
  };

  const handleDownloadSingle = (file: BundleFile) => {
    const blob = new Blob([file.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.name;
    a.click();
    URL.revokeObjectURL(url);
  };

  const lines = useMemo(() => activeFile.content.split('\n'), [activeFile.content]);

  return (
    <div className="space-y-6">
      {/* Deployment Quickstart */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Hardened Linux Deployment Bundle
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Syntax-repaired Python sensor, training script, systemd unit, and live-synced config.json + whitelist.txt.
            </p>
          </div>
          <button
            type="button"
            onClick={onDownloadZip}
            className="inline-flex items-center gap-2 rounded-md bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200 whitespace-nowrap shrink-0"
          >
            <FolderArchive className="h-4 w-4" />
            <span>Download All {files.length} Files (.zip)</span>
          </button>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              01. Install Systemd Service
            </div>
            <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-slate-600 dark:text-slate-300">
              {`unzip ai-firewall-v2.zip -d /opt/ai-firewall\ncd /opt/ai-firewall && sudo bash install.sh`}
            </pre>
          </div>
          <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              02. Train & Verify Integrity
            </div>
            <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-slate-600 dark:text-slate-300">
              {`sudo .venv/bin/python train_model.py data\nsudo .venv/bin/python ai_firewall.py --selftest`}
            </pre>
          </div>
          <div className="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              03. Run in Monitor Mode
            </div>
            <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-slate-600 dark:text-slate-300">
              {`sudo systemctl enable --now aifirewall\nsudo journalctl -u aifirewall -f`}
            </pre>
          </div>
        </div>
      </div>

      {/* File Browser & Code Viewer */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left File List */}
        <div className="rounded-lg border border-slate-200 bg-white p-3 dark:border-slate-800 dark:bg-slate-900 lg:col-span-4">
          <div className="px-2 py-1.5 text-xs font-semibold text-slate-500 dark:text-slate-400">
            Bundle Files ({files.length})
          </div>
          <div className="mt-1 space-y-1">
            {files.map((file) => {
              const isSelected = file.name === activeFile.name;
              const lineCount = file.content.split('\n').length;
              return (
                <button
                  key={file.name}
                  type="button"
                  onClick={() => setSelectedName(file.name)}
                  className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-left text-xs transition-colors ${
                    isSelected
                      ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                      : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'
                  }`}
                >
                  <span className="flex items-center gap-2 font-mono font-medium truncate">
                    <FileCode2 className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{file.name}</span>
                  </span>
                  <span
                    className={`font-mono text-[11px] tabular-nums shrink-0 ${
                      isSelected ? 'text-slate-300 dark:text-slate-600' : 'text-slate-400'
                    }`}
                  >
                    {lineCount}L
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Right File Content & Audit Fixes */}
        <div className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:col-span-8">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <div>
              <h3 className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                {activeFile.name}
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">{activeFile.summary}</p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopy(activeFile)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                {copiedName === activeFile.name ? (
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
                onClick={() => handleDownloadSingle(activeFile)}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <Download className="h-3.5 w-3.5" />
                <span>Download</span>
              </button>
            </div>
          </div>

          {activeFile.fixesApplied.length > 0 && (
            <div className="border-b border-slate-200 bg-slate-50 px-5 py-3 dark:border-slate-800 dark:bg-slate-950/60">
              <div className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                <Wrench className="h-3.5 w-3.5 text-slate-500" />
                <span>Repairs & Sync Applied</span>
              </div>
              <ul className="mt-1.5 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                {activeFile.fixesApplied.map((fix) => (
                  <li key={fix} className="flex items-baseline gap-2">
                    <span className="text-slate-400">·</span>
                    <span>{fix}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="max-h-[540px] overflow-auto bg-slate-50 p-4 font-mono text-xs leading-5 dark:bg-slate-950">
            <table className="w-full border-collapse">
              <tbody>
                {lines.map((line, i) => (
                  <tr key={i} className="hover:bg-slate-100 dark:hover:bg-slate-900">
                    <td className="w-10 select-none pr-4 text-right text-slate-400 tabular-nums">{i + 1}</td>
                    <td className="whitespace-pre text-slate-800 dark:text-slate-200">{line}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
