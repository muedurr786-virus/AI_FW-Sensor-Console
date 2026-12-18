import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Download,
  Filter,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
  XCircle,
} from 'lucide-react';
import {
  ActiveBlock,
  computeFlowVector,
  FirewallConfig,
  FirewallEvent,
  FirewallEventKind,
  FlowRecord,
  formatTime,
  HOST_PRIMARY_IP,
  isValidIPv4,
  isWhitelisted,
  RawFlowStats,
  scoreFlowVector,
} from '../lib/firewallEngine';

interface SensorSimulatorProps {
  config: FirewallConfig;
  whitelistText: string;
  enforceMode: boolean;
  onRequestEnforceChange: (next: boolean) => void;
  modelVerified: boolean;
  onToggleModelVerified: (next: boolean) => void;
}

const EVENT_FILTERS: { id: 'all' | FirewallEventKind; label: string }[] = [
  { id: 'all', label: 'All Events' },
  { id: 'BLOCKED', label: 'Blocked' },
  { id: 'ALERT_WOULD_BLOCK', label: 'Monitor Alerts' },
  { id: 'MALICIOUS_BUT_WHITELISTED', label: 'Whitelisted' },
  { id: 'RATE_LIMITED', label: 'Rate Limited' },
];

export const SensorSimulator: React.FC<SensorSimulatorProps> = ({
  config,
  whitelistText,
  enforceMode,
  onRequestEnforceChange,
  modelVerified,
  onToggleModelVerified,
}) => {
  const [events, setEvents] = useState<FirewallEvent[]>(() => {
    const now = Date.now();
    return [
      {
        id: 'init-1',
        time: formatTime(now - 24000),
        timestampMs: now - 24000,
        event: 'BENIGN_FLOW',
        ip: '93.184.216.34',
        reason: 'tls_session->192.168.1.42:443',
        confidence: 0.0412,
      },
      {
        id: 'init-2',
        time: formatTime(now - 12000),
        timestampMs: now - 12000,
        event: 'MALICIOUS_BUT_WHITELISTED',
        ip: '192.168.1.88',
        reason: 'port_scan',
        confidence: 1.0,
      },
    ];
  });

  const [flows, setFlows] = useState<FlowRecord[]>([]);
  const [activeBlocks, setActiveBlocks] = useState<ActiveBlock[]>([]);
  const [blockTimestamps, setBlockTimestamps] = useState<number[]>([]);
  const [lastAlertMap, setLastAlertMap] = useState<Record<string, number>>({});
  const [totalPackets, setTotalPackets] = useState<number>(142);
  const [maliciousCount, setMaliciousCount] = useState<number>(1);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  // Filters
  const [eventFilter, setEventFilter] = useState<'all' | FirewallEventKind>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');

  // Custom packet flow form
  const [customSrc, setCustomSrc] = useState<string>('185.220.101.44');
  const [customDport, setCustomDport] = useState<number>(22);
  const [customPkts, setCustomPkts] = useState<number>(85);
  const [customBytes, setCustomBytes] = useState<number>(5100);
  const [customDur, setCustomDur] = useState<number>(1.8);
  const [customSyn, setCustomSyn] = useState<number>(80);
  const [customAck, setCustomAck] = useState<number>(2);
  const [customRst, setCustomRst] = useState<number>(1);
  const [customPsh, setCustomPsh] = useState<number>(0);

  // Auto-stream toggle
  const [autoStream, setAutoStream] = useState<boolean>(false);

  const blockTimestampsRef = useRef(blockTimestamps);
  blockTimestampsRef.current = blockTimestamps;
  const activeBlocksRef = useRef(activeBlocks);
  activeBlocksRef.current = activeBlocks;
  const lastAlertRef = useRef(lastAlertMap);
  lastAlertRef.current = lastAlertMap;

  // Tick every second to expire TTL blocks cleanly
  useEffect(() => {
    const timer = window.setInterval(() => {
      const current = Date.now();
      setNowMs(current);
      setActiveBlocks((prev) => {
        const expired = prev.filter((b) => b.expiresAtMs <= current);
        if (expired.length === 0) return prev;
        setEvents((evPrev) => [
          ...expired.map((b) => ({
            id: `unblock-${b.ip}-${current}-${Math.random().toString(36).slice(2, 6)}`,
            time: formatTime(current),
            timestampMs: current,
            event: 'UNBLOCKED' as const,
            ip: b.ip,
            reason: 'ttl_expired',
          })),
          ...evPrev,
        ].slice(0, 250));
        return prev.filter((b) => b.expiresAtMs > current);
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const pushEvent = (evt: Omit<FirewallEvent, 'id' | 'time' | 'timestampMs'>) => {
    const current = Date.now();
    const record: FirewallEvent = {
      id: `evt-${current}-${Math.random().toString(36).slice(2, 7)}`,
      time: formatTime(current),
      timestampMs: current,
      ...evt,
    };
    setEvents((prev) => [record, ...prev].slice(0, 250));
  };

  const evaluateMalicious = (ip: string, reason: string, confidence: number) => {
    const current = Date.now();
    setMaliciousCount((c) => c + 1);

    // 1. Whitelist always wins
    const wl = isWhitelisted(ip, whitelistText);
    if (wl.matched) {
      pushEvent({
        event: 'MALICIOUS_BUT_WHITELISTED',
        ip,
        reason,
        confidence: Number(confidence.toFixed(4)),
        details: { matched_rule: wl.matchedRule ?? 'builtin' },
      });
      return;
    }

    // 2. Already blocked?
    if (activeBlocksRef.current.some((b) => b.ip === ip && b.expiresAtMs > current)) {
      return;
    }

    // 3. Alert cooldown dedupe
    const lastTs = lastAlertRef.current[ip];
    if (lastTs && (current - lastTs) / 1000 < config.alert_cooldown_sec) {
      return;
    }
    const nextAlertMap = { ...lastAlertRef.current, [ip]: current };
    lastAlertRef.current = nextAlertMap;
    setLastAlertMap(nextAlertMap);

    // 4. Rate limit per minute
    const recent = blockTimestampsRef.current.filter((t) => current - t <= 60_000);
    if (recent.length >= config.max_blocks_per_min) {
      blockTimestampsRef.current = recent;
      setBlockTimestamps(recent);
      pushEvent({
        event: 'RATE_LIMITED',
        ip,
        reason,
        confidence: Number(confidence.toFixed(4)),
      });
      return;
    }

    // 5. Active block table cap
    if (activeBlocksRef.current.length >= config.max_active_blocks) {
      pushEvent({
        event: 'CRITICAL_BLOCK_TABLE_FULL_MANUAL_REVIEW',
        ip,
        reason,
        confidence: Number(confidence.toFixed(4)),
      });
      return;
    }

    // 6. Enforce vs Monitor
    if (enforceMode) {
      const nextTimestamps = [...recent, current];
      blockTimestampsRef.current = nextTimestamps;
      setBlockTimestamps(nextTimestamps);

      const newBlock: ActiveBlock = {
        ip,
        reason,
        confidence: Number(confidence.toFixed(4)),
        blockedAtMs: current,
        expiresAtMs: current + config.block_seconds * 1000,
      };
      const nextBlocks = [newBlock, ...activeBlocksRef.current];
      activeBlocksRef.current = nextBlocks;
      setActiveBlocks(nextBlocks);

      pushEvent({
        event: 'BLOCKED',
        ip,
        reason,
        confidence: Number(confidence.toFixed(4)),
        ttl_s: config.block_seconds,
      });
    } else {
      pushEvent({
        event: 'ALERT_WOULD_BLOCK',
        ip,
        reason,
        confidence: Number(confidence.toFixed(4)),
      });
    }
  };

  const injectFlow = (
    src: string,
    dport: number,
    stats: RawFlowStats,
    options?: { forcePortScan?: boolean; distinctPorts?: number }
  ) => {
    setTotalPackets((p) => p + stats.pkts);

    const vector = computeFlowVector(stats, config.feature_clip_max);
    const { probability, classification } = scoreFlowVector(vector);
    const meetsMinPackets = stats.pkts >= config.min_packets;

    const newFlow: FlowRecord = {
      id: `flow-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      src,
      dst: HOST_PRIMARY_IP,
      sport: 40000 + Math.floor(Math.random() * 20000),
      dport,
      proto: 6,
      stats,
      vector,
      mlScore: probability,
      label: options?.forcePortScan ? 'Port Scan Heuristic' : classification,
    };
    setFlows((prev) => [newFlow, ...prev].slice(0, 40));

    // Heuristic port-scan check (works even when ML model is disabled)
    if (
      options?.forcePortScan ||
      (stats.syn >= config.scan.syn && (options?.distinctPorts ?? 1) >= config.scan.ports)
    ) {
      evaluateMalicious(src, 'port_scan', 1.0);
      return;
    }

    // ML check (requires modelVerified and min_packets)
    if (modelVerified && meetsMinPackets && probability >= config.confidence) {
      evaluateMalicious(src, `ml_flow->${HOST_PRIMARY_IP}:${dport}`, probability);
    } else {
      pushEvent({
        event: 'BENIGN_FLOW',
        ip: src,
        reason: `${classification.toLowerCase().replace(/\s+/g, '_')}->${HOST_PRIMARY_IP}:${dport}`,
        confidence: Number(probability.toFixed(4)),
      });
    }
  };

  const runScenario = (kind: 'benign' | 'lan_scan' | 'syn_flood' | 'port_scan' | 'rate_burst') => {
    const t = Date.now() / 1000;
    if (kind === 'benign') {
      const pkts = 28;
      const mean = 480;
      injectFlow('151.101.1.69', 443, {
        t0: t - 4.2,
        t1: t,
        pkts,
        bytes: pkts * mean,
        syn: 1,
        rst: 0,
        psh: 8,
        ack: 26,
        n: pkts,
        s: pkts * mean,
        ss: pkts * (mean * mean + 220 * 220),
      });
    } else if (kind === 'lan_scan') {
      const pkts = 42;
      injectFlow(
        '192.168.1.88',
        22,
        {
          t0: t - 3.5,
          t1: t,
          pkts,
          bytes: pkts * 60,
          syn: 42,
          rst: 0,
          psh: 0,
          ack: 0,
          n: pkts,
          s: pkts * 60,
          ss: pkts * 60 * 60,
        },
        { forcePortScan: true, distinctPorts: 24 }
      );
    } else if (kind === 'syn_flood') {
      const pkts = 240;
      injectFlow('185.220.101.44', 443, {
        t0: t - 1.2,
        t1: t,
        pkts,
        bytes: pkts * 60,
        syn: 235,
        rst: 2,
        psh: 0,
        ack: 1,
        n: pkts,
        s: pkts * 60,
        ss: pkts * 60 * 60,
      });
    } else if (kind === 'port_scan') {
      const pkts = Math.max(config.scan.syn + 5, 36);
      injectFlow(
        '45.155.205.9',
        8080,
        {
          t0: t - 6.0,
          t1: t,
          pkts,
          bytes: pkts * 64,
          syn: pkts,
          rst: 4,
          psh: 0,
          ack: 0,
          n: pkts,
          s: pkts * 64,
          ss: pkts * 64 * 64,
        },
        { forcePortScan: true, distinctPorts: Math.max(config.scan.ports + 4, 20) }
      );
    } else if (kind === 'rate_burst') {
      const attackers = [
        '91.240.118.12',
        '103.145.13.44',
        '194.26.135.78',
        '45.146.164.110',
        '185.156.73.54',
        '176.111.174.31',
        '89.248.165.92',
      ];
      attackers.forEach((ip, idx) => {
        const pkts = 160;
        injectFlow(ip, 22 + idx, {
          t0: t - 1.0,
          t1: t,
          pkts,
          bytes: pkts * 60,
          syn: 155,
          rst: 0,
          psh: 0,
          ack: 0,
          n: pkts,
          s: pkts * 60,
          ss: pkts * 60 * 60,
        });
      });
    }
  };

  useEffect(() => {
    if (!autoStream) return;
    const id = window.setInterval(() => {
      const roll = Math.random();
      if (roll < 0.55) runScenario('benign');
      else if (roll < 0.72) runScenario('lan_scan');
      else if (roll < 0.88) runScenario('syn_flood');
      else runScenario('port_scan');
    }, 2200);
    return () => window.clearInterval(id);
  });

  const handleCustomSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const t = Date.now() / 1000;
    const pkts = Math.max(1, customPkts);
    const mean = customBytes / pkts;
    injectFlow(customSrc.trim(), customDport, {
      t0: t - Math.max(0.01, customDur),
      t1: t,
      pkts,
      bytes: Math.max(pkts * 40, customBytes),
      syn: customSyn,
      rst: customRst,
      psh: customPsh,
      ack: customAck,
      n: pkts,
      s: pkts * mean,
      ss: pkts * (mean * mean + 12 * 12),
    });
  };

  const handleManualUnblock = (ip: string) => {
    const current = Date.now();
    setActiveBlocks((prev) => prev.filter((b) => b.ip !== ip));
    pushEvent({
      event: 'UNBLOCKED',
      ip,
      reason: 'manual_lift',
    });
    setNowMs(current);
  };

  const handleClearAlertCooldowns = () => {
    lastAlertRef.current = {};
    setLastAlertMap({});
    blockTimestampsRef.current = [];
    setBlockTimestamps([]);
  };

  const handleExportJsonl = () => {
    const lines = events
      .slice()
      .reverse()
      .map((ev) =>
        JSON.stringify({
          time: ev.time,
          event: ev.event,
          ...(ev.ip ? { ip: ev.ip } : {}),
          ...(ev.reason ? { reason: ev.reason } : {}),
          ...(ev.confidence !== undefined ? { confidence: ev.confidence } : {}),
          ...(ev.ttl_s !== undefined ? { ttl_s: ev.ttl_s } : {}),
        })
      )
      .join('\n');
    const blob = new Blob([lines + '\n'], { type: 'application/x-ndjson' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = config.log_file || 'ai_firewall_log.jsonl';
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (eventFilter !== 'all' && ev.event !== eventFilter) return false;
      if (!q) return true;
      return (
        (ev.ip && ev.ip.toLowerCase().includes(q)) ||
        (ev.reason && ev.reason.toLowerCase().includes(q)) ||
        ev.event.toLowerCase().includes(q)
      );
    });
  }, [events, eventFilter, searchQuery]);

  const recentBlocksInMin = blockTimestamps.filter((t) => nowMs - t <= 60_000).length;

  const renderEventStatus = (kind: FirewallEventKind) => {
    switch (kind) {
      case 'BLOCKED':
        return (
          <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
            <span>BLOCKED</span>
          </span>
        );
      case 'ALERT_WOULD_BLOCK':
        return (
          <span className="inline-flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>ALERT WOULD BLOCK</span>
          </span>
        );
      case 'MALICIOUS_BUT_WHITELISTED':
        return (
          <span className="inline-flex items-center gap-1.5 font-medium text-sky-700 dark:text-sky-400">
            <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
            <span>WHITELISTED</span>
          </span>
        );
      case 'RATE_LIMITED':
        return (
          <span className="inline-flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span>RATE LIMITED</span>
          </span>
        );
      case 'CRITICAL_BLOCK_TABLE_FULL_MANUAL_REVIEW':
        return (
          <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
            <XCircle className="h-3.5 w-3.5 shrink-0" />
            <span>TABLE FULL</span>
          </span>
        );
      case 'UNBLOCKED':
        return (
          <span className="inline-flex items-center gap-1.5 font-medium text-slate-600 dark:text-slate-400">
            <RotateCcw className="h-3.5 w-3.5 shrink-0" />
            <span>UNBLOCKED</span>
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            <span>BENIGN FLOW</span>
          </span>
        );
    }
  };

  return (
    <div className="space-y-6">
      {/* Sensor Posture & Guardrail Strip */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Enforcement Mode</span>
            <button
              type="button"
              onClick={() => onRequestEnforceChange(!enforceMode)}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                enforceMode
                  ? 'bg-red-600 text-white hover:bg-red-700'
                  : 'bg-slate-900 text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200'
              }`}
            >
              {enforceMode ? <ShieldAlert className="h-3.5 w-3.5" /> : <Shield className="h-3.5 w-3.5" />}
              <span>{enforceMode ? 'Switch to Monitor' : 'Enable Enforce'}</span>
            </button>
          </div>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span
              className={`text-lg font-semibold ${
                enforceMode ? 'text-red-700 dark:text-red-400' : 'text-emerald-700 dark:text-emerald-400'
              }`}
            >
              {enforceMode ? 'ENFORCE (AI_FW DROP)' : 'MONITOR (Alert Only)'}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {enforceMode ? 'Writes DROP rules to AI_FW chain' : 'Logs ALERT_WOULD_BLOCK without dropping'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">ML Model Integrity</span>
            <button
              type="button"
              onClick={() => onToggleModelVerified(!modelVerified)}
              className="rounded-md border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              {modelVerified ? 'Simulate Tamper' : 'Restore Hash'}
            </button>
          </div>
          <div className="mt-2.5">
            <span
              className={`text-lg font-semibold ${
                modelVerified ? 'text-slate-900 dark:text-slate-100' : 'text-amber-700 dark:text-amber-400'
              }`}
            >
              {modelVerified ? 'SHA-256 Verified' : 'Heuristic-Only'}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {modelVerified
              ? `Threshold ≥ ${config.confidence.toFixed(2)} · 11 features`
              : 'model.sha256 mismatch · Port-scan active'}
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Active AI_FW Blocks</span>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
              {activeBlocks.length}
            </span>
            <span className="font-mono text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              / {config.max_active_blocks} max
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Rate: {recentBlocksInMin}/{config.max_blocks_per_min} per min · TTL {config.block_seconds}s
          </p>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-xs font-medium text-slate-500 dark:text-slate-400">Sensor Counters</span>
          <div className="mt-2.5 flex items-baseline gap-4">
            <div>
              <span className="font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                {totalPackets.toLocaleString()}
              </span>
              <span className="ml-1.5 text-xs text-slate-500 dark:text-slate-400">pkts</span>
            </div>
            <div>
              <span className="font-mono text-2xl font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                {maliciousCount}
              </span>
              <span className="ml-1.5 text-xs text-slate-500 dark:text-slate-400">flagged</span>
            </div>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            Flow cap {config.max_flows.toLocaleString()} · Cooldown {config.alert_cooldown_sec}s
          </p>
        </div>
      </div>

      {/* Traffic Scenario Injector & Custom Flow */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Traffic & Attack Scenario Simulator
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                Injects flows through the exact 11-feature vector, whitelist CIDR guard, and rate-limiter.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setAutoStream((s) => !s)}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  autoStream
                    ? 'bg-emerald-600 text-white hover:bg-emerald-700'
                    : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                <Activity className="h-3.5 w-3.5" />
                <span>{autoStream ? 'Pause Auto-Traffic' : 'Stream Sample Traffic'}</span>
              </button>
              <button
                type="button"
                onClick={handleClearAlertCooldowns}
                title="Reset alert cooldowns and 1-minute rate-limit window"
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700 whitespace-nowrap shrink-0"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>Reset Cooldowns</span>
              </button>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            <button
              type="button"
              onClick={() => runScenario('benign')}
              className="flex flex-col items-start rounded-md border border-slate-200 p-3 text-left transition-colors hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/70"
            >
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">Normal HTTPS Flow</span>
              <span className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                151.101.1.69 · 28 pkts · ACK+PSH
              </span>
            </button>

            <button
              type="button"
              onClick={() => runScenario('lan_scan')}
              className="flex flex-col items-start rounded-md border border-slate-200 p-3 text-left transition-colors hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/70"
            >
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">LAN Whitelisted Scan</span>
              <span className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                192.168.1.88 · Protected by CIDR
              </span>
            </button>

            <button
              type="button"
              onClick={() => runScenario('syn_flood')}
              className="flex flex-col items-start rounded-md border border-slate-200 p-3 text-left transition-colors hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/70"
            >
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">External SYN Flood</span>
              <span className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                185.220.101.44 · 235 SYN / 1 ACK
              </span>
            </button>

            <button
              type="button"
              onClick={() => runScenario('port_scan')}
              className="flex flex-col items-start rounded-md border border-slate-200 p-3 text-left transition-colors hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/70"
            >
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">Multi-Port Recon</span>
              <span className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                45.155.205.9 · {config.scan.syn}+ SYN / {config.scan.ports}+ ports
              </span>
            </button>

            <button
              type="button"
              onClick={() => runScenario('rate_burst')}
              className="flex flex-col items-start rounded-md border border-slate-200 p-3 text-left transition-colors hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/70 sm:col-span-2 lg:col-span-2"
            >
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                Botnet Burst (7 Unique Sources)
              </span>
              <span className="mt-1 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Tests max_blocks_per_min={config.max_blocks_per_min} rate-limiter safety rail
              </span>
            </button>
          </div>

          {/* Active AI_FW Blocks Table */}
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-800">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Active AI_FW Chain Rules
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {activeBlocks.length} active DROP rules
              </span>
            </div>

            {activeBlocks.length === 0 ? (
              <div className="mt-3 rounded-md border border-dashed border-slate-200 px-4 py-5 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
                {enforceMode
                  ? 'No active DROP rules in chain AI_FW. Inject an attack scenario to test enforcement.'
                  : 'Sensor is in MONITOR mode. Enable Enforce to test live iptables/netsh DROP rules.'}
              </div>
            ) : (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                      <th className="py-2 pr-3 font-medium">Source IP</th>
                      <th className="py-2 pr-3 font-medium">Reason</th>
                      <th className="py-2 pr-3 text-right font-medium">Conf</th>
                      <th className="py-2 pr-3 text-right font-medium">TTL Remaining</th>
                      <th className="py-2 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                    {activeBlocks.map((b) => {
                      const remSec = Math.max(0, Math.ceil((b.expiresAtMs - nowMs) / 1000));
                      return (
                        <tr key={b.ip} className="h-9 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                          <td className="py-2 pr-3 font-mono font-medium text-slate-900 dark:text-slate-100">
                            {b.ip}
                          </td>
                          <td className="py-2 pr-3 font-mono text-slate-600 dark:text-slate-300">{b.reason}</td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                            {b.confidence.toFixed(4)}
                          </td>
                          <td className="py-2 pr-3 text-right font-mono tabular-nums text-red-700 dark:text-red-400">
                            {remSec}s
                          </td>
                          <td className="py-2 text-right">
                            <button
                              type="button"
                              onClick={() => handleManualUnblock(b.ip)}
                              className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
                            >
                              <ShieldOff className="h-3 w-3" />
                              <span>Unblock</span>
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

        {/* Custom Flow Packet Builder */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900 xl:col-span-5">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Custom Flow Packet Injector</h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Test arbitrary IPv4 addresses, invalid formats (fail-closed), or custom TCP flag distributions.
          </p>

          <form onSubmit={handleCustomSubmit} className="mt-4 space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">Source IPv4</label>
                <input
                  type="text"
                  value={customSrc}
                  onChange={(e) => setCustomSrc(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
                {!isValidIPv4(customSrc) && (
                  <p className="mt-1 text-[11px] text-amber-700 dark:text-amber-400">
                    Invalid IPv4: sensor fails closed (whitelisted)
                  </p>
                )}
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">Dest Port</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={customDport}
                  onChange={(e) => setCustomDport(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">Packets</label>
                <input
                  type="number"
                  min={1}
                  value={customPkts}
                  onChange={(e) => setCustomPkts(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">Bytes</label>
                <input
                  type="number"
                  min={40}
                  value={customBytes}
                  onChange={(e) => setCustomBytes(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">Duration (s)</label>
                <input
                  type="number"
                  step="0.1"
                  min={0.01}
                  value={customDur}
                  onChange={(e) => setCustomDur(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-4 gap-2.5">
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">SYN</label>
                <input
                  type="number"
                  min={0}
                  value={customSyn}
                  onChange={(e) => setCustomSyn(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">ACK</label>
                <input
                  type="number"
                  min={0}
                  value={customAck}
                  onChange={(e) => setCustomAck(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">RST</label>
                <input
                  type="number"
                  min={0}
                  value={customRst}
                  onChange={(e) => setCustomRst(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">PSH</label>
                <input
                  type="number"
                  min={0}
                  value={customPsh}
                  onChange={(e) => setCustomPsh(Number(e.target.value))}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-2 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
                />
              </div>
            </div>

            <button
              type="submit"
              className="mt-2 inline-flex w-full items-center justify-center gap-2 rounded-md bg-slate-900 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Inject Flow into Sensor</span>
            </button>
          </form>

          {flows.length > 0 && (
            <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-700 dark:text-slate-300">Last Evaluated Flow</span>
                <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                  {flows[0].src} → :{flows[0].dport}
                </span>
              </div>
              <div className="mt-2 flex items-center justify-between text-xs">
                <span className="text-slate-500 dark:text-slate-400">{flows[0].label}</span>
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  p = {flows[0].mlScore.toFixed(4)}
                </span>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* JSONL Audit Log Stream */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Event Stream ({config.log_file})
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Structured JSONL audit log · Rotation threshold {config.max_log_mb} MB · {filteredEvents.length} events shown
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800">
              {EVENT_FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setEventFilter(f.id)}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    eventFilter === f.id
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Filter className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                placeholder="Filter IP or reason..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-44 rounded-md border border-slate-200 bg-white py-1.5 pr-2.5 pl-8 text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-400 focus:outline-none dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
              />
            </div>

            <button
              type="button"
              onClick={handleExportJsonl}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export JSONL</span>
            </button>

            <button
              type="button"
              onClick={() => setEvents([])}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>Clear</span>
            </button>
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="mt-4 rounded-md border border-dashed border-slate-200 py-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            No matching log records. Inject a traffic scenario above or reset your search filter.
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="py-2 pr-4 font-medium">Timestamp</th>
                  <th className="py-2 pr-4 font-medium">Event</th>
                  <th className="py-2 pr-4 font-medium">Source IP</th>
                  <th className="py-2 pr-4 font-medium">Reason</th>
                  <th className="py-2 pr-4 text-right font-medium">Confidence</th>
                  <th className="py-2 text-right font-medium">TTL</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/60">
                {filteredEvents.slice(0, 60).map((ev) => (
                  <tr key={ev.id} className="h-9 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-2 pr-4 font-mono whitespace-nowrap text-slate-500 dark:text-slate-400 tabular-nums">
                      {ev.time}
                    </td>
                    <td className="py-2 pr-4 whitespace-nowrap">{renderEventStatus(ev.event)}</td>
                    <td className="py-2 pr-4 font-mono whitespace-nowrap text-slate-900 dark:text-slate-100">
                      {ev.ip ?? '—'}
                    </td>
                    <td className="py-2 pr-4 font-mono text-slate-600 dark:text-slate-300">{ev.reason ?? '—'}</td>
                    <td className="py-2 pr-4 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                      {ev.confidence !== undefined ? ev.confidence.toFixed(4) : '—'}
                    </td>
                    <td className="py-2 text-right font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {ev.ttl_s !== undefined ? `${ev.ttl_s}s` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
