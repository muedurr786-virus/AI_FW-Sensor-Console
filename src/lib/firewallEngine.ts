export interface ScanConfig {
  syn: number;
  ports: number;
  window: number;
}

export interface FirewallConfig {
  iface: string | null;
  bpf: string;
  window_sec: number;
  flow_idle_sec: number;
  min_packets: number;
  confidence: number;
  block_seconds: number;
  max_blocks_per_min: number;
  max_active_blocks: number;
  max_flows: number;
  max_scan_trackers: number;
  max_log_mb: number;
  alert_cooldown_sec: number;
  feature_clip_max: number;
  require_model_hash: boolean;
  log_file: string;
  model_path: string;
  model_hash_path: string;
  whitelist_file: string;
  scan: ScanConfig;
}

export const DEFAULT_CONFIG: FirewallConfig = {
  iface: null,
  bpf: 'ip',
  window_sec: 10,
  flow_idle_sec: 120,
  min_packets: 4,
  confidence: 0.97,
  block_seconds: 600,
  max_blocks_per_min: 5,
  max_active_blocks: 100,
  max_flows: 20000,
  max_scan_trackers: 20000,
  max_log_mb: 10,
  alert_cooldown_sec: 60,
  feature_clip_max: 1e9,
  require_model_hash: true,
  log_file: 'ai_firewall_log.jsonl',
  model_path: 'model.pkl',
  model_hash_path: 'model.sha256',
  whitelist_file: 'whitelist.txt',
  scan: {
    syn: 30,
    ports: 15,
    window: 60,
  },
};

export const DEFAULT_WHITELIST_TEXT = `# Protected loopback (127.0.0.0/8) and host primary IP are always enforced automatically.
192.168.1.0/24 # my LAN (router, laptops, phones)
8.8.8.8 # Google Public DNS
1.1.1.1 # Cloudflare DNS
`;

export const HOST_PRIMARY_IP = '192.168.1.42';

export const FEATURE_NAMES = [
  'duration',
  'packets',
  'bytes',
  'bytes_per_sec',
  'packets_per_sec',
  'syn',
  'rst',
  'psh',
  'ack',
  'mean_size',
  'size_std',
] as const;

export interface RawFlowStats {
  t0: number;
  t1: number;
  pkts: number;
  bytes: number;
  syn: number;
  rst: number;
  psh: number;
  ack: number;
  n: number;
  s: number;
  ss: number;
}

export interface FlowRecord {
  id: string;
  src: string;
  dst: string;
  sport: number;
  dport: number;
  proto: number;
  stats: RawFlowStats;
  vector: number[];
  mlScore: number;
  label: string;
}

export type FirewallEventKind =
  | 'ALERT_WOULD_BLOCK'
  | 'BLOCKED'
  | 'UNBLOCKED'
  | 'MALICIOUS_BUT_WHITELISTED'
  | 'RATE_LIMITED'
  | 'CRITICAL_BLOCK_TABLE_FULL_MANUAL_REVIEW'
  | 'WHITELIST_RELOADED'
  | 'STATS'
  | 'BENIGN_FLOW';

export interface FirewallEvent {
  id: string;
  time: string;
  timestampMs: number;
  event: FirewallEventKind;
  ip?: string;
  reason?: string;
  confidence?: number;
  ttl_s?: number;
  details?: Record<string, string | number>;
}

export interface ActiveBlock {
  ip: string;
  reason: string;
  confidence: number;
  blockedAtMs: number;
  expiresAtMs: number;
}

export interface WhitelistEntry {
  raw: string;
  cidr: string;
  comment: string;
  valid: boolean;
  builtin?: boolean;
}

export function isValidIPv4(ip: string): boolean {
  const trimmed = ip.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const num = Number(part);
    if (num < 0 || num > 255) return false;
  }
  return true;
}

export function ipv4ToInt(ip: string): number {
  const parts = ip.trim().split('.').map(Number);
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

export function parseCIDR(entry: string): { network: number; mask: number; normalized: string } | null {
  const trimmed = entry.trim();
  if (!trimmed) return null;
  const [ipPart, prefixPart] = trimmed.split('/');
  if (!isValidIPv4(ipPart)) return null;
  const prefix = prefixPart === undefined ? 32 : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const ipInt = ipv4ToInt(ipPart);
  const network = (ipInt & mask) >>> 0;
  const b0 = (network >>> 24) & 0xff;
  const b1 = (network >>> 16) & 0xff;
  const b2 = (network >>> 8) & 0xff;
  const b3 = network & 0xff;
  return {
    network,
    mask,
    normalized: `${b0}.${b1}.${b2}.${b3}/${prefix}`,
  };
}

export function parseWhitelistLines(text: string): WhitelistEntry[] {
  const builtins: WhitelistEntry[] = [
    { raw: '127.0.0.0/8', cidr: '127.0.0.0/8', comment: 'Loopback (always protected)', valid: true, builtin: true },
    { raw: `${HOST_PRIMARY_IP}/32`, cidr: `${HOST_PRIMARY_IP}/32`, comment: 'Sensor primary IP (always protected)', valid: true, builtin: true },
  ];

  const userEntries: WhitelistEntry[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const hashIdx = rawLine.indexOf('#');
    const body = (hashIdx >= 0 ? rawLine.slice(0, hashIdx) : rawLine).trim();
    const comment = hashIdx >= 0 ? rawLine.slice(hashIdx + 1).trim() : '';
    if (!body) continue;
    const parsed = parseCIDR(body);
    userEntries.push({
      raw: body,
      cidr: parsed ? parsed.normalized : body,
      comment,
      valid: parsed !== null,
    });
  }
  return [...builtins, ...userEntries];
}

export function isWhitelisted(ip: string, whitelistText: string): { matched: boolean; matchedRule: string | null } {
  // Mirror ai_firewall.py: unknown format -> fail CLOSED (never block)
  if (!isValidIPv4(ip)) {
    return { matched: true, matchedRule: 'invalid-format-fail-closed' };
  }
  const ipInt = ipv4ToInt(ip);
  const entries = parseWhitelistLines(whitelistText);
  for (const entry of entries) {
    if (!entry.valid) continue;
    const parsed = parseCIDR(entry.cidr);
    if (!parsed) continue;
    if (((ipInt & parsed.mask) >>> 0) === parsed.network) {
      return { matched: true, matchedRule: entry.cidr };
    }
  }
  return { matched: false, matchedRule: null };
}

export function computeFlowVector(f: RawFlowStats, clipMax = 1e9): number[] {
  const dur = Math.max(f.t1 - f.t0, 1e-6);
  const n = Math.max(f.n, 1);
  const mean = f.s / n;
  const variance = Math.max(f.ss / n - mean * mean, 0.0);
  const std = Math.sqrt(variance);
  const raw = [
    dur,
    f.pkts,
    f.bytes,
    f.bytes / dur,
    f.pkts / dur,
    f.syn,
    f.rst,
    f.psh,
    f.ack,
    mean,
    std,
  ];
  return raw.map((v) => {
    if (!Number.isFinite(v)) return 0.0;
    return Math.min(Math.max(v, 0.0), clipMax);
  });
}

/**
 * Simulates the CIC-IDS2017 Random Forest predict_proba(:, 1) decision boundary
 * on the exact 11-feature vector extracted by ai_firewall.py.
 */
export function scoreFlowVector(vec: number[]): { probability: number; classification: string } {
  const [dur, pkts, , bps, pps, syn, rst, psh, ack, meanSize, sizeStd] = vec;

  // Heuristic decision-tree ensemble approximation of CIC-IDS2017 benign vs malicious flows
  let logit = -3.4;

  const synRatio = pkts > 0 ? syn / pkts : 0;
  const rstRatio = pkts > 0 ? rst / pkts : 0;
  const ackRatio = pkts > 0 ? ack / pkts : 0;

  // SYN flood / aggressive handshake storm
  if (synRatio > 0.7 && ackRatio < 0.15) logit += 5.2;
  else if (syn > 25 && pps > 5) logit += 3.1;

  // High packet rate volumetric flood (DoS Hulk / GoldenEye / DDoS)
  if (pps > 120) logit += 2.8;
  else if (pps > 40) logit += 1.4;

  if (bps > 250_000 && sizeStd < 40 && meanSize < 180) logit += 2.2;

  // Low-variance automated attack payloads
  if (pkts >= 20 && sizeStd < 5 && synRatio > 0.3) logit += 2.0;

  // Port probe / RST storm
  if (rstRatio > 0.45 && dur < 5) logit += 2.7;

  // Normal interactive TLS/SSH/HTTP sessions have balanced ACK + PSH + varied packet lengths
  if (ackRatio > 0.55 && psh > 1 && sizeStd > 60) logit -= 2.4;
  if (syn <= 2 && ack > 4 && pps < 25) logit -= 1.8;

  const prob = 1 / (1 + Math.exp(-logit));
  const clamped = Math.min(0.9994, Math.max(0.0012, prob));

  let classification = 'Benign Traffic';
  if (clamped >= 0.97) {
    if (synRatio > 0.65 && ackRatio < 0.2) classification = 'SYN Flood Pattern';
    else if (rstRatio > 0.4) classification = 'RST Probe / Rejection';
    else classification = 'Volumetric DoS Flow';
  } else if (clamped >= 0.65) {
    classification = 'Elevated Anomaly (Below Threshold)';
  }

  return { probability: clamped, classification };
}

export function formatTime(ms: number): string {
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export interface SelfTestCheckResult {
  id: string;
  name: string;
  passed: boolean;
  output: string;
}

export function runOfflineSelfTest(config: FirewallConfig, whitelistText: string, modelHashValid: boolean): SelfTestCheckResult[] {
  const results: SelfTestCheckResult[] = [];

  // 1. flow_vector assertion
  const sampleFlow: RawFlowStats = {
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
  };
  const vec = computeFlowVector(sampleFlow, config.feature_clip_max);
  const vecOk = vec.length === 11 && vec.every((x) => x >= 0 && Number.isFinite(x));
  results.push({
    id: 'flow_vector',
    name: '11-Feature Flow Vector Extraction',
    passed: vecOk,
    output: `len=${vec.length} -> [${vec.map((v) => Number(v.toFixed(2))).join(', ')}]`,
  });

  // 2. Whitelist loopback + primary IP check
  const loopback = isWhitelisted('127.0.0.1', whitelistText);
  const primary = isWhitelisted(HOST_PRIMARY_IP, whitelistText);
  results.push({
    id: 'whitelist',
    name: 'Whitelist Safety Rails (Loopback + Host IP)',
    passed: loopback.matched && primary.matched,
    output: `127.0.0.1 (${loopback.matchedRule ?? 'none'}) · ${HOST_PRIMARY_IP} (${primary.matchedRule ?? 'none'})`,
  });

  // 3. IP validation / command injection guard
  const validGood = isValidIPv4('192.168.1.5');
  const validInject = isValidIPv4('; rm -rf /');
  results.push({
    id: 'ip_validation',
    name: 'IPv4 Validation & Command Injection Guard',
    passed: validGood && !validInject,
    output: `valid_ip("192.168.1.5")=${validGood} · valid_ip("; rm -rf /")=${validInject}`,
  });

  // 4. Model SHA-256 integrity
  const modelOk = !config.require_model_hash || modelHashValid;
  results.push({
    id: 'model_hash',
    name: 'Model Integrity (SHA-256 Verification)',
    passed: modelOk,
    output: config.require_model_hash
      ? modelHashValid
        ? 'model.sha256 matches model.pkl (ML classifier active)'
        : 'MODEL HASH MISMATCH -> ML disabled (heuristic port-scan only)'
      : 'require_model_hash=false (hash check bypassed)',
  });

  return results;
}

function clampInt(val: unknown, fallback: number, min: number, max: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
  return Math.min(max, Math.max(min, Math.round(val)));
}

function clampFloat(val: unknown, fallback: number, min: number, max: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
  return Math.min(max, Math.max(min, val));
}

function sanitizeSafeText(val: unknown, fallback: string, pattern: RegExp, maxLen = 64): string {
  if (typeof val !== 'string') return fallback;
  const trimmed = val.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen || !pattern.test(trimmed)) return fallback;
  return trimmed;
}

export function sanitizeConfig(raw: unknown): FirewallConfig {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ...DEFAULT_CONFIG, scan: { ...DEFAULT_CONFIG.scan } };
  }
  const obj = raw as Record<string, unknown>;
  const rawScan =
    obj.scan && typeof obj.scan === 'object' && !Array.isArray(obj.scan)
      ? (obj.scan as Record<string, unknown>)
      : {};

  return {
    iface:
      typeof obj.iface === 'string' && /^[a-zA-Z0-9._-]{1,32}$/.test(obj.iface.trim())
        ? obj.iface.trim()
        : null,
    bpf: sanitizeSafeText(obj.bpf, DEFAULT_CONFIG.bpf, /^[a-zA-Z0-9 .:_/()-]+$/, 128),
    window_sec: clampInt(obj.window_sec, DEFAULT_CONFIG.window_sec, 1, 300),
    flow_idle_sec: clampInt(obj.flow_idle_sec, DEFAULT_CONFIG.flow_idle_sec, 10, 3600),
    min_packets: clampInt(obj.min_packets, DEFAULT_CONFIG.min_packets, 1, 1000),
    confidence: clampFloat(obj.confidence, DEFAULT_CONFIG.confidence, 0.5, 0.9999),
    block_seconds: clampInt(obj.block_seconds, DEFAULT_CONFIG.block_seconds, 10, 86400),
    max_blocks_per_min: clampInt(obj.max_blocks_per_min, DEFAULT_CONFIG.max_blocks_per_min, 1, 60),
    max_active_blocks: clampInt(obj.max_active_blocks, DEFAULT_CONFIG.max_active_blocks, 1, 1000),
    max_flows: clampInt(obj.max_flows, DEFAULT_CONFIG.max_flows, 100, 100000),
    max_scan_trackers: clampInt(obj.max_scan_trackers, DEFAULT_CONFIG.max_scan_trackers, 100, 100000),
    max_log_mb: clampInt(obj.max_log_mb, DEFAULT_CONFIG.max_log_mb, 1, 100),
    alert_cooldown_sec: clampInt(obj.alert_cooldown_sec, DEFAULT_CONFIG.alert_cooldown_sec, 1, 3600),
    feature_clip_max: clampFloat(obj.feature_clip_max, DEFAULT_CONFIG.feature_clip_max, 1e3, 1e12),
    require_model_hash:
      typeof obj.require_model_hash === 'boolean'
        ? obj.require_model_hash
        : DEFAULT_CONFIG.require_model_hash,
    log_file: sanitizeSafeText(obj.log_file, DEFAULT_CONFIG.log_file, /^[a-zA-Z0-9._-]+$/),
    model_path: sanitizeSafeText(obj.model_path, DEFAULT_CONFIG.model_path, /^[a-zA-Z0-9._-]+$/),
    model_hash_path: sanitizeSafeText(
      obj.model_hash_path,
      DEFAULT_CONFIG.model_hash_path,
      /^[a-zA-Z0-9._-]+$/
    ),
    whitelist_file: sanitizeSafeText(
      obj.whitelist_file,
      DEFAULT_CONFIG.whitelist_file,
      /^[a-zA-Z0-9._-]+$/
    ),
    scan: {
      syn: clampInt(rawScan.syn, DEFAULT_CONFIG.scan.syn, 5, 10000),
      ports: clampInt(rawScan.ports, DEFAULT_CONFIG.scan.ports, 2, 65535),
      window: clampInt(rawScan.window, DEFAULT_CONFIG.scan.window, 5, 3600),
    },
  };
}
