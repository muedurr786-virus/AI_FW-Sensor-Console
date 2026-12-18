import 'dotenv/config';
import crypto from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const SESSION_TTL_MS = 4 * 60 * 60 * 1000; // 4 hours
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const RATE_LIMIT_MAX_ATTEMPTS = 10;
const MAX_TRACKED_IPS = 5000;
const MAX_REVOKED_TOKENS = 10000;
const MAX_OPERATORS = 100;
const MAX_IP_HIT_STATS = 2000;
const MAX_RECENT_HITS = 250;

// Runtime signing key & per-boot scrypt salt for env-managed admin credentials
const SESSION_SECRET = crypto.randomBytes(32);
const ENV_HASH_SALT = crypto.randomBytes(16).toString('hex');

type AccountRole = 'admin' | 'operator';

interface ClaimedAdmin {
  id: string;
  salt: string;
  passwordHash: Buffer;
}

interface OperatorRecord {
  id: string;
  salt: string;
  passwordHash: Buffer;
  role: 'operator';
  note: string;
  createdBy: string;
  createdAt: number;
  active: boolean;
}

interface SessionPayload {
  sub: string;
  role: AccountRole;
  jti: string;
  iat: number;
  exp: number;
}

interface AuthenticatedRequest extends Request {
  operatorId?: string;
  operatorRole?: AccountRole;
  tokenJti?: string;
  tokenExp?: number;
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

let claimedAdmin: ClaimedAdmin | null = null;
let cachedEnvDigest: { id: string; sourcePasswordHash: Buffer; scryptHash: Buffer } | null = null;

const operators = new Map<string, OperatorRecord>();
const revokedTokens = new Map<string, number>();
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

const ipHitStats = new Map<string, IpHitStat>();
const recentHits: RecentHitEvent[] = [];
const blockedServerIps = new Map<string, { ip: string; reason: string; blockedBy: string; blockedAt: number }>();
let totalServerRequests = 0;

function getEnvAdminCredentials(): { id: string; scryptHash: Buffer } | null {
  const id = process.env.OPERATOR_ID?.trim() ?? '';
  const password = process.env.OPERATOR_PASSWORD ?? '';
  if (id.length === 0 || password.length === 0) {
    cachedEnvDigest = null;
    return null;
  }

  const pwSha = crypto.createHash('sha256').update(password, 'utf8').digest();
  if (
    !cachedEnvDigest ||
    cachedEnvDigest.id !== id ||
    !crypto.timingSafeEqual(cachedEnvDigest.sourcePasswordHash, pwSha)
  ) {
    cachedEnvDigest = {
      id,
      sourcePasswordHash: pwSha,
      scryptHash: crypto.scryptSync(password, ENV_HASH_SALT, 64),
    };
  }

  return { id: cachedEnvDigest.id, scryptHash: cachedEnvDigest.scryptHash };
}

function getActiveAdminId(): string | null {
  const envAdmin = getEnvAdminCredentials();
  if (envAdmin) return envAdmin.id;
  if (claimedAdmin) return claimedAdmin.id;
  return null;
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function sanitizeText(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  return val.replace(/[\r\n\t\x00-\x1f\x7f]/g, ' ').trim().slice(0, maxLen);
}

function normalizeIp(raw: string | undefined): string {
  if (!raw) return 'unknown';
  let ip = raw.split(',')[0].trim();
  if (ip.startsWith('::ffff:')) {
    ip = ip.slice(7);
  }
  if (ip === '::1') {
    ip = '127.0.0.1';
  }
  return sanitizeText(ip, 64) || 'unknown';
}

function getClientIp(req: Request): string {
  return normalizeIp(req.ip || req.socket.remoteAddress);
}

function isLoopbackIp(ip: string): boolean {
  return ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.');
}

function isValidIpAddress(ip: string): boolean {
  return net.isIP(ip) !== 0;
}

function pruneRevokedTokens(now: number): void {
  for (const [jti, exp] of revokedTokens.entries()) {
    if (exp <= now) revokedTokens.delete(jti);
  }
  while (revokedTokens.size > MAX_REVOKED_TOKENS) {
    const oldest = revokedTokens.keys().next().value;
    if (!oldest) break;
    revokedTokens.delete(oldest);
  }
}

function issueToken(operatorId: string, role: AccountRole): { token: string; expiresAt: number } {
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  const payload: SessionPayload = {
    sub: operatorId,
    role,
    jti: crypto.randomBytes(16).toString('hex'),
    iat: now,
    exp: expiresAt,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sigB64 = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return { token: `${payloadB64}.${sigB64}`, expiresAt };
}

function verifyToken(token: string): SessionPayload | null {
  if (token.length > 1024) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  if (!payloadB64 || !sigB64) return null;

  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payloadB64)
    .digest('base64url');

  const sigBuf = Buffer.from(sigB64, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const decoded = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as SessionPayload;
    if (
      typeof decoded.sub !== 'string' ||
      (decoded.role !== 'admin' && decoded.role !== 'operator') ||
      typeof decoded.jti !== 'string' ||
      typeof decoded.exp !== 'number'
    ) {
      return null;
    }
    const now = Date.now();
    if (decoded.exp <= now) return null;

    pruneRevokedTokens(now);
    if (revokedTokens.has(decoded.jti)) return null;

    // Immediately revoke access if an operator account was disabled or deleted
    if (decoded.role === 'operator') {
      const op = operators.get(decoded.sub);
      if (!op || !op.active) return null;
    }

    return decoded;
  } catch {
    return null;
  }
}

function checkRateLimit(ip: string): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    return { allowed: true, retryAfterSec: 0 };
  }
  if (entry.count >= RATE_LIMIT_MAX_ATTEMPTS) {
    return { allowed: false, retryAfterSec: Math.ceil((entry.resetAt - now) / 1000) };
  }
  return { allowed: true, retryAfterSec: 0 };
}

function recordFailedAttempt(ip: string): void {
  const now = Date.now();
  if (loginAttempts.size >= MAX_TRACKED_IPS) {
    for (const [key, val] of loginAttempts.entries()) {
      if (val.resetAt <= now) loginAttempts.delete(key);
    }
    while (loginAttempts.size >= MAX_TRACKED_IPS) {
      const oldest = loginAttempts.keys().next().value;
      if (!oldest) break;
      loginAttempts.delete(oldest);
    }
  }

  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    loginAttempts.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function clearRateLimit(ip: string): void {
  loginAttempts.delete(ip);
}

function shouldTrackPath(reqPath: string): boolean {
  if (
    reqPath.startsWith('/@vite') ||
    reqPath.startsWith('/@react-refresh') ||
    reqPath.startsWith('/@id/') ||
    reqPath.startsWith('/src/') ||
    reqPath.startsWith('/node_modules/')
  ) {
    return false;
  }
  return true;
}

function recordServerHit(
  ip: string,
  method: string,
  reqPath: string,
  status: number,
  userAgent: string,
  operatorId: string | null,
  blocked: boolean
): void {
  const now = Date.now();
  totalServerRequests += 1;

  if (ipHitStats.size >= MAX_IP_HIT_STATS && !ipHitStats.has(ip)) {
    const oldestKey = ipHitStats.keys().next().value;
    if (oldestKey) ipHitStats.delete(oldestKey);
  }

  const existing = ipHitStats.get(ip);
  const isAuthFail = (reqPath === '/api/auth/login' || reqPath === '/api/auth/setup') && status === 401;
  const isRateLimit = status === 429;

  if (existing) {
    existing.totalHits += 1;
    if (isAuthFail) existing.authFailures += 1;
    if (isRateLimit) existing.rateLimitedCount += 1;
    if (blocked) existing.blockedHits += 1;
    existing.lastMethod = method;
    existing.lastPath = reqPath;
    existing.lastStatus = status;
    existing.lastUserAgent = userAgent;
    existing.lastSeenAt = now;
  } else {
    ipHitStats.set(ip, {
      ip,
      totalHits: 1,
      authFailures: isAuthFail ? 1 : 0,
      rateLimitedCount: isRateLimit ? 1 : 0,
      blockedHits: blocked ? 1 : 0,
      lastMethod: method,
      lastPath: reqPath,
      lastStatus: status,
      lastUserAgent: userAgent,
      firstSeenAt: now,
      lastSeenAt: now,
    });
  }

  recentHits.unshift({
    id: `hit-${now}-${crypto.randomBytes(3).toString('hex')}`,
    timestamp: now,
    ip,
    method,
    path: reqPath,
    status,
    userAgent,
    operatorId,
  });
  if (recentHits.length > MAX_RECENT_HITS) {
    recentHits.length = MAX_RECENT_HITS;
  }
}

function requireJsonBody(req: Request, res: Response, next: NextFunction): void {
  if (!req.is('application/json')) {
    res.status(415).json({ error: 'Content-Type must be application/json.' });
    return;
  }
  next();
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const payload = verifyToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Session expired or invalid.' });
    return;
  }
  req.operatorId = payload.sub;
  req.operatorRole = payload.role;
  req.tokenJti = payload.jti;
  req.tokenExp = payload.exp;
  next();
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (req.operatorRole !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  next();
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  // Security headers compatible with iframe preview
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    next();
  });

  // Server-level IP hit tracker & blocklist enforcement
  app.use((req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const clientIp = getClientIp(req);
    const reqPath = sanitizeText(req.path || '/', 120) || '/';
    const method = sanitizeText(req.method || 'GET', 12) || 'GET';
    const userAgent = sanitizeText(req.headers['user-agent'], 120) || 'unknown';

    if (!isLoopbackIp(clientIp) && blockedServerIps.has(clientIp)) {
      recordServerHit(clientIp, method, reqPath, 403, userAgent, null, true);
      res.status(403).json({ error: 'Access blocked by administrator.' });
      return;
    }

    if (shouldTrackPath(reqPath)) {
      res.on('finish', () => {
        recordServerHit(
          clientIp,
          method,
          reqPath,
          res.statusCode,
          userAgent,
          req.operatorId ?? null,
          false
        );
      });
    }

    next();
  });

  // Strict no-store cache control on all API endpoints
  app.use('/api', (_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    next();
  });

  app.use(express.json({ limit: '16kb', strict: true }));

  // Auth configuration status (never exposes credentials)
  app.get('/api/auth/status', (_req: Request, res: Response) => {
    const envAdmin = getEnvAdminCredentials();
    res.json({
      configured: envAdmin !== null || claimedAdmin !== null,
      envManaged: envAdmin !== null,
    });
  });

  // One-time first-run ADMIN claim (rate-limited, locked once claimed or env-configured)
  app.post('/api/auth/setup', requireJsonBody, (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const limit = checkRateLimit(ip);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSec));
      res.status(429).json({
        error: `Too many attempts. Try again in ${limit.retryAfterSec}s.`,
      });
      return;
    }

    if (getEnvAdminCredentials() !== null || claimedAdmin !== null) {
      recordFailedAttempt(ip);
      res.status(409).json({ error: 'Admin access is already configured.' });
      return;
    }

    const rawId = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!/^[a-zA-Z0-9._@-]{3,64}$/.test(rawId)) {
      recordFailedAttempt(ip);
      res.status(400).json({
        error: 'Admin ID must be 3 to 64 characters (letters, numbers, ., _, @, -).',
      });
      return;
    }
    if (rawPassword.length < 8 || rawPassword.length > 128) {
      recordFailedAttempt(ip);
      res.status(400).json({
        error: 'Password must be between 8 and 128 characters.',
      });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = crypto.scryptSync(rawPassword, salt, 64);
    claimedAdmin = { id: rawId, salt, passwordHash };

    clearRateLimit(ip);
    const { token, expiresAt } = issueToken(rawId, 'admin');
    res.status(201).json({ token, operatorId: rawId, role: 'admin', expiresAt });
  });

  // ID + Password login (supports Admin and Admin-created Operator IDs)
  app.post('/api/auth/login', requireJsonBody, (req: Request, res: Response) => {
    const ip = getClientIp(req);
    const limit = checkRateLimit(ip);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSec));
      res.status(429).json({
        error: `Too many failed attempts. Try again in ${limit.retryAfterSec}s.`,
      });
      return;
    }

    const envAdmin = getEnvAdminCredentials();
    if (!envAdmin && !claimedAdmin) {
      res.status(409).json({ error: 'No admin credentials configured yet.' });
      return;
    }

    const rawId = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

    if (
      rawId.length === 0 ||
      rawId.length > 128 ||
      rawPassword.length === 0 ||
      rawPassword.length > 128
    ) {
      recordFailedAttempt(ip);
      res.status(401).json({ error: 'Invalid ID or password.' });
      return;
    }

    let valid = false;
    let verifiedId = '';
    let verifiedRole: AccountRole = 'operator';

    // 1. Check Admin credentials first
    if (envAdmin && constantTimeStringEqual(rawId, envAdmin.id)) {
      const candidateHash = crypto.scryptSync(rawPassword, ENV_HASH_SALT, 64);
      if (crypto.timingSafeEqual(candidateHash, envAdmin.scryptHash)) {
        valid = true;
        verifiedId = envAdmin.id;
        verifiedRole = 'admin';
      }
    } else if (claimedAdmin && constantTimeStringEqual(rawId, claimedAdmin.id)) {
      const candidateHash = crypto.scryptSync(rawPassword, claimedAdmin.salt, 64);
      if (crypto.timingSafeEqual(candidateHash, claimedAdmin.passwordHash)) {
        valid = true;
        verifiedId = claimedAdmin.id;
        verifiedRole = 'admin';
      }
    } else {
      // 2. Check Admin-created Operator credentials
      const op = operators.get(rawId);
      if (op && op.active) {
        const candidateHash = crypto.scryptSync(rawPassword, op.salt, 64);
        if (crypto.timingSafeEqual(candidateHash, op.passwordHash)) {
          valid = true;
          verifiedId = op.id;
          verifiedRole = 'operator';
        }
      }
    }

    if (!valid) {
      recordFailedAttempt(ip);
      res.status(401).json({ error: 'Invalid ID or password.' });
      return;
    }

    clearRateLimit(ip);
    const { token, expiresAt } = issueToken(verifiedId, verifiedRole);
    res.json({ token, operatorId: verifiedId, role: verifiedRole, expiresAt });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({
      authenticated: true,
      operatorId: req.operatorId,
      role: req.operatorRole,
      expiresAt: req.tokenExp,
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    if (req.tokenJti && req.tokenExp) {
      pruneRevokedTokens(Date.now());
      revokedTokens.set(req.tokenJti, req.tokenExp);
    }
    res.json({ ok: true });
  });

  // ---------------- Admin-Only: Operator ID Management ----------------
  app.get(
    '/api/admin/operators',
    requireAuth,
    requireAdmin,
    (_req: AuthenticatedRequest, res: Response) => {
      const list = Array.from(operators.values())
        .sort((a, b) => b.createdAt - a.createdAt)
        .map((op) => ({
          id: op.id,
          role: op.role,
          note: op.note,
          createdBy: op.createdBy,
          createdAt: op.createdAt,
          active: op.active,
        }));
      res.json({ operators: list });
    }
  );

  app.post(
    '/api/admin/operators',
    requireAuth,
    requireAdmin,
    requireJsonBody,
    (req: AuthenticatedRequest, res: Response) => {
      if (operators.size >= MAX_OPERATORS) {
        res.status(400).json({ error: `Operator cap (${MAX_OPERATORS}) reached.` });
        return;
      }

      const rawId = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
      const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';
      const note = sanitizeText(req.body?.note, 80);

      if (!/^[a-zA-Z0-9._@-]{3,64}$/.test(rawId)) {
        res.status(400).json({
          error: 'Operator ID must be 3 to 64 characters (letters, numbers, ., _, @, -).',
        });
        return;
      }
      if (rawPassword.length < 8 || rawPassword.length > 128) {
        res.status(400).json({
          error: 'Password must be between 8 and 128 characters.',
        });
        return;
      }

      const adminId = getActiveAdminId();
      if ((adminId && constantTimeStringEqual(rawId, adminId)) || operators.has(rawId)) {
        res.status(409).json({ error: 'This ID already exists.' });
        return;
      }

      const salt = crypto.randomBytes(16).toString('hex');
      const passwordHash = crypto.scryptSync(rawPassword, salt, 64);
      const record: OperatorRecord = {
        id: rawId,
        salt,
        passwordHash,
        role: 'operator',
        note,
        createdBy: req.operatorId ?? 'admin',
        createdAt: Date.now(),
        active: true,
      };
      operators.set(rawId, record);

      res.status(201).json({
        operator: {
          id: record.id,
          role: record.role,
          note: record.note,
          createdBy: record.createdBy,
          createdAt: record.createdAt,
          active: record.active,
        },
      });
    }
  );

  app.patch(
    '/api/admin/operators/:id',
    requireAuth,
    requireAdmin,
    requireJsonBody,
    (req: AuthenticatedRequest, res: Response) => {
      const targetId = sanitizeText(req.params.id, 64);
      const op = operators.get(targetId);
      if (!op) {
        res.status(404).json({ error: 'Operator not found.' });
        return;
      }
      if (typeof req.body?.active !== 'boolean') {
        res.status(400).json({ error: 'active boolean is required.' });
        return;
      }
      op.active = req.body.active;
      res.json({
        operator: {
          id: op.id,
          role: op.role,
          note: op.note,
          createdBy: op.createdBy,
          createdAt: op.createdAt,
          active: op.active,
        },
      });
    }
  );

  app.delete(
    '/api/admin/operators/:id',
    requireAuth,
    requireAdmin,
    (req: AuthenticatedRequest, res: Response) => {
      const targetId = sanitizeText(req.params.id, 64);
      if (!operators.delete(targetId)) {
        res.status(404).json({ error: 'Operator not found.' });
        return;
      }
      res.json({ ok: true });
    }
  );

  // ---------------- Admin-Only: Server IP Hit Tracker & Blocklist ----------------
  app.get(
    '/api/admin/hits',
    requireAuth,
    requireAdmin,
    (req: AuthenticatedRequest, res: Response) => {
      const currentAdminIp = getClientIp(req);
      const statsList = Array.from(ipHitStats.values()).sort((a, b) => b.lastSeenAt - a.lastSeenAt);
      const authFailures = statsList.reduce((acc, item) => acc + item.authFailures, 0);

      res.json({
        currentAdminIp,
        summary: {
          totalRequests: totalServerRequests,
          uniqueIps: ipHitStats.size,
          authFailures,
          blockedIpsCount: blockedServerIps.size,
        },
        ipStats: statsList,
        recentHits,
        blockedIps: Array.from(blockedServerIps.values()),
      });
    }
  );

  app.post(
    '/api/admin/hits/block',
    requireAuth,
    requireAdmin,
    requireJsonBody,
    (req: AuthenticatedRequest, res: Response) => {
      const ip = normalizeIp(typeof req.body?.ip === 'string' ? req.body.ip : '');
      const reason = sanitizeText(req.body?.reason, 80) || 'Blocked by admin';
      const callerIp = getClientIp(req);

      if (!isValidIpAddress(ip)) {
        res.status(400).json({ error: 'Invalid IPv4/IPv6 address.' });
        return;
      }
      if (isLoopbackIp(ip) || ip === callerIp) {
        res.status(400).json({ error: 'Cannot block loopback or your own active IP.' });
        return;
      }

      blockedServerIps.set(ip, {
        ip,
        reason,
        blockedBy: req.operatorId ?? 'admin',
        blockedAt: Date.now(),
      });
      res.status(201).json({ ok: true, ip });
    }
  );

  app.delete(
    '/api/admin/hits/block/:ip',
    requireAuth,
    requireAdmin,
    (req: AuthenticatedRequest, res: Response) => {
      const ip = normalizeIp(req.params.ip);
      blockedServerIps.delete(ip);
      res.json({ ok: true });
    }
  );

  app.delete(
    '/api/admin/hits',
    requireAuth,
    requireAdmin,
    (_req: AuthenticatedRequest, res: Response) => {
      ipHitStats.clear();
      recentHits.length = 0;
      totalServerRequests = 0;
      res.json({ ok: true });
    }
  );

  // Never fall through /api/* to SPA HTML
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[AI_FW Console] listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
