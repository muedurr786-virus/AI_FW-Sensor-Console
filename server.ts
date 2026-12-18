import 'dotenv/config';
import crypto from 'node:crypto';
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

// Runtime signing key & per-boot scrypt salt for env-managed credentials
const SESSION_SECRET = crypto.randomBytes(32);
const ENV_HASH_SALT = crypto.randomBytes(16).toString('hex');

interface ClaimedOperator {
  id: string;
  salt: string;
  passwordHash: Buffer;
}

interface SessionPayload {
  sub: string;
  jti: string;
  iat: number;
  exp: number;
}

interface AuthenticatedRequest extends Request {
  operatorId?: string;
  tokenJti?: string;
  tokenExp?: number;
}

let claimedOperator: ClaimedOperator | null = null;
let cachedEnvDigest: { id: string; sourcePasswordHash: Buffer; scryptHash: Buffer } | null = null;
const revokedTokens = new Map<string, number>();
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function getEnvCredentials(): { id: string; scryptHash: Buffer } | null {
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

function constantTimeStringEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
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

function issueToken(operatorId: string): { token: string; expiresAt: number } {
  const now = Date.now();
  const expiresAt = now + SESSION_TTL_MS;
  const payload: SessionPayload = {
    sub: operatorId,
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
      typeof decoded.jti !== 'string' ||
      typeof decoded.exp !== 'number'
    ) {
      return null;
    }
    const now = Date.now();
    if (decoded.exp <= now) return null;

    pruneRevokedTokens(now);
    if (revokedTokens.has(decoded.jti)) return null;

    return decoded;
  } catch {
    return null;
  }
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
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
  req.tokenJti = payload.jti;
  req.tokenExp = payload.exp;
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

  // Strict no-store cache control on all API endpoints
  app.use('/api', (_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    next();
  });

  app.use(express.json({ limit: '16kb', strict: true }));

  // Auth configuration status (never exposes credentials)
  app.get('/api/auth/status', (_req: Request, res: Response) => {
    const envCreds = getEnvCredentials();
    res.json({
      configured: envCreds !== null || claimedOperator !== null,
      envManaged: envCreds !== null,
    });
  });

  // One-time first-run operator setup (rate-limited, locked once claimed or env-configured)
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

    if (getEnvCredentials() !== null || claimedOperator !== null) {
      recordFailedAttempt(ip);
      res.status(409).json({ error: 'Operator access is already configured.' });
      return;
    }

    const rawId = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
    const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!/^[a-zA-Z0-9._@-]{3,64}$/.test(rawId)) {
      recordFailedAttempt(ip);
      res.status(400).json({
        error: 'Operator ID must be 3 to 64 characters (letters, numbers, ., _, @, -).',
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
    claimedOperator = { id: rawId, salt, passwordHash };

    clearRateLimit(ip);
    const { token, expiresAt } = issueToken(rawId);
    res.status(201).json({ token, operatorId: rawId, expiresAt });
  });

  // ID + Password login (rate-limited, scrypt + constant-time verification)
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

    const envCreds = getEnvCredentials();
    if (!envCreds && !claimedOperator) {
      res.status(409).json({ error: 'No operator credentials configured yet.' });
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
      res.status(401).json({ error: 'Invalid operator ID or password.' });
      return;
    }

    let valid = false;
    let verifiedId = '';

    if (envCreds) {
      const idMatch = constantTimeStringEqual(rawId, envCreds.id);
      const candidateHash = crypto.scryptSync(rawPassword, ENV_HASH_SALT, 64);
      const pwMatch = crypto.timingSafeEqual(candidateHash, envCreds.scryptHash);
      valid = idMatch && pwMatch;
      verifiedId = envCreds.id;
    } else if (claimedOperator) {
      const idMatch = constantTimeStringEqual(rawId, claimedOperator.id);
      const candidateHash = crypto.scryptSync(rawPassword, claimedOperator.salt, 64);
      const pwMatch = crypto.timingSafeEqual(candidateHash, claimedOperator.passwordHash);
      valid = idMatch && pwMatch;
      verifiedId = claimedOperator.id;
    }

    if (!valid) {
      recordFailedAttempt(ip);
      res.status(401).json({ error: 'Invalid operator ID or password.' });
      return;
    }

    clearRateLimit(ip);
    const { token, expiresAt } = issueToken(verifiedId);
    res.json({ token, operatorId: verifiedId, expiresAt });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.json({
      authenticated: true,
      operatorId: req.operatorId,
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
