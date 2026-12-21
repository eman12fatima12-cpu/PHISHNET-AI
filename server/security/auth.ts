import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { db } from '../db.ts';
import type { UserProfile } from '../../src/types/phishnet.ts';

const EPHEMERAL_FALLBACK_SECRET = crypto.randomBytes(32).toString('hex');

function getSigningSecret(): string {
  const envSecret = process.env.SESSION_SECRET?.trim();
  return envSecret && envSecret.length >= 16 ? envSecret : EPHEMERAL_FALLBACK_SECRET;
}

function scryptAsync(password: string, salt: string, keylen: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, keylen, (err, derivedKey) => {
      if (err) reject(err);
      else resolve(derivedKey);
    });
  });
}

// Non-blocking password hashing on libuv worker threads prevents auth spikes from freezing the event loop
export async function hashPasswordAsync(password: string): Promise<{ hash: string; salt: string }> {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = await scryptAsync(password, salt, 64);
  return { hash: derived.toString('hex'), salt };
}

export async function verifyPasswordAsync(password: string, storedHash: string, salt: string): Promise<boolean> {
  const derived = await scryptAsync(password, salt, 64);
  const storedBuf = Buffer.from(storedHash, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

export function hashPassword(password: string): { hash: string; salt: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash: derived, salt };
}

export function verifyPassword(password: string, storedHash: string, salt: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(storedHash, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

interface TokenPayload {
  uid: number;
  email: string;
  exp: number;
}

export function createAuthToken(userId: number, email: string): string {
  const payload: TokenPayload = {
    uid: userId,
    email,
    exp: Date.now() + 1000 * 60 * 60 * 24 * 7, // 7 days
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = crypto
    .createHmac('sha256', getSigningSecret())
    .update(encodedPayload)
    .digest('base64url');
  return `${encodedPayload}.${signature}`;
}

export function verifyAuthToken(token: string): TokenPayload | null {
  const dotIndex = token.indexOf('.');
  if (dotIndex <= 0 || token.indexOf('.', dotIndex + 1) !== -1) return null;
  const encodedPayload = token.slice(0, dotIndex);
  const signature = token.slice(dotIndex + 1);
  if (!encodedPayload || !signature) return null;

  const expectedSig = crypto
    .createHmac('sha256', getSigningSecret())
    .update(encodedPayload)
    .digest('base64url');

  const sigBuf = Buffer.from(signature, 'utf8');
  const expBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const decoded = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8')) as TokenPayload;
    if (!decoded || typeof decoded.uid !== 'number' || typeof decoded.exp !== 'number') {
      return null;
    }
    if (decoded.exp < Date.now()) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

// Bounded TTL LRU cache for user profiles avoids hitting SQLite on every authenticated API request
const USER_CACHE_TTL_MS = 60_000;
const USER_CACHE_MAX_SIZE = 25_000;
const userProfileCache = new Map<number, { user: UserProfile; expiresAt: number }>();

let getUserByIdStmt: ReturnType<typeof db.prepare> | null = null;

export function setCachedUserProfile(user: UserProfile): void {
  if (userProfileCache.has(user.id)) {
    userProfileCache.delete(user.id);
  } else if (userProfileCache.size >= USER_CACHE_MAX_SIZE) {
    const oldestKey = userProfileCache.keys().next().value;
    if (oldestKey !== undefined) userProfileCache.delete(oldestKey);
  }
  userProfileCache.set(user.id, { user, expiresAt: Date.now() + USER_CACHE_TTL_MS });
}

export function invalidateCachedUserProfile(userId: number): void {
  userProfileCache.delete(userId);
}

export function getCachedUserById(userId: number): UserProfile | null {
  const now = Date.now();
  const cached = userProfileCache.get(userId);
  if (cached && cached.expiresAt > now) {
    // Refresh LRU order
    userProfileCache.delete(userId);
    userProfileCache.set(userId, cached);
    return cached.user;
  }
  if (cached) {
    userProfileCache.delete(userId);
  }

  if (!getUserByIdStmt) {
    getUserByIdStmt = db.prepare(
      'SELECT id, email, full_name, role, organization, created_at FROM users WHERE id = ?'
    );
  }

  const row = getUserByIdStmt.get(userId) as
    | {
        id: number;
        email: string;
        full_name: string;
        role: string;
        organization: string;
        created_at: string;
      }
    | undefined;

  if (!row) return null;

  const user: UserProfile = {
    id: row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    organization: row.organization,
    createdAt: row.created_at,
  };
  setCachedUserProfile(user);
  return user;
}

export const SESSION_COOKIE_NAME = 'phishnet_session';
const SESSION_MAX_AGE_SECONDS = 60 * 60 * 24 * 7; // 7 days

export function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const eqIndex = part.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = part.slice(0, eqIndex).trim();
    const rawVal = part.slice(eqIndex + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(rawVal);
    } catch {
      cookies[key] = rawVal;
    }
  }
  return cookies;
}

export function setSessionCookie(res: Response, token: string): void {
  const serialized = `${SESSION_COOKIE_NAME}=${encodeURIComponent(
    token
  )}; Path=/; Max-Age=${SESSION_MAX_AGE_SECONDS}; HttpOnly; Secure; SameSite=None; Partitioned`;
  res.append('Set-Cookie', serialized);
}

export function clearSessionCookie(res: Response): void {
  const serialized = `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned`;
  res.append('Set-Cookie', serialized);
}

export function extractAuthToken(req: Request): { token: string; source: 'bearer' | 'cookie' } | null {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    const token = header.slice('Bearer '.length).trim();
    if (token) return { token, source: 'bearer' };
  }

  const cookies = parseCookieHeader(req.headers.cookie);
  const cookieToken = cookies[SESSION_COOKIE_NAME];
  if (cookieToken) {
    return { token: cookieToken, source: 'cookie' };
  }

  return null;
}

export function verifyCsrfForCookieMutation(req: Request): boolean {
  const customHeader = req.headers['x-requested-with'];
  if (typeof customHeader === 'string' && customHeader === 'PHISHNET-AI') {
    return true;
  }

  const forwardedHost = req.headers['x-forwarded-host'];
  const rawHost = Array.isArray(forwardedHost) ? forwardedHost[0] : forwardedHost || req.headers.host;
  const expectedHost = rawHost ? rawHost.split(',')[0].trim().toLowerCase() : '';
  if (!expectedHost) return false;

  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin !== 'null') {
    try {
      return new URL(origin).host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }

  const referer = req.headers.referer;
  if (typeof referer === 'string') {
    try {
      return new URL(referer).host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }

  return false;
}

export interface AuthenticatedRequest extends Request {
  user?: UserProfile;
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const extracted = extractAuthToken(req);
  if (!extracted) {
    res.status(401).json({ error: 'Authentication required. Please sign in.' });
    return;
  }

  if (
    extracted.source === 'cookie' &&
    !['GET', 'HEAD', 'OPTIONS'].includes(req.method.toUpperCase()) &&
    !verifyCsrfForCookieMutation(req)
  ) {
    res.status(403).json({ error: 'Cross-site request validation failed.' });
    return;
  }

  const payload = verifyAuthToken(extracted.token);
  if (!payload) {
    res.status(401).json({ error: 'Invalid or expired session token.' });
    return;
  }

  const user = getCachedUserById(payload.uid);
  if (!user) {
    res.status(401).json({ error: 'User account not found.' });
    return;
  }

  req.user = user;
  next();
}
