import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { NextFunction, Request, Response } from 'express';
import type { TlsCertificateSummary } from '../../src/types/phishnet.ts';
import { parseAndValidateUrl, type SafeParsedUrl } from '../../src/utils/urlParser.ts';

export { parseAndValidateUrl, type SafeParsedUrl };

export function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }

  if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase();
    if (normalized === '::1' || normalized === '::') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA
    if (normalized.startsWith('fe80')) return true; // link-local
    if (normalized.startsWith('::ffff:')) {
      const v4Part = normalized.replace('::ffff:', '');
      return isPrivateOrReservedIp(v4Part);
    }
    return false;
  }

  return true;
}

// Bounded TLS metadata cache + in-flight deduplication + concurrency cap prevent socket exhaustion under load
const TLS_CACHE_TTL_MS = 10 * 60_000;
const TLS_CACHE_MAX_SIZE = 2_000;
const MAX_CONCURRENT_TLS_PROBES = 24;

const tlsCache = new Map<string, { summary: TlsCertificateSummary; expiresAt: number }>();
const tlsInFlight = new Map<string, Promise<TlsCertificateSummary>>();
let activeTlsProbes = 0;

function getCachedTls(key: string): TlsCertificateSummary | null {
  const entry = tlsCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    tlsCache.delete(key);
    return null;
  }
  // Refresh LRU position
  tlsCache.delete(key);
  tlsCache.set(key, entry);
  return entry.summary;
}

function setCachedTls(key: string, summary: TlsCertificateSummary): void {
  if (tlsCache.has(key)) {
    tlsCache.delete(key);
  } else if (tlsCache.size >= TLS_CACHE_MAX_SIZE) {
    const oldest = tlsCache.keys().next().value;
    if (oldest) tlsCache.delete(oldest);
  }
  tlsCache.set(key, { summary, expiresAt: Date.now() + TLS_CACHE_TTL_MS });
}

async function performTlsProbe(hostname: string): Promise<TlsCertificateSummary> {
  try {
    let lookupTimer: NodeJS.Timeout | undefined;
    const resolved = await Promise.race([
      dns.lookup(hostname, { all: true }),
      new Promise<never>((_, reject) => {
        lookupTimer = setTimeout(() => reject(new Error('DNS timeout')), 1500);
        if (typeof lookupTimer.unref === 'function') lookupTimer.unref();
      }),
    ]).finally(() => {
      if (lookupTimer) clearTimeout(lookupTimer);
    });

    for (const addr of resolved) {
      if (isPrivateOrReservedIp(addr.address)) {
        return {
          checked: false,
          httpsEnabled: true,
          valid: null,
          issuer: null,
          subject: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          note: 'Resolved IP belongs to a private or reserved network range; inspection halted.',
        };
      }
    }

    const firstIp = resolved[0]?.address;
    if (!firstIp) {
      return {
        checked: true,
        httpsEnabled: true,
        valid: false,
        issuer: null,
        subject: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        note: 'Domain did not resolve to any public IP address.',
      };
    }

    return await new Promise<TlsCertificateSummary>((resolve) => {
      let settled = false;
      const done = (result: TlsCertificateSummary) => {
        if (settled) return;
        settled = true;
        resolve(result);
      };

      const socket = tls.connect(
        {
          host: firstIp,
          port: 443,
          servername: hostname,
          rejectUnauthorized: false,
          timeout: 2200,
        },
        () => {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          socket.destroy();

          if (!cert || !cert.subject) {
            done({
              checked: true,
              httpsEnabled: true,
              valid: false,
              issuer: null,
              subject: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              note: 'Server did not present a readable TLS certificate.',
            });
            return;
          }

          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validToDate
            ? Math.round((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24))
            : null;

          const issuerName =
            typeof cert.issuer?.O === 'string'
              ? cert.issuer.O
              : typeof cert.issuer?.CN === 'string'
                ? cert.issuer.CN
                : 'Unknown CA';

          const subjectName =
            typeof cert.subject?.CN === 'string' ? cert.subject.CN : hostname;

          done({
            checked: true,
            httpsEnabled: true,
            valid: authorized && (daysRemaining === null || daysRemaining > 0),
            issuer: issuerName,
            subject: subjectName,
            validFrom: cert.valid_from || null,
            validTo: cert.valid_to || null,
            daysRemaining,
            note: authorized
              ? 'Read-only TLS handshake verified a trusted certificate chain.'
              : 'TLS certificate chain could not be verified against trusted root authorities.',
          });
        }
      );

      socket.setTimeout(2200, () => {
        socket.destroy();
        done({
          checked: true,
          httpsEnabled: true,
          valid: null,
          issuer: null,
          subject: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          note: 'Read-only TLS metadata check timed out; assessment relies on structural & domain heuristics.',
        });
      });

      socket.on('error', () => {
        socket.destroy();
        done({
          checked: true,
          httpsEnabled: true,
          valid: null,
          issuer: null,
          subject: null,
          validFrom: null,
          validTo: null,
          daysRemaining: null,
          note: 'Host unreachable over TLS port 443; assessment relies on domain & lexical features.',
        });
      });
    });
  } catch {
    return {
      checked: true,
      httpsEnabled: true,
      valid: null,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      note: 'DNS/TLS metadata unavailable in current network scope; structural & lexical features evaluated.',
    };
  }
}

export async function inspectTlsMetadataSafely(hostname: string, httpsEnabled: boolean): Promise<TlsCertificateSummary> {
  if (!httpsEnabled) {
    return {
      checked: false,
      httpsEnabled: false,
      valid: false,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      note: 'URL uses unencrypted HTTP rather than HTTPS; no TLS certificate is negotiated.',
    };
  }

  const normalizedHost = hostname.trim().toLowerCase();

  // Block internal hostnames before DNS lookup (SSRF guard)
  if (
    normalizedHost === 'localhost' ||
    normalizedHost.endsWith('.local') ||
    normalizedHost.endsWith('.internal') ||
    normalizedHost.endsWith('.localhost')
  ) {
    return {
      checked: false,
      httpsEnabled: true,
      valid: null,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      note: 'Internal or loopback hostnames are excluded from live network checks for security.',
    };
  }

  if (net.isIP(normalizedHost) && isPrivateOrReservedIp(normalizedHost)) {
    return {
      checked: false,
      httpsEnabled: true,
      valid: null,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      note: 'Private or reserved IP ranges are blocked from outbound inspection.',
    };
  }

  const cached = getCachedTls(normalizedHost);
  if (cached) return cached;

  const existingPromise = tlsInFlight.get(normalizedHost);
  if (existingPromise) return existingPromise;

  if (activeTlsProbes >= MAX_CONCURRENT_TLS_PROBES) {
    return {
      checked: false,
      httpsEnabled: true,
      valid: null,
      issuer: null,
      subject: null,
      validFrom: null,
      validTo: null,
      daysRemaining: null,
      note: 'Live TLS check skipped under peak concurrency; assessment relies on structural & domain heuristics.',
    };
  }

  activeTlsProbes++;
  const promise = performTlsProbe(normalizedHost)
    .then((summary) => {
      setCachedTls(normalizedHost, summary);
      return summary;
    })
    .finally(() => {
      activeTlsProbes--;
      tlsInFlight.delete(normalizedHost);
    });

  tlsInFlight.set(normalizedHost, promise);
  return promise;
}

// O(1) fixed-window rate limiter with zero per-request array allocation
interface RateWindowBucket {
  count: number;
  resetAt: number;
}

const rateBuckets = new Map<string, RateWindowBucket>();
const MAX_RATE_BUCKETS = 25_000;

const sweepInterval = setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of rateBuckets) {
    if (bucket.resetAt <= now) {
      rateBuckets.delete(key);
    }
  }
}, 60_000);
if (typeof sweepInterval.unref === 'function') {
  sweepInterval.unref();
}

export function createRateLimiter(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${req.ip || 'unknown'}:${req.path}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);

    if (!bucket || bucket.resetAt <= now) {
      if (!bucket && rateBuckets.size >= MAX_RATE_BUCKETS) {
        const oldestKey = rateBuckets.keys().next().value;
        if (oldestKey) rateBuckets.delete(oldestKey);
      }
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }

    if (bucket.count >= maxRequests) {
      res.status(429).json({
        error: 'Server traffic peak reached; switching request cleanly.',
      });
      return;
    }

    bucket.count++;
    next();
  };
}
