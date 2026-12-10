import dns from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import type { NextFunction, Request, Response } from 'express';
import type { TlsCertificateSummary } from '../../src/types/phishnet.ts';

export interface SafeParsedUrl {
  valid: boolean;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  error?: string;
}

export function parseAndValidateUrl(rawInput: string): SafeParsedUrl {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    return {
      valid: false,
      normalizedUrl: '',
      protocol: '',
      hostname: '',
      port: '',
      pathname: '',
      search: '',
      error: 'URL must be between 1 and 2048 characters.',
    };
  }

  // Reject dangerous schemes immediately
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('file:') || lower.startsWith('vbscript:')) {
    return {
      valid: false,
      normalizedUrl: '',
      protocol: '',
      hostname: '',
      port: '',
      pathname: '',
      search: '',
      error: 'Unsupported or unsafe URL scheme.',
    };
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        normalizedUrl: '',
        protocol: parsed.protocol,
        hostname: '',
        port: '',
        pathname: '',
        search: '',
        error: 'Only HTTP and HTTPS URLs are permitted for analysis.',
      };
    }

    if (!parsed.hostname) {
      return {
        valid: false,
        normalizedUrl: '',
        protocol: parsed.protocol,
        hostname: '',
        port: '',
        pathname: '',
        search: '',
        error: 'Hostname is missing from the provided URL.',
      };
    }

    return {
      valid: true,
      normalizedUrl: parsed.href,
      protocol: parsed.protocol.replace(':', ''),
      hostname: parsed.hostname.toLowerCase(),
      port: parsed.port,
      pathname: parsed.pathname || '/',
      search: parsed.search || '',
    };
  } catch {
    return {
      valid: false,
      normalizedUrl: '',
      protocol: '',
      hostname: '',
      port: '',
      pathname: '',
      search: '',
      error: 'Malformed URL syntax. Please enter a valid web address.',
    };
  }
}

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

  // Block internal hostnames before DNS lookup (SSRF guard)
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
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

  if (net.isIP(hostname) && isPrivateOrReservedIp(hostname)) {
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

  try {
    const resolved = await Promise.race([
      dns.lookup(hostname, { all: true }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('DNS timeout')), 1500)),
    ]);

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
          socket.end();

          if (!cert || !cert.subject) {
            resolve({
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

          resolve({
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

      socket.on('timeout', () => {
        socket.destroy();
        resolve({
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
        resolve({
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

const rateBuckets = new Map<string, number[]>();

export function createRateLimiter(maxRequests: number, windowMs: number) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${req.ip || 'unknown'}:${req.baseUrl}`;
    const now = Date.now();
    const history = (rateBuckets.get(key) || []).filter((ts) => now - ts < windowMs);
    if (history.length >= maxRequests) {
      res.status(429).json({
        error: 'Rate limit exceeded. Please wait briefly before running additional scans.',
      });
      return;
    }
    history.push(now);
    rateBuckets.set(key, history);
    next();
  };
}
