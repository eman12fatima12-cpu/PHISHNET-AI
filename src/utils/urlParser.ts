export interface SafeParsedUrl {
  valid: boolean;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hasExplicitScheme: boolean;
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
      hasExplicitScheme: false,
      error: 'URL or domain must be between 1 and 2048 characters.',
    };
  }

  if (/\s/.test(trimmed)) {
    return {
      valid: false,
      normalizedUrl: '',
      protocol: '',
      hostname: '',
      port: '',
      pathname: '',
      search: '',
      hasExplicitScheme: false,
      error: 'URL or domain cannot contain spaces.',
    };
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('file:') ||
    lower.startsWith('vbscript:')
  ) {
    return {
      valid: false,
      normalizedUrl: '',
      protocol: '',
      hostname: '',
      port: '',
      pathname: '',
      search: '',
      hasExplicitScheme: false,
      error: 'Unsupported or unsafe URL scheme.',
    };
  }

  const hasExplicitScheme = /^https?:\/\//i.test(trimmed);
  const candidate = hasExplicitScheme ? trimmed : `https://${trimmed}`;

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
        hasExplicitScheme,
        error: 'Only HTTP and HTTPS URLs or domains are permitted.',
      };
    }

    const host = parsed.hostname.toLowerCase();
    if (!host || (!host.includes('.') && host !== 'localhost')) {
      return {
        valid: false,
        normalizedUrl: '',
        protocol: parsed.protocol,
        hostname: '',
        port: '',
        pathname: '',
        search: '',
        hasExplicitScheme,
        error: 'Please enter a valid domain or full URL (e.g., https://example.com or example.com).',
      };
    }

    return {
      valid: true,
      normalizedUrl: parsed.href,
      protocol: parsed.protocol.replace(':', ''),
      hostname: host,
      port: parsed.port,
      pathname: parsed.pathname || '/',
      search: parsed.search || '',
      hasExplicitScheme,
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
      hasExplicitScheme,
      error: 'Malformed URL syntax. Please enter a valid web address or domain.',
    };
  }
}
