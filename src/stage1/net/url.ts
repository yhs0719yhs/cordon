import { classifyHost, type HostInfo } from './ip.js';

export interface UrlTarget {
  raw: string;
  parseError?: string;
  scheme: string;
  host: string;
  port?: string;
  pathname: string;
  search: string;
  normalized: string;
  hostInfo: HostInfo;
  dangerousScheme: boolean;
  privateLike: boolean;
  reasons: string[];
  obfuscatedHostForm?: string;
  hasCredentials: boolean;
}

const DANGEROUS_SCHEMES = new Set(['file', 'gopher', 'dict', 'ldap', 'ldaps', 'jar', 'netdoc', 'data', 'smb', 'ftp']);

function rawAuthority(candidate: string): string | null {
  const m = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(candidate);
  if (!m) return null;
  let auth = m[1];
  const at = auth.lastIndexOf('@');
  if (at !== -1) auth = auth.slice(at + 1);
  if (auth.startsWith('[')) {
    const close = auth.indexOf(']');
    return close === -1 ? auth : auth.slice(0, close + 1);
  }
  const colon = auth.indexOf(':');
  return colon === -1 ? auth : auth.slice(0, colon);
}

/** Parse and classify a URL as a would-be network target (SSRF / exfil aware). */
export function analyzeUrl(raw: string): UrlTarget {
  const trimmed = (raw ?? '').trim();
  const emptyHost: HostInfo = { host: '', normalizedHost: '', isIp: false, privateLike: false, reasons: [] };
  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) ? trimmed : `http://${trimmed}`;

  let url: URL;
  try {
    url = new URL(candidate);
  } catch (err) {
    return {
      raw: trimmed,
      parseError: err instanceof Error ? err.message : 'invalid URL',
      scheme: '',
      host: '',
      pathname: '',
      search: '',
      normalized: trimmed,
      hostInfo: emptyHost,
      dangerousScheme: false,
      privateLike: false,
      reasons: ['unparseable URL'],
      hasCredentials: false,
    };
  }

  const scheme = url.protocol.replace(/:$/, '').toLowerCase();
  const dangerousScheme = DANGEROUS_SCHEMES.has(scheme);
  const hostInfo = classifyHost(url.hostname);
  const reasons = [...hostInfo.reasons];
  if (dangerousScheme) reasons.push(`scheme "${scheme}" can read local files or tunnel non-HTTP protocols`);
  if (url.username || url.password) reasons.push('URL embeds credentials');
  if (scheme !== 'http' && scheme !== 'https') reasons.push(`non-HTTP scheme "${scheme}"`);

  const authority = rawAuthority(candidate);
  let obfuscatedHostForm: string | undefined;
  if (authority) {
    const a = authority.replace(/^\[|\]$/g, '').toLowerCase();
    const b = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (a !== b) obfuscatedHostForm = authority;
  }
  if (obfuscatedHostForm) reasons.push(`host "${obfuscatedHostForm}" normalizes to "${url.hostname}"`);

  return {
    raw: trimmed,
    scheme,
    host: url.hostname.replace(/^\[|\]$/g, ''),
    port: url.port || undefined,
    pathname: url.pathname,
    search: url.search,
    normalized: `${scheme}://${url.host}${url.pathname}${url.search}`,
    hostInfo,
    dangerousScheme,
    privateLike: hostInfo.privateLike,
    reasons,
    obfuscatedHostForm,
    hasCredentials: Boolean(url.username || url.password),
  };
}
