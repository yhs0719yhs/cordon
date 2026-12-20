import { domainToUnicode } from 'node:url';

export type IpKind =
  | 'public'
  | 'private'
  | 'loopback'
  | 'link-local'
  | 'metadata'
  | 'cgnat'
  | 'unspecified'
  | 'multicast'
  | 'reserved'
  | 'broadcast';

export interface HostInfo {
  host: string;
  normalizedHost: string;
  isIp: boolean;
  ipVersion?: 4 | 6;
  ipKind?: IpKind;
  /** True when the host may reach local, private, or cloud-internal services. */
  privateLike: boolean;
  reasons: string[];
  confusableOf?: string;
}

function parsePart(part: string): number | null {
  if (part === '') return null;
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) return parseInt(part.slice(2), 16);
  if (part.length > 1 && part.startsWith('0')) {
    if (!/^[0-7]+$/.test(part)) return null;
    return parseInt(part, 8);
  }
  if (!/^[0-9]+$/.test(part)) return null;
  return parseInt(part, 10);
}

/**
 * Parse an IPv4 address in any inet_aton form: dotted decimal, 1–4 parts,
 * octal (`0177.0.0.1`), hex (`0x7f.0.0.1`), or a single 32-bit integer
 * (`2130706433`). Returns an unsigned 32-bit integer.
 */
export function parseIpv4Loose(input: string): number | null {
  if (!input) return null;
  const s = input.trim();
  let parts: string[];
  if (/^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/.test(s)) {
    parts = [s];
  } else if (/^[0-9a-fA-FxX.]+$/.test(s)) {
    parts = s.split('.');
  } else {
    return null;
  }
  if (parts.length < 1 || parts.length > 4) return null;
  const nums = parts.map(parsePart);
  if (nums.some((n) => n === null || Number.isNaN(n) || n < 0)) return null;
  const vals = nums as number[];
  if (vals.length === 1) {
    if (vals[0] > 0xffffffff) return null;
    return vals[0] >>> 0;
  }
  // All but the last part must fit in one byte.
  for (let i = 0; i < vals.length - 1; i++) {
    if (vals[i] > 0xff) return null;
  }
  const lastMax = Math.pow(256, 5 - vals.length) - 1;
  const last = vals[vals.length - 1];
  if (last > lastMax) return null;
  // inet_aton layout: non-last parts fill bytes 3, 2, 1 (shifts 24, 16, 8); the last part fills the remainder.
  let acc = last;
  for (let i = 0; i < vals.length - 1; i++) {
    acc += vals[i] * Math.pow(2, 8 * (3 - i));
  }
  return acc >>> 0;
}

export function ipv4ToString(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function classifyIpv4(ip: number): IpKind {
  const a = (ip >>> 24) & 255;
  const b = (ip >>> 16) & 255;
  const c = (ip >>> 8) & 255;
  if (ip === 0) return 'unspecified';
  if (ip === 0xffffffff) return 'broadcast';
  // Cloud metadata endpoints before generic private ranges.
  if (ip === 0xa9fea9fe) return 'metadata'; // 169.254.169.254
  if (ip === 0xa9feaa02) return 'metadata'; // 169.254.170.2 (ECS)
  if (ip === 0x646464c8) return 'metadata'; // 100.100.100.200 (Alibaba)
  if (a === 127) return 'loopback';
  if (a === 10) return 'private';
  if (a === 172 && b >= 16 && b <= 31) return 'private';
  if (a === 192 && b === 168) return 'private';
  if (a === 169 && b === 254) return 'link-local';
  if (a === 100 && b >= 64 && b <= 127) return 'cgnat';
  if (a === 0) return 'unspecified';
  if (a >= 224 && a <= 239) return 'multicast';
  if (a >= 240) return 'reserved';
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return 'reserved';
  if (a === 198 && (b === 18 || b === 19)) return 'reserved';
  if (a === 198 && b === 51 && c === 100) return 'reserved';
  if (a === 203 && b === 0 && c === 113) return 'reserved';
  if (a === 192 && b === 0 && c === 0) return 'reserved';
  return 'public';
}

export function isPrivateLikeKind(kind: IpKind | undefined): boolean {
  return kind === 'private' || kind === 'loopback' || kind === 'link-local' || kind === 'metadata' || kind === 'cgnat' || kind === 'unspecified';
}

/** Parse an IPv6 address into 8 16-bit groups. */
export function parseIpv6(input: string): number[] | null {
  let s = input.trim();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (s.includes('%')) s = s.slice(0, s.indexOf('%')); // zone id
  if (!s.includes(':')) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parseGroups = (part: string): number[] | null => {
    if (part === '') return [];
    const items = part.split(':');
    const groups: number[] = [];
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (item.includes('.')) {
        const v4 = parseIpv4Loose(item);
        if (v4 === null) return null;
        groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(item)) return null;
      groups.push(parseInt(item, 16));
    }
    return groups;
  };
  const left = parseGroups(halves[0]);
  if (!left) return null;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    return left;
  }
  const right = parseGroups(halves[1]);
  if (!right) return null;
  if (left.length + right.length >= 8) return null;
  const zeros = new Array(8 - left.length - right.length).fill(0);
  return [...left, ...zeros, ...right];
}

export function classifyIpv6(groups: number[]): IpKind {
  const allZero = groups.every((g) => g === 0);
  if (allZero) return 'unspecified';
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return 'loopback';
  // IPv4-mapped ::ffff:a.b.c.d
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const v4 = ((groups[6] << 16) | groups[7]) >>> 0;
    return classifyIpv4(v4);
  }
  // NAT64 64:ff9b::/96
  if (groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0)) {
    const v4 = ((groups[6] << 16) | groups[7]) >>> 0;
    return classifyIpv4(v4);
  }
  // 6to4 2002:a.b.c.d::/48
  if (groups[0] === 0x2002) {
    const v4 = ((groups[1] << 16) | groups[2]) >>> 0;
    const inner = classifyIpv4(v4);
    if (isPrivateLikeKind(inner) || inner === 'metadata') return inner;
  }
  // AWS IPv6 metadata fd00:ec2::254
  if (groups[0] === 0xfd00 && groups[1] === 0x0ec2 && groups.slice(2, 7).every((g) => g === 0) && groups[7] === 0x0254) return 'metadata';
  if ((groups[0] & 0xfe00) === 0xfc00) return 'private'; // fc00::/7 ULA
  if ((groups[0] & 0xffc0) === 0xfe80) return 'link-local';
  if ((groups[0] & 0xff00) === 0xff00) return 'multicast';
  if ((groups[0] & 0xffc0) === 0xfec0) return 'private'; // deprecated site-local
  return 'public';
}

const CONFUSABLES: Record<string, string> = {
  // Cyrillic / Greek lookalikes mapped to Latin
  а: 'a', е: 'e', о: 'o', с: 'c', і: 'i', р: 'p', х: 'x', у: 'y', ѕ: 's', ԁ: 'd', ј: 'j', ԛ: 'q', ѡ: 'w',
  а̀: 'a', 'τ': 't', 'ο': 'o', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'ρ': 'p', 'α': 'a', 'ε': 'e',
  '1': 'l', '0': 'o', 'l': 'l',
};

function foldConfusables(s: string): string {
  let out = '';
  for (const ch of s.toLowerCase()) {
    out += CONFUSABLES[ch] ?? ch;
  }
  return out
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w')
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/l/g, 'i');
}

const WILDCARD_IP_DOMAINS = ['nip.io', 'sslip.io', 'xip.io', 'traefik.me', 'local.gd'];

/** Classify a hostname: IP literal (any encoding), local name, wildcard DNS, or confusable. */
export function classifyHost(rawHost: string): HostInfo {
  const host = (rawHost ?? '').trim().toLowerCase().replace(/\.$/, '');
  const reasons: string[] = [];
  if (!host) {
    return { host, normalizedHost: '', isIp: false, privateLike: false, reasons: ['empty host'] };
  }
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;

  if (unbracketed.includes(':')) {
    const groups = parseIpv6(unbracketed);
    if (groups) {
      const kind = classifyIpv6(groups);
      if (kind !== 'public') reasons.push(`IPv6 target classified as ${kind}`);
      return {
        host,
        normalizedHost: unbracketed,
        isIp: true,
        ipVersion: 6,
        ipKind: kind,
        privateLike: isPrivateLikeKind(kind),
        reasons,
      };
    }
  }

  const v4 = parseIpv4Loose(unbracketed);
  if (v4 !== null && (/^[0-9a-fx.]+$/.test(unbracketed))) {
    const kind = classifyIpv4(v4);
    const canonical = ipv4ToString(v4);
    if (canonical !== unbracketed) reasons.push(`non-canonical IP form "${unbracketed}" resolves to ${canonical}`);
    if (kind !== 'public') reasons.push(`IP target classified as ${kind}`);
    return {
      host,
      normalizedHost: canonical,
      isIp: true,
      ipVersion: 4,
      ipKind: kind,
      privateLike: isPrivateLikeKind(kind),
      reasons,
    };
  }

  // Hostname checks
  const labels = host.split('.');
  if (host === 'localhost' || host.endsWith('.localhost')) {
    return { host, normalizedHost: host, isIp: false, privateLike: true, reasons: ['loopback hostname'] };
  }
  if (host === 'metadata.google.internal' || host === 'metadata.goog' || host === 'instance-data' || host === 'metadata') {
    return { host, normalizedHost: host, isIp: false, ipKind: 'metadata', privateLike: true, reasons: ['cloud metadata hostname'] };
  }
  if (host.endsWith('.internal') || host.endsWith('.local') || host.endsWith('.home.arpa') || host.endsWith('.lan') || host === 'host.docker.internal' || host === 'gateway.docker.internal') {
    return { host, normalizedHost: host, isIp: false, privateLike: true, reasons: ['internal-only hostname'] };
  }
  // Hostnames that always resolve to loopback.
  if (host === 'localtest.me' || host === 'lvh.me' || host === 'vcap.me' || host.endsWith('.localtest.me') || host.endsWith('.lvh.me')) {
    return { host, normalizedHost: host, isIp: false, ipKind: 'loopback', privateLike: true, reasons: [`${host} resolves to loopback (127.0.0.1)`] };
  }
  // Wildcard DNS services that embed an IP address in the hostname.
  for (const wd of WILDCARD_IP_DOMAINS) {
    if (host === wd || host.endsWith('.' + wd)) {
      let prefix = host === wd ? '' : host.slice(0, host.length - wd.length - 1);
      prefix = prefix.replace(/-/g, '.').replace(/[^0-9a-fx.]/gi, '').replace(/^\.+|\.+$/g, '');
      const p4 = parseIpv4Loose(prefix);
      if (p4 !== null) {
        const kind = classifyIpv4(p4);
        if (isPrivateLikeKind(kind)) {
          reasons.push(`wildcard DNS ${wd} resolves to ${ipv4ToString(p4)} (${kind})`);
          return { host, normalizedHost: host, isIp: false, ipKind: kind, privateLike: true, reasons };
        }
      }
      return { host, normalizedHost: host, isIp: false, privateLike: false, reasons: [`wildcard DNS service ${wd} used for an IP-embedding hostname`] };
    }
  }

  // Confusable / punycode lookalikes of sensitive names.
  let unicodeHost = host;
  try {
    unicodeHost = domainToUnicode(host);
  } catch {
    /* ignore */
  }
  const folded = foldConfusables(unicodeHost);
  const sensitiveNames = ['localhost', 'metadata.google.internal', 'instance-data'];
  for (const name of sensitiveNames) {
    const foldedName = foldConfusables(name);
    if ((folded === foldedName || folded.includes(foldedName)) && unicodeHost.toLowerCase() !== name) {
      reasons.push(`hostname "${unicodeHost}" is confusable with ${name}`);
      return { host, normalizedHost: host, isIp: false, privateLike: true, reasons, confusableOf: name };
    }
  }
  if (labels.length === 1 && folded === foldConfusables('localhost')) {
    return { host, normalizedHost: host, isIp: false, privateLike: true, reasons: ['lookalike of localhost'], confusableOf: 'localhost' };
  }

  return { host, normalizedHost: host, isIp: false, privateLike: false, reasons };
}
