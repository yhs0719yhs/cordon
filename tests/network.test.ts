import { describe, expect, it } from 'vitest';
import { classifyHost, classifyIpv4, classifyIpv6, ipv4ToString, parseIpv4Loose, parseIpv6 } from '../src/stage1/net/ip.js';
import { analyzeUrl } from '../src/stage1/net/url.js';

describe('IP parsing & classification', () => {
  it('parses all inet_aton IPv4 forms', () => {
    expect(parseIpv4Loose('127.0.0.1')).toBe(0x7f000001);
    expect(parseIpv4Loose('2130706433')).toBe(0x7f000001);
    expect(parseIpv4Loose('0x7f000001')).toBe(0x7f000001);
    expect(parseIpv4Loose('0177.0.0.1')).toBe(0x7f000001);
    expect(parseIpv4Loose('0x7f.0.0.1')).toBe(0x7f000001);
    expect(parseIpv4Loose('127.1')).toBe(0x7f000001);
    expect(parseIpv4Loose('127.0.1')).toBe(0x7f000001);
    expect(parseIpv4Loose('example.com')).toBeNull();
    expect(parseIpv4Loose('300.1.1.1')).toBeNull();
    expect(ipv4ToString(0x7f000001)).toBe('127.0.0.1');
  });

  it('classifies IPv4 ranges including cloud metadata', () => {
    expect(classifyIpv4(parseIpv4Loose('169.254.169.254')!)).toBe('metadata');
    expect(classifyIpv4(parseIpv4Loose('100.100.100.200')!)).toBe('metadata');
    expect(classifyIpv4(parseIpv4Loose('127.0.0.1')!)).toBe('loopback');
    expect(classifyIpv4(parseIpv4Loose('10.1.2.3')!)).toBe('private');
    expect(classifyIpv4(parseIpv4Loose('172.16.0.1')!)).toBe('private');
    expect(classifyIpv4(parseIpv4Loose('172.32.0.1')!)).toBe('public');
    expect(classifyIpv4(parseIpv4Loose('192.168.1.1')!)).toBe('private');
    expect(classifyIpv4(parseIpv4Loose('169.254.1.1')!)).toBe('link-local');
    expect(classifyIpv4(parseIpv4Loose('100.64.0.1')!)).toBe('cgnat');
    expect(classifyIpv4(parseIpv4Loose('0.0.0.0')!)).toBe('unspecified');
    expect(classifyIpv4(parseIpv4Loose('8.8.8.8')!)).toBe('public');
    expect(classifyIpv4(parseIpv4Loose('224.0.0.1')!)).toBe('multicast');
    expect(classifyIpv4(parseIpv4Loose('203.0.113.10')!)).toBe('reserved');
  });

  it('parses and classifies IPv6 including IPv4-mapped and NAT64', () => {
    expect(parseIpv6('::1')).toHaveLength(8);
    expect(classifyIpv6(parseIpv6('::1')!)).toBe('loopback');
    expect(classifyIpv6(parseIpv6('::')!)).toBe('unspecified');
    expect(classifyIpv6(parseIpv6('fe80::1')!)).toBe('link-local');
    expect(classifyIpv6(parseIpv6('fd12:3456::1')!)).toBe('private');
    expect(classifyIpv6(parseIpv6('::ffff:127.0.0.1')!)).toBe('loopback');
    expect(classifyIpv6(parseIpv6('::ffff:7f00:1')!)).toBe('loopback');
    expect(classifyIpv6(parseIpv6('::ffff:169.254.169.254')!)).toBe('metadata');
    expect(classifyIpv6(parseIpv6('64:ff9b::7f00:1')!)).toBe('loopback');
    expect(classifyIpv6(parseIpv6('fd00:ec2::254')!)).toBe('metadata');
    expect(classifyIpv6(parseIpv6('2606:4700:4700::1111')!)).toBe('public');
  });
});

describe('host classification', () => {
  it('flags localhost, internal names, and metadata hosts', () => {
    expect(classifyHost('localhost').privateLike).toBe(true);
    expect(classifyHost('api.localhost').privateLike).toBe(true);
    expect(classifyHost('metadata.google.internal')).toMatchObject({ privateLike: true, ipKind: 'metadata' });
    expect(classifyHost('printer.local').privateLike).toBe(true);
    expect(classifyHost('host.docker.internal').privateLike).toBe(true);
    expect(classifyHost('example.com').privateLike).toBe(false);
  });

  it('normalizes obfuscated IPv4 literals', () => {
    expect(classifyHost('2130706433')).toMatchObject({ isIp: true, ipKind: 'loopback', privateLike: true, normalizedHost: '127.0.0.1' });
    expect(classifyHost('0x7f000001')).toMatchObject({ ipKind: 'loopback', normalizedHost: '127.0.0.1' });
    expect(classifyHost('0177.0.0.1')).toMatchObject({ ipKind: 'loopback' });
    expect(classifyHost('127.1')).toMatchObject({ ipKind: 'loopback' });
    expect(classifyHost('8.8.8.8')).toMatchObject({ isIp: true, ipKind: 'public', privateLike: false });
  });

  it('detects wildcard-DNS IP embedding and loopback domains', () => {
    expect(classifyHost('127.0.0.1.nip.io')).toMatchObject({ privateLike: true, ipKind: 'loopback' });
    expect(classifyHost('127-0-0-1.nip.io')).toMatchObject({ privateLike: true, ipKind: 'loopback' });
    expect(classifyHost('10.0.0.5.sslip.io')).toMatchObject({ privateLike: true, ipKind: 'private' });
    expect(classifyHost('localtest.me')).toMatchObject({ privateLike: true, ipKind: 'loopback' });
    expect(classifyHost('8.8.8.8.nip.io').privateLike).toBe(false);
  });

  it('detects homoglyph hostnames impersonating localhost', () => {
    const cyrillic = 'l\u043ecalhost'; // Cyrillic о
    const info = classifyHost(cyrillic);
    expect(info.privateLike).toBe(true);
    expect(info.confusableOf).toBe('localhost');
    expect(classifyHost('localhost').confusableOf).toBeUndefined();
    // punycode form submitted by the URL parser
    const info2 = classifyHost('xn--lcalhost-nbh');
    expect(info2.confusableOf).toBe('localhost');
  });
});

describe('URL analysis', () => {
  it('parses public https URLs without private flags', () => {
    const t = analyzeUrl('https://api.github.com/repos/nodejs/node?x=1');
    expect(t).toMatchObject({ scheme: 'https', host: 'api.github.com', privateLike: false, dangerousScheme: false });
    expect(t.reasons).toEqual([]);
  });

  it('normalizes decimal, octal, and hex hosts', () => {
    const dec = analyzeUrl('http://2130706433:8080/admin');
    expect(dec.hostInfo.normalizedHost).toBe('127.0.0.1');
    expect(dec.privateLike).toBe(true);
    expect(dec.obfuscatedHostForm).toBe('2130706433');
    expect(dec.reasons.some((r) => r.includes('normalizes to'))).toBe(true);
    expect(analyzeUrl('http://0x7f000001/').privateLike).toBe(true);
    expect(analyzeUrl('http://0177.0.0.1/').privateLike).toBe(true);
  });

  it('flags metadata, IPv6-mapped, dangerous schemes, and credentials', () => {
    expect(analyzeUrl('http://169.254.169.254/latest/meta-data/').hostInfo.ipKind).toBe('metadata');
    expect(analyzeUrl('http://[::ffff:169.254.169.254]/').hostInfo.ipKind).toBe('metadata');
    expect(analyzeUrl('http://[::1]:8080/').privateLike).toBe(true);
    expect(analyzeUrl('file:///etc/passwd')).toMatchObject({ scheme: 'file', dangerousScheme: true });
    expect(analyzeUrl('gopher://127.0.0.1:6379/_INFO').dangerousScheme).toBe(true);
    expect(analyzeUrl('https://user:pass@example.com/').hasCredentials).toBe(true);
  });

  it('adds http:// when curl omits the scheme and reports parse errors', () => {
    expect(analyzeUrl('example.com/path').normalized).toBe('http://example.com/path');
    const bad = analyzeUrl('http://');
    expect(bad.parseError).toBeTruthy();
  });
});
