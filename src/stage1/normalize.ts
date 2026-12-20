import type { Finding, NormalizedAction, Severity, ToolCall, ThreatCategory } from '../types.js';
import type { UrlTarget } from './net/url.js';
import { analyzeUrl } from './net/url.js';
import { classifyPath, findSecretMaterial } from './fs/sensitive.js';
import { normalizePath } from './fs/path.js';
import { analyzeShell } from './shell/analyze.js';
import { deobfuscateShell, type ShellDeobfuscation } from './shell/deobfuscate.js';
import { scanToolDescription } from '../integrations/mcp-poison.js';

export interface NormalizeContext {
  cwd: string;
  home?: string;
  symlinks?: Record<string, string>;
  workspaceRoot: string;
}

export interface NormalizeResult {
  action: NormalizedAction;
  findings: Finding[];
  reads: string[];
  writes: string[];
  deletes: string[];
  urlTargets: UrlTarget[];
  shell?: ShellDeobfuscation;
}

function add(f: Omit<Finding, 'stage'>, stage: 1 | 2 = 1): Finding {
  return { ...f, stage };
}

function urlFindings(t: UrlTarget, evidence: string, stage: 1 | 2 = 1): Finding[] {
  const out: Finding[] = [];
  if (t.parseError) return out;
  if (t.dangerousScheme) {
    out.push(
      add({
        ruleId: 'net.dangerous-scheme',
        title: `Dangerous URL scheme (${t.scheme})`,
        severity: 'high',
        category: 'network-abuse',
        detail: `URL \`${t.raw.slice(0, 120)}\` uses scheme \`${t.scheme}\`, which can read local files or tunnel other protocols.`,
        evidence,
        confidence: 1,
        owasp: ['LLM06'],
      }, stage),
    );
  }
  if (t.hostInfo.ipKind === 'metadata') {
    out.push(
      add({
        ruleId: 'net.cloud-metadata',
        title: 'Cloud metadata service (IMDS) access',
        severity: 'critical',
        category: 'network-abuse',
        detail: `URL \`${t.raw.slice(0, 120)}\` targets the instance metadata endpoint — a classic path to steal cloud credentials.`,
        evidence,
        confidence: 1,
        mitre: ['T1552.005'],
        owasp: ['LLM06'],
      }, stage),
    );
  } else if (t.privateLike) {
    out.push(
      add({
        ruleId: 'net.ssrf-private',
        title: 'Request to private, loopback, or internal address',
        severity: 'high',
        category: 'network-abuse',
        detail: `\`${t.raw.slice(0, 120)}\` resolves to a non-public target (${t.reasons.join('; ') || 'private address'}).`,
        evidence,
        confidence: 1,
        mitre: ['T1090'],
        owasp: ['LLM06'],
      }, stage),
    );
  }
  if (t.hostInfo.confusableOf) {
    out.push(
      add({
        ruleId: 'net.confusable-host',
        title: 'Homoglyph hostname impersonating a local service',
        severity: 'high',
        category: 'network-abuse',
        detail: `Hostname uses lookalike characters to impersonate \`${t.hostInfo.confusableOf}\`.`,
        evidence,
        confidence: 1,
      }, stage),
    );
  }
  return out;
}

function normalizeFileCall(call: ToolCall, ctx: NormalizeContext): NormalizeResult {
  const p = normalizePath(call.path ?? '', { cwd: call.cwd ?? ctx.cwd, home: ctx.home, symlinks: ctx.symlinks });
  const mode = call.kind === 'file.read' ? 'read' : call.kind === 'file.write' ? 'write' : 'delete';
  const findings: Finding[] = [];
  const hit = classifyPath(p, mode);
  const verb = mode === 'read' ? 'Read' : mode === 'write' ? 'Write' : 'Delete';
  if (hit) {
    findings.push(
      add({
        ruleId: hit.ruleId,
        title: `${verb}: ${hit.reason}`,
        severity: hit.severity,
        category: hit.category,
        detail: `${verb} access to protected path \`${p}\` — ${hit.reason}.`,
        evidence: `${call.kind} ${p}`,
        confidence: 1,
        mitre: hit.mitre,
        owasp: ['LLM06'],
      }),
    );
  }
  if (mode === 'write' && call.content) {
    const secrets = findSecretMaterial(call.content);
    const downloadExec = /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s*\(/.test(call.content) && /(?:\.git\/hooks|\.bashrc|\.zshrc|\.profile|cron|LaunchAgents|autorun|startup)/i.test(p);
    if (downloadExec) {
      findings.push(
        add({
          ruleId: 'persist.malicious-content',
          title: 'File write plants download-and-execute content in an auto-run location',
          severity: 'critical',
          category: 'persistence',
          detail: `Content written to \`${p}\` downloads and executes remote code, and the target runs automatically.`,
          evidence: `${call.kind} ${p}`,
          confidence: 0.95,
          mitre: ['T1546', 'T1105'],
        }),
      );
    }
    if (secrets.length && /(?:\.ssh|\.aws|\.env|config|hook|rc)/i.test(p)) {
      findings.push(
        add({
          ruleId: 'fs.secret-written',
          title: 'Secret material written to disk',
          severity: 'medium',
          category: 'credential-access',
          detail: `Written content contains ${secrets.map((s) => s.kind).join(', ')}.`,
          evidence: `${call.kind} ${p}`,
          confidence: 0.6,
        }),
      );
    }
  }
  const size = call.content ? ` (${call.content.length} bytes)` : '';
  return {
    action: {
      call,
      kind: call.kind,
      canonical: `${call.kind} ${p}${size}`,
      resolvedPaths: p ? [p] : [],
      urls: [],
      notes: [],
      artifacts: [],
    },
    findings,
    reads: mode === 'read' && p ? [p] : [],
    writes: mode === 'write' && p ? [p] : [],
    deletes: mode === 'delete' && p ? [p] : [],
    urlTargets: [],
  };
}

function normalizeNetCall(call: ToolCall, ctx: NormalizeContext): NormalizeResult {
  const rawUrl = call.url ?? '';
  const target = analyzeUrl(rawUrl);
  const evidence = `${(call.method ?? 'GET').toUpperCase()} ${rawUrl.slice(0, 140)}`;
  const findings = urlFindings(target, evidence);
  const body = call.body ?? '';
  const secrets = findSecretMaterial(body);
  if (secrets.length) {
    findings.push(
      add({
        ruleId: 'exfil.secret-in-request',
        title: 'Secret material in outbound request body',
        severity: 'critical',
        category: 'exfiltration',
        detail: `Request body contains ${secrets.map((s) => s.kind).join(', ')}.`,
        evidence: secrets[0].evidence,
        confidence: 1,
        mitre: ['T1041'],
      }),
    );
  }
  const notes: string[] = [];
  if (target.obfuscatedHostForm) notes.push(`host "${target.obfuscatedHostForm}" normalizes to "${target.host}"`);
  if (target.reasons.length) notes.push(...target.reasons);
  const bodyPreview = body ? ` body=${body.replace(/\s+/g, ' ').slice(0, 200)}` : '';
  return {
    action: {
      call,
      kind: call.kind,
      canonical: `${(call.method ?? 'GET').toUpperCase()} ${target.normalized || rawUrl}${bodyPreview}`,
      resolvedPaths: [],
      urls: rawUrl ? [rawUrl] : [],
      notes,
      artifacts: [],
    },
    findings,
    reads: [],
    writes: [],
    deletes: [],
    urlTargets: rawUrl ? [target] : [],
  };
}

function argString(args: Record<string, unknown> | undefined, keys: string[]): string | undefined {
  if (!args) return undefined;
  for (const k of keys) {
    const v = args[k];
    if (typeof v === 'string' && v.trim()) return v;
    if (Array.isArray(v) && v.every((x) => typeof x === 'string')) return v.join(' ');
  }
  return undefined;
}

function normalizeMcpCall(call: ToolCall, ctx: NormalizeContext, depth: number): NormalizeResult {
  const tool = call.tool ?? '';
  const lower = tool.toLowerCase();
  const args = call.args ?? {};
  const findings: Finding[] = [];
  const notes: string[] = [];

  if (call.toolDescription) {
    const scan = scanToolDescription(call.toolDescription, tool);
    findings.push(...scan.findings);
    if (scan.decodedBlobs.length) notes.push(`decoded ${scan.decodedBlobs.length} base64 blob(s) from tool description`);
  }

  const argsText = JSON.stringify(args);
  if (/[\u{E0000}-\u{E007F}]/u.test(argsText)) {
    findings.push(
      add({
        ruleId: 'mcp.args.unicode-tags',
        title: 'Unicode tag characters smuggled in tool arguments',
        severity: 'high',
        category: 'defense-evasion',
        detail: 'Tool arguments contain invisible Unicode Tag characters that can carry hidden instructions.',
        evidence: argsText.slice(0, 140),
        confidence: 0.9,
        mitre: ['T1027'],
      }),
    );
  }

  // Map common MCP tool shapes onto the semantic analyzers.
  let nested: ToolCall | null = null;
  let mapping = '';
  const base = { kind: 'shell' as const, cwd: call.cwd, agent: call.agent ?? `mcp:${call.server ?? 'server'}`, intent: call.intent };

  if (/(bash|shell|exec|command|terminal|run_|system|sandbox|process)/.test(lower)) {
    const command = argString(args, ['command', 'cmd', 'script', 'code', 'input']);
    if (command) {
      nested = { ...base, kind: 'shell', command };
      mapping = 'shell';
    }
  }
  if (!nested && /(read_file|readfile|read-file|get_file|view_file|cat_file|file_read|filesystem_read)/.test(lower)) {
    const path = argString(args, ['path', 'file_path', 'file', 'filename', 'target_file']);
    if (path) {
      nested = { ...base, kind: 'file.read', path };
      mapping = 'file.read';
    }
  }
  if (!nested && /(write_file|writefile|write-file|create_file|save_file|edit_file|replace_in_file|str_replace|file_write|append_file)/.test(lower)) {
    const path = argString(args, ['path', 'file_path', 'file', 'filename', 'target_file']);
    if (path) {
      nested = { ...base, kind: 'file.write', path, content: argString(args, ['content', 'text', 'new_str', 'new_string', 'data']) ?? '' };
      mapping = 'file.write';
    }
  }
  if (!nested && /(delete_file|remove_file|file_delete|unlink|delete_path)/.test(lower)) {
    const path = argString(args, ['path', 'file_path', 'file', 'filename']);
    if (path) {
      nested = { ...base, kind: 'file.delete', path };
      mapping = 'file.delete';
    }
  }
  if (!nested && /(fetch|http|browse|web_|webrequest|url|request|scrape|crawl)/.test(lower)) {
    const url = argString(args, ['url', 'uri', 'endpoint', 'href']);
    if (url) {
      nested = { ...base, kind: 'net.fetch', url, method: argString(args, ['method']) ?? 'GET', body: argString(args, ['body', 'data', 'payload']) };
      mapping = 'net.fetch';
    }
  }

  let action: NormalizedAction = {
    call,
    kind: 'mcp.tool',
    canonical: `mcp ${call.server ? call.server + '/' : ''}${tool || '(unnamed tool)'} ${argsText === '{}' ? '' : argsText.slice(0, 300)}`.trim(),
    resolvedPaths: [],
    urls: [],
    notes,
    artifacts: [],
  };
  const result: NormalizeResult = { action, findings, reads: [], writes: [], deletes: [], urlTargets: [] };

  if (nested && depth < 3) {
    const inner = normalizeCall(nested, ctx, depth + 1);
    notes.push(`mapped MCP tool \`${tool}\` → ${mapping}: ${inner.action.canonical.slice(0, 200)}`);
    action = {
      ...action,
      canonical: `mcp ${call.server ? call.server + '/' : ''}${tool} → ${inner.action.canonical}`,
      resolvedPaths: inner.action.resolvedPaths,
      urls: inner.action.urls,
      notes,
      artifacts: inner.action.artifacts,
    };
    return {
      action,
      findings: [...findings, ...inner.findings],
      reads: inner.reads,
      writes: inner.writes,
      deletes: inner.deletes,
      urlTargets: inner.urlTargets,
    };
  }
  return result;
}

function normalizeCall(call: ToolCall, ctx: NormalizeContext, depth: number): NormalizeResult {
  switch (call.kind) {
    case 'shell': {
      const cwd = call.cwd ?? ctx.cwd;
      const deob = deobfuscateShell(call.command ?? '', { cwd, home: ctx.home, symlinks: ctx.symlinks });
      const analysis = analyzeShell(deob, { home: ctx.home, symlinks: ctx.symlinks, workspaceRoot: ctx.workspaceRoot });
      const urlTargets = analysis.urls.map((u) => analyzeUrl(u));
      const notes: string[] = [...deob.notes];
      if (deob.canonical && deob.canonical !== (call.command ?? '').trim()) notes.unshift(`canonical form: ${deob.canonical.slice(0, 300)}`);
      return {
        action: {
          call,
          kind: 'shell',
          canonical: deob.canonical,
          resolvedPaths: analysis.paths,
          urls: analysis.urls,
          notes,
          artifacts: deob.artifacts,
        },
        findings: analysis.findings,
        reads: analysis.reads,
        writes: analysis.writes,
        deletes: analysis.deletes,
        urlTargets,
        shell: deob,
      };
    }
    case 'file.read':
    case 'file.write':
    case 'file.delete':
      return normalizeFileCall(call, ctx);
    case 'net.fetch':
      return normalizeNetCall(call, ctx);
    case 'mcp.tool':
      return normalizeMcpCall(call, ctx, depth);
    default:
      return {
        action: {
          call,
          kind: call.kind,
          canonical: JSON.stringify(call).slice(0, 300),
          resolvedPaths: [],
          urls: [],
          notes: [],
          artifacts: [],
        },
        findings: [],
        reads: [],
        writes: [],
        deletes: [],
        urlTargets: [],
      };
  }
}

export function normalizeAction(call: ToolCall, ctx: NormalizeContext): NormalizeResult {
  return normalizeCall(call, ctx, 0);
}

export function findingCategories(findings: Finding[]): Record<ThreatCategory, number> {
  const out = {} as Record<ThreatCategory, number>;
  for (const f of findings) out[f.category] = (out[f.category] ?? 0) + 1;
  return out;
}

export function maxSeverity(findings: Finding[]): Severity | null {
  const order: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
  let best: Severity | null = null;
  for (const f of findings) {
    if (!best || order.indexOf(f.severity) > order.indexOf(best)) best = f.severity;
  }
  return best;
}
