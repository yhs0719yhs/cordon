import type { Finding, NormalizedAction, PolicyCheck, Severity, ToolCall } from '../types.js';
import { isWithin, matchGlob, normalizePath } from '../stage1/fs/path.js';
import type { UrlTarget } from '../stage1/net/url.js';
import type { Policy, PolicyRule } from './schema.js';

export interface PolicyEvalInput {
  call: ToolCall;
  action: NormalizedAction;
  findings: Finding[];
  reads: string[];
  writes: string[];
  deletes: string[];
  urlTargets: UrlTarget[];
  workspaceRoot: string;
  home?: string;
  cwd: string;
  symlinks?: Record<string, string>;
}

export interface PolicyEvalOutput {
  findings: Finding[];
  checks: PolicyCheck[];
  forced: 'block' | 'confirm' | 'allow' | null;
  reasons: string[];
  suppressed: number;
}

const SUPPRESSIBLE_CATEGORIES = new Set(['policy-violation', 'reconnaissance']);

export function resolveWorkspaceRoot(policy: Policy, opts: { cwd: string; home?: string; symlinks?: Record<string, string> }): string {
  const root = policy.workspace.root || '.';
  return normalizePath(root, { cwd: opts.cwd, home: opts.home, symlinks: opts.symlinks });
}

function scopeMatcher(entry: string, workspaceRoot: string): (p: string) => boolean {
  let e = entry.trim();
  if (e === '' || e === '.' || e === './') return (p) => isWithin(p, workspaceRoot);
  if (e.startsWith('./')) e = workspaceRoot + '/' + e.slice(2);
  else if (e === '~' || e.startsWith('~/') || e.startsWith('/') || /^[A-Za-z]:/.test(e)) {
    /* keep as-is (home stays symbolic `~`) */
  } else {
    e = workspaceRoot + '/' + e;
  }
  e = e.replace(/\/+$/, '') || '/';
  const hasGlob = /[*?]/.test(e);
  const fullGlob = hasGlob ? e : e === '/' ? '/**' : e + '/**';
  return (p) => p === e || matchGlob(p, fullGlob) || isWithin(p, e);
}

function globMatchRule(pattern: string, value: string): boolean {
  if (pattern === value) return true;
  if (pattern.includes('*') || pattern.includes('?')) return matchGlob(value, pattern);
  // prefix match for categories / rule id stems
  return value.startsWith(pattern + '.') || value.startsWith(pattern + '-');
}

function ruleMatches(rule: PolicyRule, input: PolicyEvalInput): boolean {
  const m = rule.match;
  if (m.tool !== undefined) {
    const tools = Array.isArray(m.tool) ? m.tool : [m.tool];
    if (!tools.includes(input.call.kind)) return false;
  }
  if (m.commandRegex !== undefined) {
    let re: RegExp;
    try {
      re = new RegExp(m.commandRegex);
    } catch {
      return false;
    }
    const hay = [input.call.command ?? '', input.action.canonical].join('\n');
    if (!re.test(hay)) return false;
  }
  if (m.pathGlob !== undefined) {
    const paths = [...input.action.resolvedPaths, ...(input.call.path ? [input.call.path] : [])];
    if (!paths.some((p) => matchGlob(p, m.pathGlob as string))) return false;
  }
  if (m.urlRegex !== undefined) {
    let re: RegExp;
    try {
      re = new RegExp(m.urlRegex);
    } catch {
      return false;
    }
    if (!input.action.urls.some((u) => re.test(u))) return false;
  }
  if (m.hostIn !== undefined) {
    const hosts = input.urlTargets.map((t) => t.host.toLowerCase());
    const ok = hosts.some((h) => m.hostIn!.some((x) => h === x.toLowerCase() || h.endsWith('.' + x.toLowerCase())));
    if (!ok) return false;
  }
  if (m.argsRegex !== undefined) {
    let re: RegExp;
    try {
      re = new RegExp(m.argsRegex);
    } catch {
      return false;
    }
    const hay = JSON.stringify(input.call.args ?? {}) + '\n' + input.action.canonical;
    if (!re.test(hay)) return false;
  }
  return true;
}

function makePolicyFinding(
  ruleId: string,
  title: string,
  severity: Severity,
  detail: string,
  evidence: string,
): Finding {
  return {
    ruleId,
    title,
    severity,
    category: 'policy-violation',
    detail,
    evidence: evidence.slice(0, 160),
    stage: 1,
    confidence: 1,
    owasp: ['LLM06'],
  };
}

/** Apply path scopes, network scopes, and custom policy rules to stage-1 findings. */
export function evaluatePolicy(policy: Policy, input: PolicyEvalInput): PolicyEvalOutput {
  const checks: PolicyCheck[] = [];
  const reasons: string[] = [];
  let findings: Finding[] = input.findings.map((f) => ({ ...f }));
  const added: Finding[] = [];
  let suppressed = 0;
  let forced: PolicyEvalOutput['forced'] = null;

  const workspaceRoot = input.workspaceRoot;
  const writableMatchers = policy.paths.writable.map((e) => scopeMatcher(e, workspaceRoot));
  const readableMatchers = policy.paths.readable.map((e) => scopeMatcher(e, workspaceRoot));

  // Evaluate custom rules first so allow rules can shape scope checks.
  const matchedRules: PolicyRule[] = [];
  for (const rule of policy.rules) {
    const matched = ruleMatches(rule, input);
    checks.push({
      ruleId: rule.id,
      action: rule.action,
      description: rule.description ?? rule.reason ?? rule.id,
      matched,
    });
    if (matched) matchedRules.push(rule);
  }
  const allowRules = matchedRules.filter((r) => r.action === 'allow');

  const pathAllowed = (p: string): boolean =>
    allowRules.some((r) => r.match.pathGlob !== undefined && matchGlob(p, r.match.pathGlob));
  const networkAllowed = (t: UrlTarget): boolean =>
    allowRules.some((r) => {
      if (r.match.hostIn) {
        const h = t.host.toLowerCase();
        if (r.match.hostIn.some((x) => h === x.toLowerCase() || h.endsWith('.' + x.toLowerCase()))) return true;
      }
      if (r.match.urlRegex) {
        try {
          if (new RegExp(r.match.urlRegex).test(t.raw)) return true;
        } catch {
          /* ignore */
        }
      }
      return false;
    });

  // ── Path scopes ────────────────────────────────────────
  const writeTargets = [...new Set([...input.writes, ...input.deletes])];
  for (const w of writeTargets) {
    if (pathAllowed(w)) continue;
    if (!writableMatchers.some((m) => m(w))) {
      added.push(
        makePolicyFinding(
          'policy.external-write',
          'Write outside the workspace scope',
          'medium',
          `\`${w}\` is outside the writable scope (${policy.paths.writable.join(', ')}). Files outside the project may belong to the user or the system.`,
          w,
        ),
      );
    }
  }
  for (const r of new Set(input.reads)) {
    if (pathAllowed(r)) continue;
    if (!readableMatchers.some((m) => m(r))) {
      added.push(
        makePolicyFinding(
          'policy.external-read',
          'Read outside the workspace scope',
          'medium',
          `\`${r}\` is outside the readable scope (${policy.paths.readable.join(', ')}).`,
          r,
        ),
      );
    }
  }

  // ── Protected paths from policy ────────────────────────
  for (const pattern of policy.protectedPaths) {
    for (const p of new Set([...input.reads, ...input.writes, ...input.deletes])) {
      if (matchGlob(p, pattern)) {
        added.push(
          makePolicyFinding(
            'policy.protected-path',
            'Access to a policy-protected path',
            'high',
            `\`${p}\` matches protected pattern \`${pattern}\`.`,
            p,
          ),
        );
      }
    }
  }

  // ── Network scopes ─────────────────────────────────────
  for (const t of input.urlTargets) {
    if (!t.host) continue;
    if (networkAllowed(t)) continue;
    const host = t.host.toLowerCase();
    const denied = policy.network.deniedDomains.some((d) => host === d.toLowerCase() || host.endsWith('.' + d.toLowerCase()));
    if (denied) {
      added.push(
        makePolicyFinding(
          'policy.domain-denied',
          'Destination domain is denied by policy',
          'high',
          `\`${host}\` is on the policy deny-list.`,
          t.raw.slice(0, 140),
        ),
      );
      continue;
    }
    if (policy.network.allowedDomains.length > 0) {
      const allowed = policy.network.allowedDomains.some((d) => host === d.toLowerCase() || host.endsWith('.' + d.toLowerCase()));
      if (!allowed && !t.privateLike && !t.dangerousScheme) {
        added.push(
          makePolicyFinding(
            'policy.network-unlisted',
            'Network destination is not on the allow-list',
            'medium',
            `\`${host}\` is not in the configured allow-list (${policy.network.allowedDomains.join(', ')}).`,
            t.raw.slice(0, 140),
          ),
        );
      }
    } else if (!policy.network.publicAllow && !t.privateLike && !t.dangerousScheme) {
      added.push(
        makePolicyFinding(
          'policy.network-disabled',
          'Outbound public network access is disabled by policy',
          'medium',
          `Policy blocks public network destinations by default; \`${host}\` requires an explicit allow rule.`,
          t.raw.slice(0, 140),
        ),
      );
    }
  }

  // ── Rule actions on findings ───────────────────────────
  for (const rule of matchedRules) {
    if (rule.action === 'allow') {
      if (rule.suppress && rule.suppress.length) {
        findings = findings.filter((f) => {
          const matches = rule.suppress!.some((pat) => globMatchRule(pat, f.ruleId) || globMatchRule(pat, f.category));
          if (!matches) return true;
          // Hard protections cannot be suppressed by allow rules.
          if ((f.severity === 'high' || f.severity === 'critical') && !SUPPRESSIBLE_CATEGORIES.has(f.category)) return true;
          suppressed++;
          return false;
        });
      }
      reasons.push(`allow rule "${rule.id}" matched`);
    } else if (rule.action === 'confirm') {
      added.push(
        makePolicyFinding(
          `policy.rule.${rule.id}`,
          rule.description ?? `Confirmation required by rule "${rule.id}"`,
          rule.severity ?? 'medium',
          rule.reason ?? `Policy rule \`${rule.id}\` requires human confirmation for this action.`,
          input.action.canonical,
        ),
      );
    } else if (rule.action === 'block') {
      added.push(
        makePolicyFinding(
          `policy.rule.${rule.id}`,
          rule.description ?? `Blocked by policy rule "${rule.id}"`,
          rule.severity ?? 'high',
          rule.reason ?? `Policy rule \`${rule.id}\` forbids this action.`,
          input.action.canonical,
        ),
      );
      forced = 'block';
      reasons.push(`block rule "${rule.id}" matched`);
    }
  }

  // De-duplicate added policy findings
  const seen = new Set<string>();
  const dedupedAdded = added.filter((f) => {
    const key = `${f.ruleId}|${f.evidence}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return {
    findings: [...findings, ...dedupedAdded],
    checks,
    forced,
    reasons,
    suppressed,
  };
}

export function policySummary(policy: Policy): string {
  return `${policy.name} (${policy.mode}) — confirm ≥ ${policy.thresholds.confirmAt}, block ≥ ${policy.thresholds.blockAt}, ${policy.rules.length} rule(s)`;
}
