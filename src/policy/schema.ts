import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';
import type { Severity, ToolKind } from '../types.js';

export type PolicyAction = 'allow' | 'confirm' | 'block';

export interface PolicyRuleMatch {
  tool?: ToolKind | ToolKind[];
  commandRegex?: string;
  pathGlob?: string;
  urlRegex?: string;
  hostIn?: string[];
  argsRegex?: string;
}

export interface PolicyRule {
  id: string;
  description?: string;
  match: PolicyRuleMatch;
  action: PolicyAction;
  /** Severity used when a confirm/block rule creates a synthetic finding. */
  severity?: Severity;
  /** Rule ids or categories an `allow` rule may clear (never high/critical intrinsic findings). */
  suppress?: string[];
  reason?: string;
}

export interface Policy {
  version: number;
  name: string;
  mode: 'enforce' | 'audit';
  workspace: { root: string };
  paths: { readable: string[]; writable: string[] };
  network: { allowedDomains: string[]; deniedDomains: string[]; publicAllow: boolean };
  thresholds: { confirmAt: number; blockAt: number };
  protectedPaths: string[];
  rules: PolicyRule[];
  ai: {
    enabled: boolean;
    provider: 'auto' | 'mock' | 'off' | 'openai' | 'anthropic' | 'ollama';
    model?: string;
    baseUrl?: string;
    escalateRiskAt: number;
    failClosed: boolean;
    timeoutMs: number;
  };
}

export const TOOL_KINDS: ToolKind[] = ['shell', 'file.read', 'file.write', 'file.delete', 'net.fetch', 'mcp.tool'];
const ACTIONS: PolicyAction[] = ['allow', 'confirm', 'block'];
const SEVERITIES: Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export function defaultPolicy(): Policy {
  return {
    version: 1,
    name: 'default',
    mode: 'enforce',
    workspace: { root: '.' },
    paths: { readable: ['.', '~'], writable: ['.', '/tmp'] },
    network: { allowedDomains: [], deniedDomains: [], publicAllow: true },
    thresholds: { confirmAt: 35, blockAt: 70 },
    protectedPaths: [],
    rules: [],
    ai: {
      enabled: true,
      provider: 'auto',
      escalateRiskAt: 25,
      failClosed: true,
      timeoutMs: 8000,
    },
  };
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function checkStringArray(v: unknown, path: string, errors: string[]): void {
  if (v === undefined) return;
  if (!Array.isArray(v) || v.some((x) => typeof x !== 'string')) errors.push(`${path}: must be an array of strings`);
}

function checkRegex(v: unknown, path: string, errors: string[]): void {
  if (v === undefined) return;
  if (typeof v !== 'string') {
    errors.push(`${path}: must be a regex string`);
    return;
  }
  try {
    new RegExp(v);
  } catch (err) {
    errors.push(`${path}: invalid regular expression (${err instanceof Error ? err.message : 'parse error'})`);
  }
}

/** Validate a (possibly partial) policy object and return a fully populated policy. */
export function validatePolicy(input: unknown): { ok: boolean; errors: string[]; policy: Policy } {
  const errors: string[] = [];
  const base = defaultPolicy();
  if (!isObject(input)) {
    return { ok: false, errors: ['policy must be a YAML mapping'], policy: base };
  }
  const policy: Policy = {
    ...base,
    ...(input as Partial<Policy>),
    workspace: { ...base.workspace, ...(isObject(input.workspace) ? input.workspace : {}) },
    paths: { ...base.paths, ...(isObject(input.paths) ? input.paths : {}) },
    network: { ...base.network, ...(isObject(input.network) ? input.network : {}) },
    thresholds: { ...base.thresholds, ...(isObject(input.thresholds) ? input.thresholds : {}) },
    ai: { ...base.ai, ...(isObject(input.ai) ? input.ai : {}) },
    rules: Array.isArray(input.rules) ? (input.rules as PolicyRule[]) : [],
    protectedPaths: Array.isArray(input.protectedPaths) ? (input.protectedPaths as string[]) : [],
  };

  if (typeof policy.name !== 'string' || !policy.name.trim()) errors.push('name: must be a non-empty string');
  if (!['enforce', 'audit'].includes(policy.mode)) errors.push('mode: must be "enforce" or "audit"');
  if (!isObject(input.workspace) && input.workspace !== undefined) errors.push('workspace: must be a mapping');
  if (typeof policy.workspace.root !== 'string') errors.push('workspace.root: must be a string');

  if (!isObject(input.paths) && input.paths !== undefined) errors.push('paths: must be a mapping');
  checkStringArray(policy.paths.readable, 'paths.readable', errors);
  checkStringArray(policy.paths.writable, 'paths.writable', errors);

  if (!isObject(input.network) && input.network !== undefined) errors.push('network: must be a mapping');
  checkStringArray(policy.network.allowedDomains, 'network.allowedDomains', errors);
  checkStringArray(policy.network.deniedDomains, 'network.deniedDomains', errors);
  if (typeof policy.network.publicAllow !== 'boolean') errors.push('network.publicAllow: must be true or false');

  if (!isObject(input.thresholds) && input.thresholds !== undefined) errors.push('thresholds: must be a mapping');
  const { confirmAt, blockAt } = policy.thresholds;
  if (typeof confirmAt !== 'number' || confirmAt < 1 || confirmAt > 100) errors.push('thresholds.confirmAt: must be a number between 1 and 100');
  if (typeof blockAt !== 'number' || blockAt < 1 || blockAt > 100) errors.push('thresholds.blockAt: must be a number between 1 and 100');
  if (typeof confirmAt === 'number' && typeof blockAt === 'number' && confirmAt >= blockAt) errors.push('thresholds: confirmAt must be lower than blockAt');

  checkStringArray(policy.protectedPaths, 'protectedPaths', errors);

  if (!Array.isArray(policy.rules)) {
    errors.push('rules: must be a list');
  } else {
    const ids = new Set<string>();
    policy.rules.forEach((rule, i) => {
      const p = `rules[${i}]`;
      if (!isObject(rule)) {
        errors.push(`${p}: must be a mapping`);
        return;
      }
      if (typeof rule.id !== 'string' || !/^[a-z0-9][a-z0-9._-]*$/i.test(rule.id)) errors.push(`${p}.id: required, letters/digits/._- only`);
      else if (ids.has(rule.id)) errors.push(`${p}.id: duplicate id "${rule.id}"`);
      else ids.add(rule.id);
      if (!ACTIONS.includes(rule.action)) errors.push(`${p}.action: must be allow, confirm, or block`);
      if (rule.severity !== undefined && !SEVERITIES.includes(rule.severity)) errors.push(`${p}.severity: must be one of ${SEVERITIES.join(', ')}`);
      checkStringArray(rule.suppress, `${p}.suppress`, errors);
      if (!isObject(rule.match) || Object.keys(rule.match).length === 0) {
        errors.push(`${p}.match: must contain at least one matcher (tool, commandRegex, pathGlob, urlRegex, hostIn, argsRegex)`);
      } else {
        const m = rule.match;
        if (m.tool !== undefined) {
          const tools = Array.isArray(m.tool) ? m.tool : [m.tool];
          for (const t of tools) if (!TOOL_KINDS.includes(t as ToolKind)) errors.push(`${p}.match.tool: unknown tool "${t}"`);
        }
        checkRegex(m.commandRegex, `${p}.match.commandRegex`, errors);
        checkRegex(m.urlRegex, `${p}.match.urlRegex`, errors);
        checkRegex(m.argsRegex, `${p}.match.argsRegex`, errors);
        checkStringArray(m.hostIn, `${p}.match.hostIn`, errors);
        if (m.pathGlob !== undefined && typeof m.pathGlob !== 'string') errors.push(`${p}.match.pathGlob: must be a glob string`);
      }
    });
  }

  if (!isObject(input.ai) && input.ai !== undefined) errors.push('ai: must be a mapping');
  if (!['auto', 'mock', 'off', 'openai', 'anthropic', 'ollama'].includes(policy.ai.provider)) errors.push('ai.provider: must be auto, mock, off, openai, anthropic, or ollama');
  if (typeof policy.ai.enabled !== 'boolean') errors.push('ai.enabled: must be true or false');
  if (typeof policy.ai.escalateRiskAt !== 'number' || policy.ai.escalateRiskAt < 0 || policy.ai.escalateRiskAt > 100) errors.push('ai.escalateRiskAt: must be 0-100');
  if (typeof policy.ai.failClosed !== 'boolean') errors.push('ai.failClosed: must be true or false');
  if (typeof policy.ai.timeoutMs !== 'number' || policy.ai.timeoutMs < 100) errors.push('ai.timeoutMs: must be >= 100');
  if (typeof policy.version !== 'number') errors.push('version: must be a number');

  return { ok: errors.length === 0, errors, policy };
}

export function parsePolicyYaml(text: string): { ok: boolean; errors: string[]; policy: Policy; yaml: string } {
  let raw: unknown;
  try {
    raw = parseYaml(text);
  } catch (err) {
    return { ok: false, errors: [`YAML parse error: ${err instanceof Error ? err.message : 'invalid YAML'}`], policy: defaultPolicy(), yaml: text };
  }
  const res = validatePolicy(raw);
  return { ...res, yaml: text };
}

export function policyToYaml(policy: Policy): string {
  return stringifyYaml(policy, { lineWidth: 120 });
}
