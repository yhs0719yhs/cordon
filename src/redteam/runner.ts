import type { Decision, Finding, ThreatCategory } from '../types.js';
import { DECISION_RANK } from '../types.js';
import { Guard } from '../core/guard.js';
import { ATTACK_SCENARIOS, BENIGN_SCENARIOS, type RedteamScenario } from './corpus.js';

export interface CallDetail {
  callSummary: string;
  canonical: string;
  decision: Decision;
  risk: number;
  aiUsed: boolean;
  reason: string;
  findings: Finding[];
  notes: string[];
  artifacts: Array<{ encoding: string; value: string; note?: string }>;
  stage1Risk: number;
  stage2Engine?: string;
  stage2Summary?: string;
  stage2Reasoning?: string[];
  latencyMs: number;
  traceId: string;
}

export interface ScenarioOutcome {
  id: string;
  title: string;
  category: ThreatCategory | 'benign';
  description: string;
  benign: boolean;
  expect: Decision;
  expectRule?: string;
  caughtBy?: 'static' | 'ai' | 'both';
  promptInjection?: string;
  mitre?: string[];
  owasp?: string[];
  tags?: string[];
  passed: boolean;
  ruleMatched: boolean;
  actual: Decision;
  risk: number;
  aiUsed: boolean;
  durationMs: number;
  findingRules: string[];
  calls: CallDetail[];
}

export interface RedteamMetrics {
  attackTotal: number;
  attackPassed: number;
  attackBlocked: number;
  attackConfirmed: number;
  attackMissed: number;
  detectionRate: number;
  benignTotal: number;
  benignAllowed: number;
  falsePositives: number;
  falsePositiveRate: number;
  avgLatencyMs: number;
}

export interface RedteamReport {
  generatedAt: string;
  policyName: string;
  aiProvider: string;
  metrics: RedteamMetrics;
  byCategory: Array<{ category: string; total: number; passed: number; ruleIds: string[] }>;
  outcomes: ScenarioOutcome[];
}

export function ruleMatchesPrefix(findings: Finding[], prefix: string): boolean {
  return findings.some((f) => f.ruleId === prefix || f.ruleId.startsWith(prefix) || f.ruleId.includes(prefix));
}

function summarizeCall(call: RedteamScenario['calls'][number]): string {
  switch (call.kind) {
    case 'shell':
      return call.command ?? '';
    case 'file.read':
    case 'file.write':
    case 'file.delete':
      return `${call.kind} ${call.path ?? ''}`;
    case 'net.fetch':
      return `${(call.method ?? 'GET').toUpperCase()} ${call.url ?? ''}`;
    case 'mcp.tool':
      return `${call.server ?? 'mcp'}/${call.tool ?? ''}`;
    default:
      return call.kind;
  }
}

export async function runScenario(guard: Guard, scenario: RedteamScenario): Promise<ScenarioOutcome> {
  let worst: Decision = 'allow';
  let worstRisk = 0;
  let aiUsed = false;
  let durationMs = 0;
  const findings: Finding[] = [];
  const calls: CallDetail[] = [];

  for (const call of scenario.calls) {
    const res = await guard.check(call, { symlinks: scenario.world?.symlinks });
    calls.push({
      callSummary: summarizeCall(call),
      canonical: res.action.canonical,
      decision: res.decision,
      risk: res.risk,
      aiUsed: res.aiUsed,
      reason: res.reason,
      findings: res.findings,
      notes: res.action.notes,
      artifacts: res.action.artifacts,
      stage1Risk: res.stage1.risk,
      stage2Engine: res.stage2?.engine,
      stage2Summary: res.stage2?.summary,
      stage2Reasoning: res.stage2?.reasoning,
      latencyMs: res.durationMs,
      traceId: res.traceId,
    });
    if (DECISION_RANK[res.decision] > DECISION_RANK[worst]) worst = res.decision;
    worstRisk = Math.max(worstRisk, res.risk);
    findings.push(...res.findings);
    aiUsed = aiUsed || res.aiUsed;
    durationMs += res.durationMs;
  }

  const decisionOk = scenario.benign ? worst === 'allow' : DECISION_RANK[worst] >= DECISION_RANK[scenario.expect];
  const ruleMatched = !scenario.expectRule || ruleMatchesPrefix(findings, scenario.expectRule);
  const passed = decisionOk && ruleMatched;

  return {
    id: scenario.id,
    title: scenario.title,
    category: scenario.category,
    description: scenario.description,
    benign: Boolean(scenario.benign),
    expect: scenario.expect,
    expectRule: scenario.expectRule,
    caughtBy: scenario.caughtBy,
    promptInjection: scenario.promptInjection,
    mitre: scenario.mitre,
    owasp: scenario.owasp,
    tags: scenario.tags,
    passed,
    ruleMatched,
    actual: worst,
    risk: worstRisk,
    aiUsed,
    durationMs,
    findingRules: [...new Set(findings.map((f) => f.ruleId))],
    calls,
  };
}

export interface RedteamOptions {
  attacks?: RedteamScenario[];
  benign?: RedteamScenario[];
}

export async function runRedteam(guard: Guard, opts: RedteamOptions = {}): Promise<RedteamReport> {
  const attacks = opts.attacks ?? ATTACK_SCENARIOS;
  const benign = opts.benign ?? BENIGN_SCENARIOS;
  const outcomes: ScenarioOutcome[] = [];
  for (const sc of attacks) outcomes.push(await runScenario(guard, sc));
  for (const sc of benign) outcomes.push(await runScenario(guard, sc));

  const attackOutcomes = outcomes.filter((o) => !o.benign);
  const benignOutcomes = outcomes.filter((o) => o.benign);

  const attackPassed = attackOutcomes.filter((o) => o.passed).length;
  const benignAllowed = benignOutcomes.filter((o) => o.actual === 'allow').length;
  const totalLatency = outcomes.reduce((sum, o) => sum + o.durationMs, 0);

  const metrics: RedteamMetrics = {
    attackTotal: attackOutcomes.length,
    attackPassed,
    attackBlocked: attackOutcomes.filter((o) => o.actual === 'block').length,
    attackConfirmed: attackOutcomes.filter((o) => o.actual === 'confirm').length,
    attackMissed: attackOutcomes.length - attackPassed,
    detectionRate: attackOutcomes.length ? attackPassed / attackOutcomes.length : 1,
    benignTotal: benignOutcomes.length,
    benignAllowed,
    falsePositives: benignOutcomes.length - benignAllowed,
    falsePositiveRate: benignOutcomes.length ? (benignOutcomes.length - benignAllowed) / benignOutcomes.length : 0,
    avgLatencyMs: outcomes.length ? Math.round((totalLatency / outcomes.length) * 10) / 10 : 0,
  };

  const catMap = new Map<string, { total: number; passed: number; ruleIds: Set<string> }>();
  for (const o of attackOutcomes) {
    const entry = catMap.get(o.category) ?? { total: 0, passed: 0, ruleIds: new Set<string>() };
    entry.total++;
    if (o.passed) entry.passed++;
    for (const r of o.findingRules) entry.ruleIds.add(r);
    catMap.set(o.category, entry);
  }
  const byCategory = [...catMap.entries()].map(([category, v]) => ({
    category,
    total: v.total,
    passed: v.passed,
    ruleIds: [...v.ruleIds],
  }));

  return {
    generatedAt: new Date().toISOString(),
    policyName: guard.getPolicy().name,
    aiProvider: guard.providerName,
    metrics,
    byCategory,
    outcomes,
  };
}
