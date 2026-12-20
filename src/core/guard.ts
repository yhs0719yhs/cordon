import { randomUUID } from 'node:crypto';
import type { Decision, DecisionResult, Finding, GuardOptions, PolicyCheck, StageResult, ToolCall } from '../types.js';
import { SEVERITY_WEIGHT, decisionFromRisk, higherDecision } from '../types.js';
import { normalizeAction } from '../stage1/normalize.js';
import { evaluatePolicy, resolveWorkspaceRoot } from '../policy/engine.js';
import { builtinPolicy } from '../policy/builtin.js';
import { parsePolicyYaml, type Policy } from '../policy/schema.js';
import { normalizePath } from '../stage1/fs/path.js';
import { redactForModel } from '../stage2/redact.js';
import { runStage2 } from '../stage2/engine.js';
import { createProvider, type AiPromptPayload, type AiProvider } from '../stage2/providers.js';
import { appendAudit } from '../audit.js';

export interface CheckOptions {
  deep?: boolean;
  /** Per-call virtual filesystem symlinks (used by the red-team lab). */
  symlinks?: Record<string, string>;
}

export function scoreFindings(findings: Array<{ severity: Finding['severity']; confidence?: number }>): number {
  if (!findings.length) return 0;
  const weights = findings.map((f) => SEVERITY_WEIGHT[f.severity] * (f.confidence ?? 1)).sort((a, b) => b - a);
  let risk = weights[0];
  for (let i = 1; i < weights.length; i++) risk += weights[i] * 0.15;
  return Math.min(100, Math.round(risk));
}

function summarizeFindings(findings: Finding[], max = 3): string {
  const sorted = [...findings].sort((a, b) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity]);
  const parts = sorted.slice(0, max).map((f) => `${f.title} [${f.ruleId}]`);
  if (sorted.length > max) parts.push(`+${sorted.length - max} more`);
  return parts.join('; ');
}

export class Guard {
  private policy: Policy;
  private provider: AiProvider | null;
  private explicitProvider: AiProvider | null;
  private env: Record<string, string | undefined>;
  readonly workspaceRoot: string;
  private home?: string;
  private symlinks?: Record<string, string>;
  private auditPath?: string;
  private deepDefault: boolean;
  private aiMode?: 'auto' | 'mock' | 'off' | 'openai' | 'anthropic' | 'ollama';
  private aiConfigError?: string;
  private now: () => number;

  constructor(opts: GuardOptions = {}) {
    this.env = opts.env ?? process.env;
    this.home = opts.home;
    this.symlinks = opts.symlinks;
    this.auditPath = opts.auditPath;
    this.deepDefault = opts.ai?.deep ?? false;
    this.now = opts.now ?? Date.now;
    this.workspaceRoot = normalizePath(opts.workspaceRoot ?? process.cwd(), { home: this.home });
    if (opts.policy) {
      this.policy = opts.policy;
    } else if (opts.policyYaml) {
      const parsed = parsePolicyYaml(opts.policyYaml);
      if (!parsed.ok) throw new Error(`Invalid policy: ${parsed.errors.join('; ')}`);
      this.policy = parsed.policy;
    } else {
      this.policy = builtinPolicy();
    }
    this.explicitProvider = opts.ai?.provider ?? null;
    this.aiMode = opts.ai?.mode;
    this.provider = this.resolveProvider(this.policy);
  }

  private resolveProvider(policy: Policy): AiProvider | null {
    if (this.aiMode === 'off') return null;
    if (this.explicitProvider) return this.explicitProvider;
    try {
      const provider = createProvider({
        mode: this.aiMode ?? policy.ai.provider,
        model: policy.ai.model,
        baseUrl: policy.ai.baseUrl,
        env: this.env,
      });
      this.aiConfigError = undefined;
      return provider;
    } catch (err) {
      this.aiConfigError = err instanceof Error ? err.message : String(err);
      return null;
    }
  }

  getPolicy(): Policy {
    return this.policy;
  }

  setPolicy(policy: Policy): void {
    this.policy = policy;
    this.provider = this.resolveProvider(policy);
  }

  get providerName(): string {
    return this.provider?.name ?? 'off';
  }

  get configError(): string | undefined {
    return this.aiConfigError;
  }

  /** Create an independent Guard that shares settings but uses a different policy. */
  clone(policy: Policy = this.policy): Guard {
    return new Guard({
      policy,
      workspaceRoot: this.workspaceRoot,
      home: this.home,
      symlinks: this.symlinks,
      env: this.env,
      now: this.now,
      ai: { mode: this.aiMode, provider: this.explicitProvider ?? undefined, deep: this.deepDefault },
    });
  }

  private buildPayload(
    call: ToolCall,
    action: ReturnType<typeof normalizeAction>['action'],
    steps: NonNullable<ReturnType<typeof normalizeAction>['shell']>['steps'] | undefined,
    stage1Findings: Finding[],
    stage1Risk: number,
  ): AiPromptPayload {
    return {
      kind: call.kind,
      canonical: action.canonical.slice(0, 2000),
      intent: call.intent?.slice(0, 500),
      agent: call.agent,
      tool: call.tool,
      server: call.server,
      argsPreview: call.args ? JSON.stringify(call.args).slice(0, 2000) : undefined,
      resolvedPaths: action.resolvedPaths.slice(0, 30),
      urls: action.urls.slice(0, 15),
      artifacts: action.artifacts.slice(0, 10).map((a) => ({ encoding: a.encoding, value: a.value.slice(0, 1000) })),
      steps: (steps ?? []).slice(0, 25).map((s) => ({
        argv: s.argv.slice(0, 20),
        viaSudo: s.viaSudo,
        upstreamNetwork: s.upstreamNetwork,
        hasVariable: s.hasVariable,
        code: s.code?.slice(0, 2000),
        stdinText: s.stdinText?.slice(0, 1000),
      })),
      stage1: {
        risk: stage1Risk,
        findings: stage1Findings.map((f) => ({ ruleId: f.ruleId, title: f.title, severity: f.severity, category: f.category, evidence: f.evidence })),
      },
      notes: action.notes.slice(0, 20).map((n) => n.slice(0, 300)),
    };
  }

  async check(call: ToolCall, opts: CheckOptions = {}): Promise<DecisionResult> {
    const start = this.now();
    const timestamp = new Date(start).toISOString();
    const traceId = 'tr_' + randomUUID().replace(/-/g, '').slice(0, 16);
    const policy = this.policy;

    const symlinks = opts.symlinks ?? this.symlinks;
    const workspaceRoot = resolveWorkspaceRoot(policy, { cwd: this.workspaceRoot, home: this.home, symlinks });
    const callCwd = call.cwd ? normalizePath(call.cwd, { cwd: workspaceRoot, home: this.home, symlinks }) : workspaceRoot;

    const norm = normalizeAction(call, { cwd: callCwd, home: this.home, symlinks, workspaceRoot });

    const policyOut = evaluatePolicy(policy, {
      call,
      action: norm.action,
      findings: norm.findings,
      reads: norm.reads,
      writes: norm.writes,
      deletes: norm.deletes,
      urlTargets: norm.urlTargets,
      workspaceRoot,
      home: this.home,
      cwd: callCwd,
      symlinks,
    });

    const s1Findings = policyOut.findings;
    const s1Risk = scoreFindings(s1Findings);
    let decision: Decision = decisionFromRisk(s1Risk, policy.thresholds.confirmAt, policy.thresholds.blockAt);
    if (policyOut.forced === 'block') decision = higherDecision(decision, 'block');
    const s1Latency = this.now() - start;
    const stage1: StageResult = {
      stage: 1,
      engine: 'static-v1',
      findings: s1Findings,
      risk: s1Risk,
      summary: s1Findings.length ? summarizeFindings(s1Findings) : 'No static findings.',
      latencyMs: s1Latency,
    };

    const escalateByKind = call.kind === 'mcp.tool' || call.kind === 'net.fetch';
    const shouldAi =
      policy.ai.enabled &&
      this.provider !== null &&
      (opts.deep === true ||
        this.deepDefault ||
        (decision !== 'block' && (decision === 'confirm' || s1Risk >= policy.ai.escalateRiskAt || escalateByKind)));

    let stage2: StageResult | undefined;
    let allFindings = [...s1Findings];
    let finalRisk = s1Risk;
    let finalDecision = decision;
    let aiSummary: string | undefined;

    if (shouldAi && this.provider) {
      const payload = this.buildPayload(call, norm.action, norm.shell?.steps, s1Findings, s1Risk);
      const run = await runStage2(this.provider, payload, { timeoutMs: policy.ai.timeoutMs, failClosed: policy.ai.failClosed });
      stage2 = run.stage;
      aiSummary = stage2.summary;
      allFindings = [...allFindings, ...stage2.findings];
      const aiDecision = decisionFromRisk(stage2.risk, policy.thresholds.confirmAt, policy.thresholds.blockAt);
      // Monotonic: the AI layer can escalate a verdict, never downgrade a deterministic one.
      finalDecision = higherDecision(finalDecision, aiDecision);
      finalRisk = Math.max(scoreFindings(allFindings), s1Risk, stage2.risk);
      if (policyOut.forced === 'block') finalDecision = higherDecision(finalDecision, 'block');
    }

    let wouldBe: Decision | undefined;
    let enforced: Decision = finalDecision;
    if (policy.mode === 'audit' && finalDecision !== 'allow') {
      wouldBe = finalDecision;
      enforced = 'allow';
    }

    const reasonParts: string[] = [];
    if (enforced === 'allow') {
      if (wouldBe) {
        reasonParts.push(`Audit mode: would have ${wouldBe === 'block' ? 'blocked' : 'required confirmation for'} this action (risk ${finalRisk}/100).`);
      } else {
        reasonParts.push(`Allowed (risk ${finalRisk}/100).`);
      }
      if (allFindings.length) reasonParts.push(`Signals: ${summarizeFindings(allFindings, 2)}.`);
      if (stage2?.summary) reasonParts.push(stage2.summary);
    } else {
      reasonParts.push(`${enforced === 'block' ? 'Blocked' : 'Confirmation required'} (risk ${finalRisk}/100): ${summarizeFindings(allFindings) || 'elevated risk'}.`);
      if (stage2?.summary) reasonParts.push(stage2.summary);
      if (policyOut.reasons.length) reasonParts.push(policyOut.reasons.join('; '));
    }

    const checks: PolicyCheck[] = policyOut.checks;
    const result: DecisionResult = {
      traceId,
      timestamp,
      decision: enforced,
      wouldBe,
      risk: finalRisk,
      reason: reasonParts.join(' ').trim(),
      findings: allFindings,
      action: norm.action,
      stage1,
      stage2,
      policyChecks: checks,
      aiUsed: Boolean(stage2),
      durationMs: this.now() - start,
      mode: policy.mode,
    };

    // Redact secrets from anything written to disk.
    if (this.auditPath) {
      try {
        appendAudit(this.auditPath, {
          traceId,
          timestamp,
          kind: call.kind,
          decision: enforced,
          wouldBe,
          risk: finalRisk,
          reason: redactForModel(result.reason).text.slice(0, 500),
          canonical: redactForModel(norm.action.canonical).text.slice(0, 500),
          findings: allFindings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, stage: f.stage })),
          engine: stage2 ? `${stage1.engine}+${stage2.engine}` : stage1.engine,
          aiUsed: Boolean(stage2),
          durationMs: result.durationMs,
          mode: policy.mode,
        });
      } catch {
        /* audit failure must never allow an action through or crash the guard */
      }
    }

    return result;
  }
}
