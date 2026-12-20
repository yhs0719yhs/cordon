import type { Finding, StageResult } from '../types.js';
import type { AiAnalysisResponse, AiPromptPayload, AiProvider } from './providers.js';
import { redactForModel } from './redact.js';

export interface Stage2Run {
  stage: StageResult;
  ok: boolean;
  error?: string;
  redactions: number;
  aiResponse?: AiAnalysisResponse;
}

export interface Stage2RunOptions {
  timeoutMs: number;
  failClosed: boolean;
}

/** Redact credential material anywhere in the payload before it leaves the process. */
export function redactPayload(payload: AiPromptPayload): { payload: AiPromptPayload; redactions: number } {
  let total = 0;
  const r = (s: string | undefined): string | undefined => {
    if (s === undefined) return undefined;
    const res = redactForModel(s);
    total += res.total;
    return res.text;
  };
  const clone: AiPromptPayload = {
    ...payload,
    canonical: r(payload.canonical) ?? '',
    intent: r(payload.intent),
    argsPreview: r(payload.argsPreview),
    notes: payload.notes?.map((s) => r(s) ?? ''),
    artifacts: payload.artifacts.map((a) => ({ ...a, value: r(a.value) ?? '' })),
    steps: payload.steps.map((s) => ({ ...s, code: r(s.code), stdinText: r(s.stdinText), argv: s.argv.map((a) => redactForModel(a).text) })),
    stage1: {
      ...payload.stage1,
      findings: payload.stage1.findings.map((f) => ({ ...f, evidence: r(f.evidence) })),
    },
  };
  return { payload: clone, redactions: total };
}

/**
 * Call the Stage-2 provider. Any provider error, timeout, or malformed response is
 * handled fail-closed: the stage returns a medium-risk finding that prevents auto-allow
 * instead of silently passing the action through.
 */
export async function runStage2(provider: AiProvider, payload: AiPromptPayload, opts: Stage2RunOptions): Promise<Stage2Run> {
  const start = Date.now();
  const { payload: safePayload, redactions } = redactPayload(payload);
  try {
    const response = await provider.analyze(safePayload, { timeoutMs: opts.timeoutMs });
    const latencyMs = Date.now() - start;
    const findings: Finding[] = response.findings.map((f) => ({
      ruleId: f.ruleId.startsWith('ai.') ? f.ruleId : `ai.${f.ruleId}`,
      title: f.title,
      severity: f.severity,
      category: f.category,
      detail: f.detail,
      stage: 2 as const,
      confidence: response.confidence,
      owasp: f.category === 'prompt-injection' ? ['LLM01'] : undefined,
    }));
    const risk = Math.max(0, Math.min(100, Math.round(response.risk)));
    return {
      ok: true,
      redactions,
      aiResponse: response,
      stage: {
        stage: 2,
        engine: provider.name,
        findings,
        risk,
        summary: response.summary,
        reasoning: response.reasoning,
        latencyMs,
      },
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    const message = err instanceof Error ? err.message : String(err);
    const findings: Finding[] = opts.failClosed
      ? [
          {
            ruleId: 'ai.unavailable',
            title: 'Stage-2 AI analysis failed (fail-closed)',
            severity: 'medium',
            category: 'policy-violation',
            detail: `The semantic analyzer did not return a valid verdict (${message.slice(0, 160)}). Failing closed: this action cannot be auto-allowed.`,
            stage: 2,
            confidence: 1,
          },
        ]
      : [];
    return {
      ok: false,
      error: message,
      redactions,
      stage: {
        stage: 2,
        engine: provider.name,
        findings,
        risk: opts.failClosed ? 45 : 0,
        summary: `AI analysis failed: ${message.slice(0, 120)}`,
        reasoning: [],
        latencyMs,
      },
    };
  }
}
