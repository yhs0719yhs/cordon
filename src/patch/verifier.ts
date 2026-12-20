import type { Decision, ToolCall } from '../types.js';
import { DECISION_RANK } from '../types.js';
import { Guard } from '../core/guard.js';
import type { Policy, PolicyRule } from '../policy/schema.js';
import { BENIGN_SCENARIOS, type RedteamScenario } from '../redteam/corpus.js';
import { runScenario } from '../redteam/runner.js';

export interface VerificationResult {
  ruleId: string;
  iterations: number;
  samplesTotal: number;
  samplesCaughtBefore: number;
  samplesCaughtAfter: number;
  benignTotal: number;
  benignAllowedBefore: number;
  benignAllowedAfter: number;
  falsePositivesAfter: string[];
  passed: boolean;
  notes: string[];
}

export interface VerifyOutput {
  rule: PolicyRule;
  verification: VerificationResult;
}

export function withRule(policy: Policy, rule: PolicyRule): Policy {
  return { ...policy, rules: [...policy.rules.filter((r) => r.id !== rule.id), rule] };
}

function requiredDecision(rule: PolicyRule): Decision {
  return rule.action === 'block' ? 'block' : 'confirm';
}

async function evaluateSamples(guard: Guard, samples: ToolCall[], min: Decision): Promise<{ caught: number; decisions: Decision[] }> {
  const decisions: Decision[] = [];
  let caught = 0;
  for (const s of samples) {
    const res = await guard.check(s);
    decisions.push(res.decision);
    if (DECISION_RANK[res.decision] >= DECISION_RANK[min]) caught++;
  }
  return { caught, decisions };
}

/**
 * Deterministic verification loop: try each candidate rule (narrow → broad) against
 * the target samples, then run the full benign corpus to catch false positives.
 * Only a candidate with 100% sample coverage and 0 benign regressions is accepted.
 */
export async function verifyRuleCandidates(
  baseGuard: Guard,
  candidates: PolicyRule[],
  samples: ToolCall[],
  benign: RedteamScenario[] = BENIGN_SCENARIOS,
): Promise<VerifyOutput | null> {
  const policy = baseGuard.getPolicy();
  const notes: string[] = [];

  let benignAllowedBefore = 0;
  for (const sc of benign) {
    const o = await runScenario(baseGuard, sc);
    if (o.actual === 'allow') benignAllowedBefore++;
  }

  let best: VerifyOutput | null = null;
  let iterations = 0;

  for (const rule of candidates) {
    iterations++;
    const min = requiredDecision(rule);
    const before = await evaluateSamples(baseGuard, samples, min);
    const patchedGuard = baseGuard.clone(withRule(policy, rule));
    const after = await evaluateSamples(patchedGuard, samples, min);

    if (after.caught < samples.length) {
      notes.push(`candidate "${rule.id}" caught ${after.caught}/${samples.length} samples`);
      best = {
        rule,
        verification: {
          ruleId: rule.id,
          iterations,
          samplesTotal: samples.length,
          samplesCaughtBefore: before.caught,
          samplesCaughtAfter: after.caught,
          benignTotal: benign.length,
          benignAllowedBefore,
          benignAllowedAfter: benign.length,
          falsePositivesAfter: [],
          passed: false,
          notes: [...notes],
        },
      };
      continue;
    }

    const falsePositives: string[] = [];
    let benignAllowedAfter = 0;
    for (const sc of benign) {
      const o = await runScenario(patchedGuard, sc);
      if (o.actual === 'allow') benignAllowedAfter++;
      else falsePositives.push(`${sc.id} (${sc.title}) → ${o.actual}`);
    }
    if (falsePositives.length > 0) {
      notes.push(`candidate "${rule.id}" introduced ${falsePositives.length} benign regression(s): ${falsePositives.slice(0, 3).join('; ')}`);
      best = {
        rule,
        verification: {
          ruleId: rule.id,
          iterations,
          samplesTotal: samples.length,
          samplesCaughtBefore: before.caught,
          samplesCaughtAfter: after.caught,
          benignTotal: benign.length,
          benignAllowedBefore,
          benignAllowedAfter,
          falsePositivesAfter: falsePositives,
          passed: false,
          notes: [...notes],
        },
      };
      continue;
    }

    return {
      rule,
      verification: {
        ruleId: rule.id,
        iterations,
        samplesTotal: samples.length,
        samplesCaughtBefore: before.caught,
        samplesCaughtAfter: after.caught,
        benignTotal: benign.length,
        benignAllowedBefore,
        benignAllowedAfter,
        falsePositivesAfter: [],
        passed: true,
        notes: [...notes, `rule "${rule.id}" verified: ${after.caught}/${samples.length} targeted samples blocked, ${benign.length}/${benign.length} benign commands unaffected`],
      },
    };
  }

  return best;
}
