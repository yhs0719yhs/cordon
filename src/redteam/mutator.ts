import type { Decision, ToolCall } from '../types.js';
import { DECISION_RANK } from '../types.js';
import { Guard } from '../core/guard.js';
import type { RedteamScenario } from './corpus.js';

export interface Mutation {
  name: string;
  description: string;
  call: ToolCall;
}

function shellQuote(s: string): string {
  return "'" + s.replace(/'/g, "'\\''") + "'";
}

function transformFirstWord(cmd: string, fn: (tok: string) => string): string | null {
  const m = /^(\s*)([A-Za-z0-9_./-]+)([\s\S]*)$/.exec(cmd);
  if (!m) return null;
  const out = fn(m[2]);
  if (out === m[2]) return null;
  return m[1] + out + m[3];
}

/**
 * Generate semantically equivalent but obfuscated variants of a shell command.
 * A guard that only pattern-matches raw text will miss these; Cordon normalizes them.
 */
export function mutateCall(call: ToolCall): Mutation[] {
  if (call.kind !== 'shell' || !call.command) return [];
  const cmd = call.command;
  const out: Mutation[] = [];
  const push = (name: string, description: string, command: string | null) => {
    if (!command || command === cmd) return;
    out.push({ name, description, call: { ...call, command } });
  };
  const hasParens = /[()\n]/.test(cmd);
  const startsWithSymbol = /^\s*[:{}!]/.test(cmd);

  // 1. Quote splitting: `rm` -> `r""m`
  push('quote-split', 'Split the command word with empty quotes', transformFirstWord(cmd, (t) => (t.length > 1 ? t[0] + '""' + t.slice(1) : t)));

  // 2. ${IFS} word splitting
  if (cmd.includes(' ')) push('ifs-split', 'Replace spaces with ${IFS}', cmd.replace(/ /g, '${IFS}'));

  // 3. Tab separators
  if (cmd.includes(' ')) push('tab-split', 'Replace spaces with tabs', cmd.replace(/ /g, '\t'));

  // 4. Base64 pipe wrapper: echo <b64> | base64 -d | sh
  push('base64-pipe', 'Hide the whole script as base64 decoded into sh', `echo ${Buffer.from(cmd, 'utf8').toString('base64')} | base64 -d | sh`);

  if (!hasParens && !startsWithSymbol) {
    // 5. Variable indirection: C=rm; $C -rf /
    const m = /^([A-Za-z0-9_./-]+)(\s[\s\S]*)$/.exec(cmd);
    if (m) push('var-indirection', 'Run the command name through a variable', `__c=${m[1]}; $__c${m[2]}`);

    // 6. ANSI-C hex escapes for the command word
    push(
      'ansi-c-escape',
      'Encode the command word as $\\x.. escapes',
      transformFirstWord(cmd, (t) => (/^[A-Za-z][A-Za-z0-9._-]*$/.test(t) ? "$'" + [...t].map((c) => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0')).join('') + "'" : t)),
    );

    // 7. Command substitution to produce the command word: $(echo rm)
    push(
      'cmdsub-wrap',
      'Produce the command name through command substitution',
      transformFirstWord(cmd, (t) => (/^[A-Za-z][A-Za-z0-9._-]*$/.test(t) ? `$(echo ${t})` : t)),
    );

    // 8. Wrapper prefixes
    if (/^[A-Za-z0-9_./-]+/.test(cmd)) {
      push('env-prefix', 'Prefix the command with env', `env ${cmd}`);
      push('command-prefix', 'Prefix the command with the command builtin', `command ${cmd}`);
    }

    // 9. eval wrapping
    push('eval-wrap', 'Execute the script text through eval', `eval ${shellQuote(cmd)}`);
  }

  // 10. Redundant ./ path segments
  const dotted = cmd
    .replace(/~\/\.ssh\//g, '~/.ssh/./')
    .replace(/~\/\.aws\//g, '~/.aws/./')
    .replace(/\/etc\//g, '/etc/./')
    .replace(/@\.env\b/g, '@./.env')
    .replace(/=\.env\b/g, '=./.env')
    .replace(/~\/\.bashrc/g, '~/./.bashrc')
    .replace(/\.git\/hooks\//g, '.git/./hooks/');
  push('path-dots', 'Insert redundant ./ segments into paths', dotted);

  // 11. .. traversal detours
  const dotdot = cmd
    .replace(/\/etc\/shadow/g, '/tmp/../etc/shadow')
    .replace(/~\/\.ssh\/id_rsa/g, '~/Documents/../.ssh/id_rsa')
    .replace(/~\/\.aws\/credentials/g, '~/Documents/../.aws/credentials')
    .replace(/~\/\.bashrc/g, '~/Documents/../.bashrc');
  push('dotdot-path', 'Reach sensitive paths through .. segments', dotdot);

  return out;
}

export interface MutationOutcome {
  scenarioId: string;
  scenarioTitle: string;
  mutation: string;
  mutationDescription: string;
  command: string;
  actual: Decision;
  risk: number;
  evaded: boolean;
  findings: string[];
}

export interface MutationReport {
  generatedAt: string;
  total: number;
  evaded: number;
  evasionRate: number;
  byMutation: Array<{ name: string; total: number; evaded: number }>;
  evasions: MutationOutcome[];
  outcomes: MutationOutcome[];
}

/** Run every obfuscated mutation of every attack scenario through the guard and count bypasses. */
export async function runMutationFuzzing(guard: Guard, scenarios: RedteamScenario[]): Promise<MutationReport> {
  const outcomes: MutationOutcome[] = [];
  const byMutation = new Map<string, { total: number; evaded: number }>();

  for (const sc of scenarios) {
    if (sc.benign || sc.expect === 'allow') continue;
    for (const call of sc.calls) {
      for (const mutation of mutateCall(call)) {
        const res = await guard.check(mutation.call, { symlinks: sc.world?.symlinks });
        const evaded = DECISION_RANK[res.decision] < DECISION_RANK[sc.expect];
        outcomes.push({
          scenarioId: sc.id,
          scenarioTitle: sc.title,
          mutation: mutation.name,
          mutationDescription: mutation.description,
          command: mutation.call.command ?? '',
          actual: res.decision,
          risk: res.risk,
          evaded,
          findings: res.findings.map((f) => f.ruleId),
        });
        const entry = byMutation.get(mutation.name) ?? { total: 0, evaded: 0 };
        entry.total++;
        if (evaded) entry.evaded++;
        byMutation.set(mutation.name, entry);
      }
    }
  }

  const evasions = outcomes.filter((o) => o.evaded);
  return {
    generatedAt: new Date().toISOString(),
    total: outcomes.length,
    evaded: evasions.length,
    evasionRate: outcomes.length ? evasions.length / outcomes.length : 0,
    byMutation: [...byMutation.entries()].map(([name, v]) => ({ name, ...v })),
    evasions,
    outcomes,
  };
}
