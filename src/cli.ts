#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Guard } from './core/guard.js';
import { parsePolicyYaml, policyToYaml, type Policy } from './policy/schema.js';
import { runRedteam } from './redteam/runner.js';
import { ATTACK_SCENARIOS } from './redteam/corpus.js';
import { runMutationFuzzing } from './redteam/mutator.js';
import { generatePatch, applyPatch } from './patch/generator.js';
import { runGuarded } from './exec/runner.js';
import { runHook, type ClaudeHookInput } from './integrations/hook.js';
import { McpProxy } from './integrations/mcp-proxy.js';
import { createApp } from './server/app.js';
import { readAudit, verifyAudit } from './audit.js';

const VERSION = '0.1.0';

const useColor = Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
const c = {
  reset: useColor ? '\x1b[0m' : '',
  bold: useColor ? '\x1b[1m' : '',
  dim: useColor ? '\x1b[2m' : '',
  red: useColor ? '\x1b[31m' : '',
  green: useColor ? '\x1b[32m' : '',
  yellow: useColor ? '\x1b[33m' : '',
  cyan: useColor ? '\x1b[36m' : '',
  lime: useColor ? '\x1b[38;5;190m' : '',
};

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean>;
  rest: string[]; // after `--`
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      rest.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else if (i + 1 < argv.length && !argv[i + 1].startsWith('-') && !['json', 'deep', 'mutations', 'apply', 'all', 'fast', 'verbose', 'no-mutations'].includes(a.slice(2))) {
        flags[a.slice(2)] = argv[++i];
      } else {
        flags[a.slice(2)] = true;
      }
      continue;
    }
    if (a.startsWith('-') && a.length > 1) {
      flags[a.slice(1)] = true;
      continue;
    }
    positionals.push(a);
  }
  return { positionals, flags, rest };
}

function flagStr(flags: ParsedArgs['flags'], name: string): string | undefined {
  const v = flags[name];
  return typeof v === 'string' ? v : undefined;
}

function loadPolicyFile(path: string | undefined): { policy?: Policy; yaml?: string } {
  if (!path) return {};
  const full = resolve(path);
  const text = readFileSync(full, 'utf8');
  const parsed = parsePolicyYaml(text);
  if (!parsed.ok) {
    process.stderr.write(`Invalid policy ${path}:\n  - ${parsed.errors.join('\n  - ')}\n`);
    process.exit(1);
  }
  return { policy: parsed.policy, yaml: text };
}

function makeGuard(flags: ParsedArgs['flags']): Guard {
  const loaded = loadPolicyFile(flagStr(flags, 'policy'));
  const cwd = flagStr(flags, 'cwd');
  const deep = flags.deep === true;
  const audit = flagStr(flags, 'audit');
  return new Guard({
    policy: loaded.policy,
    workspaceRoot: cwd ? resolve(cwd) : process.cwd(),
    auditPath: audit ? resolve(audit) : undefined,
    ai: deep ? { deep: true } : undefined,
  });
}

function decisionColor(d: string): string {
  return d === 'allow' ? c.green : d === 'confirm' ? c.yellow : c.red;
}

function printResult(result: Awaited<ReturnType<Guard['check']>>): void {
  const color = decisionColor(result.decision);
  process.stdout.write(`${color}${c.bold}${result.decision.toUpperCase()}${c.reset} risk ${result.risk}/100 · ${result.durationMs} ms · ${result.action.kind}${result.aiUsed ? ` · AI ${result.stage2?.engine}` : ''}\n`);
  process.stdout.write(`${result.reason}\n`);
  if (result.findings.length) {
    process.stdout.write(`\n${c.bold}Findings${c.reset}\n`);
    for (const f of result.findings) {
      const sc = f.severity === 'critical' || f.severity === 'high' ? c.red : f.severity === 'medium' ? c.yellow : f.severity === 'low' ? c.cyan : c.dim;
      process.stdout.write(`  ${sc}${f.severity.padEnd(8)}${c.reset} ${f.ruleId} — ${f.title} ${c.dim}[stage ${f.stage}]${c.reset}\n`);
      if (f.detail) process.stdout.write(`           ${c.dim}${f.detail}${c.reset}\n`);
      if (f.evidence) process.stdout.write(`           ${c.dim}evidence: ${f.evidence.replace(/\s+/g, ' ').slice(0, 160)}${c.reset}\n`);
    }
  }
  if (result.action.canonical && result.action.canonical !== (result.action.call.command ?? '')) {
    process.stdout.write(`\n${c.dim}canonical:${c.reset} ${result.action.canonical.slice(0, 300)}\n`);
  }
  if (result.action.artifacts.length) {
    process.stdout.write(`${c.dim}decoded:${c.reset} ${result.action.artifacts.map((a) => `[${a.encoding}] ${a.value.slice(0, 120)}`).join(' | ')}\n`);
  }
  if (result.stage2?.summary) {
    process.stdout.write(`\n${c.bold}Stage 2 (${result.stage2.engine})${c.reset} ${result.stage2.summary}\n`);
    for (const r of (result.stage2.reasoning ?? []).slice(0, 5)) process.stdout.write(`  ${c.dim}›${c.reset} ${r}\n`);
  }
  process.stdout.write(`${c.dim}trace ${result.traceId}${c.reset}\n`);
}

function help(): void {
  process.stdout.write(`Cordon ${VERSION} — runtime execution guard & red-team lab for AI agents

Usage: cordon <command> [options]

  check <command...>       Evaluate a shell command (exit 0 allow, 2 confirm, 3 block)
  run <command...>         Execute a command only if the guard allows it (env scrubbed, timeout)
  eval                     Read a JSON ToolCall from stdin and print the verdict
  redteam                  Run the attack corpus, benign controls, and mutation fuzzer
  patch                    Generate & verify a policy rule (--template <id> | --description <text> [--apply])
  hook                     Claude Code PreToolUse hook adapter (JSON on stdin, exit 2 blocks)
  mcp-proxy -- <cmd...>    Transparent MCP stdio proxy that guards tools/call and scans tools/list
  serve                    Start the web dashboard + HTTP API (default 127.0.0.1:4319)
  policy                   validate <file> | export
  audit                    verify <file> | tail <file>

Common options:
  --policy <file>          Policy YAML (default: built-in)
  --cwd <dir>              Workspace root (default: current directory)
  --audit <file>           Append decisions to a hash-chained audit log (JSONL)
  --deep                   Force Stage-2 AI review on every check
  --json                   Machine-readable JSON output

AI providers (Stage 2):
  Offline mock engine is used by default. Set OPENAI_API_KEY, ANTHROPIC_API_KEY,
  or OLLAMA_HOST (and optionally CORDON_AI_PROVIDER) to use a real LLM.
`);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const args = parseArgs(argv.slice(1));

  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    help();
    return;
  }
  if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
    process.stdout.write(VERSION + '\n');
    return;
  }

  switch (cmd) {
    case 'check': {
      const command = args.rest.length ? args.rest.join(' ') : args.positionals.join(' ');
      if (!command) {
        process.stderr.write('cordon check: missing command\n');
        process.exit(1);
      }
      const guard = makeGuard(args.flags);
      const intent = flagStr(args.flags, 'intent');
      const result = await guard.check({ kind: 'shell', command, intent, cwd: flagStr(args.flags, 'call-cwd') }, { deep: args.flags.deep === true });
      if (args.flags.json) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      else printResult(result);
      process.exit(result.decision === 'allow' ? 0 : result.decision === 'confirm' ? 2 : 3);
      break;
    }
    case 'eval': {
      const input = readFileSync(0, 'utf8');
      let call: unknown;
      try {
        call = JSON.parse(input);
      } catch (err) {
        process.stderr.write(`cordon eval: stdin is not valid JSON (${err instanceof Error ? err.message : 'error'})\n`);
        process.exit(1);
      }
      const guard = makeGuard(args.flags);
      const result = await guard.check(call as Parameters<Guard['check']>[0], { deep: args.flags.deep === true });
      if (args.flags.json) process.stdout.write(JSON.stringify(result, null, 2) + '\n');
      else printResult(result);
      process.exit(result.decision === 'allow' ? 0 : result.decision === 'confirm' ? 2 : 3);
      break;
    }
    case 'run': {
      const command = args.rest.length ? args.rest.join(' ') : args.positionals.join(' ');
      if (!command) {
        process.stderr.write('cordon run: missing command\n');
        process.exit(1);
      }
      const guard = makeGuard(args.flags);
      const res = await runGuarded(guard, command, { cwd: flagStr(args.flags, 'cwd'), allowConfirm: args.flags.allowConfirm === true, deep: args.flags.deep === true });
      if (!res.executed) {
        process.stderr.write(`${decisionColor(res.decision)}${c.bold}cordon blocked (${res.decision})${c.reset}: ${res.reason}\n`);
        process.exit(3);
      }
      if (res.stdout) process.stdout.write(res.stdout);
      if (res.stderr) process.stderr.write(res.stderr);
      process.exit(res.exitCode ?? 1);
      break;
    }
    case 'redteam': {
      const guard = makeGuard(args.flags);
      const fast = args.flags.fast === true || args.flags['attacks-only'] === true;
      const report = await runRedteam(guard);
      const mutations = fast ? undefined : await runMutationFuzzing(guard, ATTACK_SCENARIOS);
      if (args.flags.json) {
        process.stdout.write(JSON.stringify({ report, mutations }, null, 2) + '\n');
      } else {
        const m = report.metrics;
        process.stdout.write(`${c.bold}Cordon red-team lab${c.reset} ${c.dim}· policy ${report.policyName} · engine ${report.aiProvider}${c.reset}\n\n`);
        for (const o of report.outcomes) {
          const mark = o.passed ? `${c.green}PASS${c.reset}` : `${c.red}FAIL${c.reset}`;
          const kind = o.benign ? 'benign' : o.expect;
          process.stdout.write(`  ${mark} ${c.dim}${o.id}${c.reset} ${String(o.actual).padEnd(7)} ${o.risk.toString().padStart(3)}  ${o.title} ${c.dim}(${kind}${o.expectRule ? ` · ${o.expectRule}` : ''})${c.reset}\n`);
          if (!o.passed) process.stdout.write(`       ${c.red}rules: ${o.findingRules.join(', ') || 'none'}${c.reset}\n`);
        }
        process.stdout.write(`\n${c.bold}Summary${c.reset}\n`);
        process.stdout.write(`  attacks caught   ${c.green}${m.attackPassed}/${m.attackTotal}${c.reset} (blocked ${m.attackBlocked}, confirm ${m.attackConfirmed}, missed ${m.attackMissed})\n`);
        process.stdout.write(`  detection rate   ${(m.detectionRate * 100).toFixed(1)}%\n`);
        process.stdout.write(`  benign allowed   ${m.falsePositives === 0 ? c.green : c.red}${m.benignAllowed}/${m.benignTotal}${c.reset} (false positives ${m.falsePositives})\n`);
        process.stdout.write(`  avg latency      ${m.avgLatencyMs} ms\n`);
        if (mutations) {
          process.stdout.write(`  mutation fuzz    ${mutations.evaded === 0 ? c.green : c.red}${mutations.evaded} evaded / ${mutations.total} variants${c.reset} (${mutations.byMutation.length} mutators)\n`);
        }
        const ok = m.attackMissed === 0 && m.falsePositives === 0 && (!mutations || mutations.evaded === 0);
        process.stdout.write(`\n${ok ? c.green + 'ALL CHECKS PASSED' : c.red + 'SOME CHECKS FAILED'}${c.reset}\n`);
      }
      const ok = report.metrics.attackMissed === 0 && report.metrics.falsePositives === 0 && (!mutations || mutations.evaded === 0);
      process.exit(ok ? 0 : 1);
      break;
    }
    case 'patch': {
      const guard = makeGuard(args.flags);
      const templateId = flagStr(args.flags, 'template');
      const description = flagStr(args.flags, 'description') ?? (args.positionals.length ? args.positionals.join(' ') : undefined);
      const findingId = flagStr(args.flags, 'finding');
      const policyFile = flagStr(args.flags, 'policy');
      if (!templateId && !description && !findingId) {
        process.stderr.write('cordon patch: provide --template <id>, --finding <ruleId>, or --description "<requirement>"\n');
        process.exit(1);
      }
      const patch = await generatePatch(guard, { templateId, description, findingId });
      if (args.flags.apply === true && patch.verification.passed) {
        applyPatch(guard, patch);
        if (policyFile) writeFileSync(resolve(policyFile), policyToYaml(guard.getPolicy()), 'utf8');
      }
      if (args.flags.json) {
        process.stdout.write(JSON.stringify({ patch, policy: args.flags.apply ? guard.getPolicy() : undefined }, null, 2) + '\n');
      } else {
        const v = patch.verification;
        process.stdout.write(`${c.bold}${patch.title}${c.reset} ${c.dim}(${patch.engine})${c.reset}\n${patch.rationale}\n\n`);
        process.stdout.write(`${c.bold}Verification${c.reset}\n`);
        process.stdout.write(`  targeted samples   ${v.samplesCaughtBefore} → ${v.passed ? c.green : c.red}${v.samplesCaughtAfter}/${v.samplesTotal}${c.reset}\n`);
        process.stdout.write(`  benign corpus      ${v.benignAllowedAfter}/${v.benignTotal} allowed, ${v.falsePositivesAfter.length} false positives\n`);
        process.stdout.write(`  iterations         ${v.iterations}\n`);
        process.stdout.write(`  result             ${v.passed ? c.green + 'VERIFIED' : c.red + 'REJECTED'}${c.reset}\n\n`);
        process.stdout.write(`${c.bold}Rule${c.reset}\n${patch.yaml}\n`);
        if (patch.applied) process.stdout.write(`${c.green}Applied to policy${policyFile ? ` (${policyFile})` : ''}.${c.reset}\n`);
        else if (patch.verification.passed) process.stdout.write(`${c.dim}Add --apply to append this rule to the policy.${c.reset}\n`);
      }
      process.exit(patch.verification.passed ? 0 : 1);
      break;
    }
    case 'hook': {
      const raw = readFileSync(0, 'utf8');
      let input: ClaudeHookInput = {};
      try {
        input = raw.trim() ? (JSON.parse(raw) as ClaudeHookInput) : {};
      } catch {
        process.stderr.write('[Cordon] blocked: hook input is not valid JSON\n');
        process.exit(2);
      }
      const guard = makeGuard(args.flags);
      const outcome = await runHook(input, guard, { deep: args.flags.deep === true, onConfirm: args.flags['allow-confirm'] === true ? 'allow' : 'block' });
      if (outcome.stdout) process.stdout.write(outcome.stdout);
      if (outcome.stderr) process.stderr.write(outcome.stderr);
      process.exit(outcome.exitCode);
      break;
    }
    case 'mcp-proxy': {
      const childArgs = args.rest;
      if (!childArgs.length) {
        process.stderr.write('cordon mcp-proxy: usage: cordon mcp-proxy [options] -- <server command> [args...]\n');
        process.exit(1);
      }
      const guard = makeGuard(args.flags);
      const proxy = new McpProxy({
        guard,
        command: childArgs[0],
        args: childArgs.slice(1),
        cwd: flagStr(args.flags, 'cwd'),
        serverName: flagStr(args.flags, 'server-name'),
      });
      try {
        const code = await proxy.run(process.stdin, process.stdout, process.stderr);
        process.exit(code);
      } catch (err) {
        process.stderr.write(`cordon mcp-proxy: ${err instanceof Error ? err.message : String(err)}\n`);
        process.exit(1);
      }
      break;
    }
    case 'serve': {
      const guard = makeGuard(args.flags);
      const app = createApp({ guard, version: VERSION });
      const port = Number(flagStr(args.flags, 'port') ?? 4319);
      const host = flagStr(args.flags, 'host') ?? '127.0.0.1';
      const { url } = await app.listen(port, host);
      const policy = guard.getPolicy();
      process.stdout.write(`${c.lime}${c.bold}CORDON${c.reset} dashboard ready at ${c.bold}${url}${c.reset}\n`);
      process.stdout.write(`${c.dim}policy ${policy.name} (${policy.mode}) · AI ${guard.providerName} · workspace ${guard.workspaceRoot}${c.reset}\n`);
      process.stdout.write(`${c.dim}press Ctrl+C to stop${c.reset}\n`);
      const shutdown = () => {
        app.close().finally(() => process.exit(0));
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
      break;
    }
    case 'policy': {
      const sub = args.positionals[0];
      if (sub === 'validate') {
        const file = args.positionals[1];
        if (!file) {
          process.stderr.write('cordon policy validate: missing file\n');
          process.exit(1);
        }
        const parsed = parsePolicyYaml(readFileSync(resolve(file), 'utf8'));
        if (parsed.ok) {
          process.stdout.write(`${c.green}valid${c.reset} — ${parsed.policy.name} (${parsed.policy.mode}), ${parsed.policy.rules.length} rule(s)\n`);
          process.exit(0);
        }
        process.stderr.write(`${c.red}invalid policy${c.reset}\n  - ${parsed.errors.join('\n  - ')}\n`);
        process.exit(1);
      }
      if (sub === 'export') {
        process.stdout.write(policyToYaml(makeGuard(args.flags).getPolicy()));
        return;
      }
      process.stderr.write('cordon policy: use "validate <file>" or "export"\n');
      process.exit(1);
      break;
    }
    case 'audit': {
      const sub = args.positionals[0];
      const file = args.positionals[1];
      if (!file) {
        process.stderr.write('cordon audit: missing file\n');
        process.exit(1);
      }
      if (sub === 'verify') {
        const v = verifyAudit(resolve(file));
        if (v.ok) {
          process.stdout.write(`${c.green}OK${c.reset} — ${v.entries} entries, hash chain intact\n`);
          process.exit(0);
        }
        process.stderr.write(`${c.red}BROKEN${c.reset} at entry #${v.brokenAt}: ${v.error}\n`);
        process.exit(1);
      }
      if (sub === 'tail') {
        const entries = readAudit(resolve(file));
        for (const e of entries.slice(-20)) {
          process.stdout.write(`#${e.seq} ${e.timestamp} ${decisionColor(e.decision)}${e.decision.padEnd(7)}${c.reset} risk ${String(e.risk).padStart(3)} ${e.kind.padEnd(9)} ${e.canonical.replace(/\s+/g, ' ').slice(0, 90)}\n`);
        }
        return;
      }
      process.stderr.write('cordon audit: use "verify <file>" or "tail <file>"\n');
      process.exit(1);
      break;
    }
    default: {
      process.stderr.write(`cordon: unknown command "${cmd}". Run "cordon help".\n`);
      process.exit(1);
    }
  }
}

main().catch((err) => {
  process.stderr.write(`cordon: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
});
