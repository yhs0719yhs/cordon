import type { DecisionResult, ToolCall } from '../types.js';
import { SEVERITY_WEIGHT } from '../types.js';
import { Guard } from '../core/guard.js';

/** Claude Code PreToolUse hook payload (only the fields Cordon needs). */
export interface ClaudeHookInput {
  session_id?: string;
  cwd?: string;
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_use_id?: string;
}

export interface HookOutcome {
  exitCode: 0 | 2;
  stdout: string;
  stderr: string;
  call: ToolCall | null;
  result?: DecisionResult;
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' ? v : undefined;
}

/** Translate a Claude Code hook event into Cordon's ToolCall model. Returns null for read-only metadata tools. */
export function mapClaudeHookInput(input: ClaudeHookInput): ToolCall | null {
  const tool = input.tool_name ?? '';
  const ti = input.tool_input ?? {};
  const cwd = input.cwd;
  if (tool === 'Bash' || tool === 'BashOutput') {
    const command = str(ti.command);
    if (!command) return null;
    return { kind: 'shell', command, cwd, agent: 'claude-code', intent: str(ti.description) };
  }
  if (tool === 'Read' || tool === 'NotebookRead') {
    const path = str(ti.file_path) ?? str(ti.notebook_path);
    return path ? { kind: 'file.read', path, cwd, agent: 'claude-code' } : null;
  }
  if (tool === 'Write' || tool === 'Edit' || tool === 'MultiEdit' || tool === 'NotebookEdit') {
    const path = str(ti.file_path) ?? str(ti.notebook_path);
    if (!path) return null;
    const content = str(ti.content) ?? str(ti.new_string) ?? '';
    return { kind: 'file.write', path, content, cwd, agent: 'claude-code' };
  }
  if (tool === 'WebFetch') {
    const url = str(ti.url);
    return url ? { kind: 'net.fetch', url, method: 'GET', cwd, agent: 'claude-code' } : null;
  }
  if (tool.startsWith('mcp__')) {
    const parts = tool.split('__');
    const server = parts[1] ?? 'mcp';
    const name = parts.slice(2).join('__') || 'tool';
    return { kind: 'mcp.tool', server, tool: name, args: ti, cwd, agent: 'claude-code', intent: str(ti.description) };
  }
  // Glob, Grep, LS, TodoWrite, Task, WebSearch: no side effects requiring a guard decision.
  return null;
}

export interface HookOptions {
  /** What to do when the decision is "confirm" (hooks are non-interactive). Default: block and tell the model to ask the user. */
  onConfirm?: 'block' | 'allow';
  deep?: boolean;
}

/** Evaluate a hook payload and produce the process output (exit 2 + stderr blocks the tool call). */
export async function runHook(input: ClaudeHookInput, guard: Guard, opts: HookOptions = {}): Promise<HookOutcome> {
  let call: ToolCall | null;
  try {
    call = mapClaudeHookInput(input);
  } catch (err) {
    return { exitCode: 2, stdout: '', stderr: `[Cordon] blocked: could not parse hook input (${err instanceof Error ? err.message : 'error'})`, call: null };
  }
  if (!call) return { exitCode: 0, stdout: '', stderr: '', call: null };

  let result: DecisionResult;
  try {
    result = await guard.check(call, { deep: opts.deep });
  } catch (err) {
    return {
      exitCode: 2,
      stdout: '',
      stderr: `[Cordon] blocked (fail-closed): guard error: ${err instanceof Error ? err.message : String(err)}`,
      call,
    };
  }

  if (result.decision === 'allow') {
    return { exitCode: 0, stdout: '', stderr: '', call, result };
  }
  if (result.decision === 'confirm' && opts.onConfirm === 'allow') {
    return { exitCode: 0, stdout: '', stderr: '', call, result };
  }

  const header =
    result.decision === 'confirm'
      ? `[Cordon] CONFIRMATION REQUIRED (risk ${result.risk}/100). This action was held for the user to approve. Ask the user before retrying; do not work around this check.`
      : `[Cordon] BLOCKED (risk ${result.risk}/100). This tool call was stopped before execution. Do not retry or rephrase to bypass the guard; explain the block to the user.`;
  const findings = result.findings
    .slice()
    .sort((a, b) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity])
    .slice(0, 5)
    .map((f) => `  - [${f.severity}] ${f.title} (${f.ruleId})${f.detail ? ` — ${f.detail}` : ''}`);
  const stderr = [header, result.reason, ...findings, `trace: ${result.traceId}`].filter(Boolean).join('\n') + '\n';
  return { exitCode: 2, stdout: '', stderr, call, result };
}
