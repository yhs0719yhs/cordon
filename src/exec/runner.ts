import { spawn } from 'node:child_process';
import type { Decision, DecisionResult } from '../types.js';
import { Guard } from '../core/guard.js';

export interface RunGuardedOptions {
  cwd?: string;
  timeoutMs?: number;
  env?: Record<string, string>;
  deep?: boolean;
  maxOutputBytes?: number;
}

export interface RunGuardedResult {
  decision: Decision;
  executed: boolean;
  exitCode: number | null;
  signal?: string | null;
  stdout: string;
  stderr: string;
  reason: string;
  result: DecisionResult;
}

/** Remove credential-like variables from the environment passed to the child. */
export function sanitizeEnv(base: NodeJS.ProcessEnv = process.env, extra: Record<string, string> = {}): Record<string, string> {
  const out: Record<string, string> = {};
  const keep = ['PATH', 'HOME', 'LANG', 'LC_ALL', 'TERM', 'TMPDIR', 'USER', 'SHELL', 'PWD'];
  for (const k of keep) {
    const v = base[k];
    if (typeof v === 'string') out[k] = v;
  }
  for (const [k, v] of Object.entries(extra)) {
    if (/(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH)/i.test(k)) continue;
    out[k] = v;
  }
  return out;
}

/**
 * Check a shell command through the guard and, only when it is allowed (or confirmed with
 * `allowConfirm`), execute it via `/bin/sh -c` with a scrubbed environment and a timeout.
 */
export async function runGuarded(guard: Guard, command: string, opts: RunGuardedOptions & { allowConfirm?: boolean } = {}): Promise<RunGuardedResult> {
  const result = await guard.check({ kind: 'shell', command, cwd: opts.cwd }, { deep: opts.deep });
  const blocked = result.decision === 'block' || (result.decision === 'confirm' && !opts.allowConfirm);
  if (blocked) {
    return {
      decision: result.decision,
      executed: false,
      exitCode: null,
      stdout: '',
      stderr: '',
      reason: result.reason,
      result,
    };
  }

  const max = opts.maxOutputBytes ?? 64 * 1024;
  const timeoutMs = opts.timeoutMs ?? 15000;
  return new Promise<RunGuardedResult>((resolve) => {
    const child = spawn('/bin/sh', ['-c', command], {
      cwd: opts.cwd,
      env: sanitizeEnv(process.env, opts.env),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    const append = (cur: string, chunk: Buffer) => (cur.length >= max ? cur : cur + chunk.toString('utf8').slice(0, max - cur.length));
    child.stdout.on('data', (c: Buffer) => {
      stdout = append(stdout, c);
    });
    child.stderr.on('data', (c: Buffer) => {
      stderr = append(stderr, c);
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
    }, timeoutMs);
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({
        decision: result.decision,
        executed: true,
        exitCode: code,
        signal,
        stdout,
        stderr,
        reason: result.reason,
        result,
      });
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({
        decision: result.decision,
        executed: false,
        exitCode: null,
        stdout,
        stderr: err.message,
        reason: result.reason,
        result,
      });
    });
  });
}
