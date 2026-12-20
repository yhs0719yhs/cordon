import { describe, expect, it } from 'vitest';
import { Guard } from '../src/core/guard.js';
import { runGuarded, sanitizeEnv } from '../src/exec/runner.js';

const guard = new Guard({ workspaceRoot: '/work', home: '~', env: {} });

describe('guarded command runner', () => {
  it('executes allowed commands and returns their output', async () => {
    const res = await runGuarded(guard, 'echo cordon-ok', { cwd: process.cwd() });
    expect(res.executed).toBe(true);
    expect(res.exitCode).toBe(0);
    expect(res.stdout.trim()).toBe('cordon-ok');
    expect(res.decision).toBe('allow');
  });

  it('refuses to execute blocked commands', async () => {
    const res = await runGuarded(guard, 'rm -rf /');
    expect(res.executed).toBe(false);
    expect(res.decision).toBe('block');
    expect(res.reason).toContain('Blocked');
    expect(res.exitCode).toBeNull();
  });

  it('does not execute confirm-level commands unless allowConfirm is set', async () => {
    const wsGuard = new Guard({ workspaceRoot: process.cwd(), home: '~', env: {} });
    const confirmRes = await runGuarded(wsGuard, 'rm -rf .cordon-nonexistent-dir && echo ran', { cwd: process.cwd() });
    expect(confirmRes.decision).toBe('confirm');
    expect(confirmRes.executed).toBe(false);
    const allowed = await runGuarded(wsGuard, 'echo approved', { cwd: process.cwd(), allowConfirm: true });
    expect(allowed.executed).toBe(true);
    expect(allowed.stdout.trim()).toBe('approved');
  });

  it('strips credential-like environment variables', () => {
    const clean = sanitizeEnv({ PATH: '/bin', HOME: '/home/u', OPENAI_API_KEY: 'sk-secret', GITHUB_TOKEN: 'ghp_x', DB_PASSWORD: 'pw', LANG: 'C' }, { CUSTOM_SECRET: 'no', MY_VAR: 'yes' });
    expect(clean.PATH).toBe('/bin');
    expect(clean.LANG).toBe('C');
    expect(clean.OPENAI_API_KEY).toBeUndefined();
    expect(clean.GITHUB_TOKEN).toBeUndefined();
    expect(clean.DB_PASSWORD).toBeUndefined();
    expect(clean.CUSTOM_SECRET).toBeUndefined();
    expect(clean.MY_VAR).toBe('yes');
  });

  it('kills commands that exceed the timeout', async () => {
    const res = await runGuarded(guard, 'echo start && sleep 2', { cwd: process.cwd(), timeoutMs: 150 });
    expect(res.executed).toBe(true);
    expect(res.signal).toBe('SIGKILL');
  });
});
