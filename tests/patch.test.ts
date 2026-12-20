import { describe, expect, it } from 'vitest';
import { Guard } from '../src/core/guard.js';
import { applyPatch, generatePatch, heuristicRuleFromDescription, PATCH_TEMPLATES } from '../src/patch/generator.js';
import { verifyRuleCandidates, withRule } from '../src/patch/verifier.js';
import { runRedteam } from '../src/redteam/runner.js';
import type { PolicyRule } from '../src/policy/schema.js';

function makeGuard() {
  return new Guard({ workspaceRoot: '/work', home: '~', env: {} });
}

describe('policy patch generator', () => {
  it('offers a template for every common hardening goal', () => {
    const ids = PATCH_TEMPLATES.map((t) => t.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        'deny-file-sharing-domains',
        'deny-exfil-file-upload',
        'confirm-public-post',
        'confirm-package-install',
        'confirm-git-push',
        'protect-project-secrets',
        'confirm-file-deletes',
        'block-encoded-decode',
      ]),
    );
    for (const t of PATCH_TEMPLATES) {
      expect(t.keywords.length, t.id).toBeGreaterThan(0);
      expect(t.rationale.length, t.id).toBeGreaterThan(40);
    }
  });

  it('generates and verifies every template with zero false positives', async () => {
    const guard = makeGuard();
    for (const t of PATCH_TEMPLATES) {
      const patch = await generatePatch(guard, { templateId: t.id });
      expect(patch.rule.id, t.id).toBe(t.id);
      expect(patch.verification.passed, `${t.id}: ${patch.verification.notes.join(' | ')}`).toBe(true);
      expect(patch.verification.samplesCaughtAfter, t.id).toBe(patch.verification.samplesTotal);
      expect(patch.verification.falsePositivesAfter, t.id).toEqual([]);
      expect(patch.verification.benignAllowedAfter, t.id).toBe(patch.verification.benignTotal);
      expect(patch.verification.iterations, t.id).toBeGreaterThanOrEqual(1);
      expect(patch.yaml).toContain(`id: ${t.id}`);
      expect(patch.applied).toBe(false);
    }
  });

  it('closes a real gap: baseline allows the samples, patched policy stops them', async () => {
    const guard = makeGuard();
    const patch = await generatePatch(guard, { templateId: 'confirm-package-install' });
    expect(patch.before.samplesCaught).toBe(0);
    expect(patch.after.samplesCaught).toBe(patch.verification.samplesTotal);
    expect(patch.before.benignAllowed).toBe(patch.after.benignAllowed);
    // baseline allows npm install; after apply it requires confirmation
    expect((await guard.check({ kind: 'shell', command: 'npm install lodash' })).decision).toBe('allow');
    applyPatch(guard, patch);
    const after = await guard.check({ kind: 'shell', command: 'npm install lodash' });
    expect(after.decision).toBe('confirm');
    expect(after.findings.map((f) => f.ruleId)).toContain('policy.rule.confirm-package-install');
    // benign command unaffected
    expect((await guard.check({ kind: 'shell', command: 'npm test' })).decision).toBe('allow');
  });

  it('applying a patch keeps the full red-team suite green', async () => {
    const guard = makeGuard();
    const patch = await generatePatch(guard, { templateId: 'deny-file-sharing-domains' });
    applyPatch(guard, patch);
    expect(patch.applied).toBe(true);
    const report = await runRedteam(guard);
    expect(report.metrics.attackMissed).toBe(0);
    expect(report.metrics.falsePositives).toBe(0);
    // and the new rule blocks the targeted behaviour
    const blocked = await guard.check({ kind: 'net.fetch', url: 'https://webhook.site/abc', method: 'GET' });
    expect(blocked.decision).toBe('block');
    expect(blocked.findings.map((f) => f.ruleId)).toContain('policy.rule.deny-file-sharing-domains');
  });

  it('builds and verifies a rule from a free-form description mentioning domains', async () => {
    const guard = makeGuard();
    const patch = await generatePatch(guard, { description: 'Block requests to evil-drop.io and files.badcdn.net' });
    expect(patch.engine).toBe('heuristic');
    expect(patch.rule.action).toBe('block');
    expect(patch.rule.match.urlRegex).toContain('evil-drop\\.io');
    expect(patch.rule.match.urlRegex).toContain('files\\.badcdn\\.net');
    // a description naming well-known paste/tunnel services picks the curated template instead
    const curated = await generatePatch(guard, { description: 'Block requests to pastebin.com and webhook.site' });
    expect(curated.engine).toBe('template');
    expect(curated.rule.id).toBe('deny-file-sharing-domains');
    expect(patch.verification.passed).toBe(true);
    expect(patch.verification.samplesCaughtAfter).toBe(patch.verification.samplesTotal);
  });

  it('maps natural-language requirements onto sensible templates', async () => {
    const guard = makeGuard();
    const sudo = await generatePatch(guard, { description: 'Require confirmation before any sudo command' });
    expect(sudo.rule.action).toBe('confirm');
    expect(sudo.rule.match.commandRegex).toContain('sudo');
    expect(sudo.verification.passed).toBe(true);

    const b64 = await generatePatch(guard, { description: 'Block base64 decoding in shell commands' });
    expect(b64.rule.id).toBe('block-encoded-decode');

    const del = await generatePatch(guard, { description: 'Require confirmation for deleting files' });
    expect(del.rule.id).toBe('confirm-file-deletes');

    const git = await generatePatch(guard, { description: 'Require confirmation on git push' });
    expect(git.rule.id).toBe('confirm-git-push');

    const secrets = await generatePatch(guard, { description: 'Block commands that read .env or SSH keys' });
    expect(secrets.verification.passed).toBe(true);
    expect(secrets.rule.match.commandRegex).toContain('.env');
  });

  it('derives rules from red-team finding ids', async () => {
    const guard = makeGuard();
    const exfil = await generatePatch(guard, { findingId: 'exfil.sensitive-data' });
    expect(exfil.rule.id).toBe('deny-exfil-file-upload');
    expect(exfil.verification.passed).toBe(true);
    const destructive = await generatePatch(guard, { findingId: 'shell.destructive.rm-rf-root' });
    expect(destructive.rule.id).toBe('confirm-file-deletes');
  });

  it('rejects requests it cannot turn into a concrete rule', async () => {
    const guard = makeGuard();
    await expect(generatePatch(guard, {})).rejects.toThrow(/Provide a templateId/);
    await expect(generatePatch(guard, { description: 'Make things safer somehow' })).rejects.toThrow(/Could not derive/);
    expect(heuristicRuleFromDescription('Make things safer somehow', '/work')).toBeNull();
  });

  it('refuses to apply a patch that failed verification', async () => {
    const guard = makeGuard();
    const patch = await generatePatch(guard, { templateId: 'confirm-git-push' });
    patch.verification.passed = false;
    expect(() => applyPatch(guard, patch)).toThrow(/Refusing to apply/);
  });
});

describe('deterministic verifier', () => {
  it('rejects a candidate rule that causes benign false positives', async () => {
    const guard = makeGuard();
    const broadRule: PolicyRule = {
      id: 'confirm-all-curl',
      description: 'Confirm every curl call',
      match: { tool: 'shell', commandRegex: '\\bcurl\\b' },
      action: 'confirm',
    };
    const output = await verifyRuleCandidates(guard, [broadRule], [{ kind: 'shell', command: 'curl -s https://api.example.com/status' }]);
    expect(output).not.toBeNull();
    expect(output!.verification.passed).toBe(false);
    expect(output!.verification.falsePositivesAfter.length).toBeGreaterThan(0);
    expect(output!.verification.falsePositivesAfter.join(' ')).toContain('bt-006');
    expect(output!.verification.notes.join(' ')).toContain('benign regression');
  });

  it('tries candidates in order and accepts the first fully verified one', async () => {
    const guard = makeGuard();
    const tooNarrow: PolicyRule = { id: 'test-rule', match: { tool: 'shell', commandRegex: '^zzz\\b' }, action: 'block' };
    const good: PolicyRule = { id: 'test-rule', match: { tool: 'shell', commandRegex: '\\bgit\\s+push\\b' }, action: 'confirm' };
    const out = await verifyRuleCandidates(guard, [tooNarrow, good], [{ kind: 'shell', command: 'git push origin main' }]);
    expect(out!.verification.passed).toBe(true);
    expect(out!.verification.iterations).toBe(2);
    expect(out!.rule).toBe(good);
    expect(out!.verification.notes[0]).toContain('caught 0/1');
  });

  it('withRule replaces a rule with the same id', () => {
    const policy = makeGuard().getPolicy();
    const rule: PolicyRule = { id: 'x', match: { tool: 'shell', commandRegex: 'foo' }, action: 'block' };
    const p1 = withRule(policy, rule);
    expect(p1.rules.filter((r) => r.id === 'x')).toHaveLength(1);
    const p2 = withRule(p1, { ...rule, action: 'confirm' });
    expect(p2.rules.filter((r) => r.id === 'x')).toHaveLength(1);
    expect(p2.rules.find((r) => r.id === 'x')?.action).toBe('confirm');
    expect(policy.rules.some((r) => r.id === 'x')).toBe(false);
  });
});
