import { describe, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { appendAudit, readAudit, verifyAudit, GENESIS_HASH, type AuditRecord } from '../src/audit.js';

function record(overrides: Partial<AuditRecord> = {}): AuditRecord {
  return {
    traceId: 'tr_test',
    timestamp: '2026-12-20T00:00:00.000Z',
    kind: 'shell',
    decision: 'allow',
    risk: 0,
    reason: 'ok',
    canonical: 'git status',
    findings: [],
    engine: 'static-v1',
    aiUsed: false,
    durationMs: 1,
    mode: 'enforce',
    ...overrides,
  };
}

describe('hash-chained audit log', () => {
  it('returns an empty valid result for a missing file', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'cordon-audit-')), 'missing.jsonl');
    expect(verifyAudit(path)).toEqual({ ok: true, entries: 0 });
    expect(readAudit(path)).toEqual([]);
  });

  it('appends entries chained to the previous hash', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'cordon-audit-')), 'nested', 'audit.jsonl');
    const a = appendAudit(path, record());
    const b = appendAudit(path, record({ decision: 'block', risk: 95, canonical: 'rm -rf /' }));
    const c = appendAudit(path, record({ decision: 'confirm', risk: 45 }));
    expect(a.seq).toBe(0);
    expect(a.prevHash).toBe(GENESIS_HASH);
    expect(b.prevHash).toBe(a.hash);
    expect(c.prevHash).toBe(b.hash);
    expect(a.hash).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyAudit(path)).toEqual({ ok: true, entries: 3 });
    expect(readAudit(path).map((e) => e.decision)).toEqual(['allow', 'block', 'confirm']);
  });

  it('detects tampering with an entry', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'cordon-audit-')), 'audit.jsonl');
    appendAudit(path, record());
    appendAudit(path, record({ decision: 'block', risk: 95 }));
    appendAudit(path, record({ decision: 'confirm', risk: 45 }));
    const lines = readFileSync(path, 'utf8').trim().split('\n');
    const modified = JSON.parse(lines[1]);
    modified.risk = 0;
    lines[1] = JSON.stringify(modified);
    writeFileSync(path, lines.join('\n') + '\n');
    const v = verifyAudit(path);
    expect(v.ok).toBe(false);
    expect(v.brokenAt).toBe(1);
    expect(v.error).toContain('hash mismatch');
  });

  it('detects deleted entries (sequence gap) and malformed lines', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'cordon-audit-')), 'audit.jsonl');
    appendAudit(path, record());
    appendAudit(path, record());
    appendAudit(path, record());
    const lines = readFileSync(path, 'utf8').trim().split('\n');
    // remove the middle entry
    writeFileSync(path, [lines[0], lines[2]].join('\n') + '\n');
    const v = verifyAudit(path);
    expect(v.ok).toBe(false);
    expect(v.brokenAt).toBe(1);
    expect(v.error).toContain('sequence gap');

    writeFileSync(path, lines[0] + '\nnot-json\n');
    const v2 = verifyAudit(path);
    expect(v2.ok).toBe(false);
    expect(v2.error).toContain('not valid JSON');
  });
});
