import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Decision, ToolKind } from './types.js';

export interface AuditRecord {
  traceId: string;
  timestamp: string;
  kind: ToolKind;
  decision: Decision;
  wouldBe?: Decision;
  risk: number;
  reason: string;
  canonical: string;
  findings: Array<{ ruleId: string; severity: string; stage: number }>;
  engine: string;
  aiUsed: boolean;
  durationMs: number;
  mode: string;
}

export interface AuditEntry extends AuditRecord {
  seq: number;
  prevHash: string;
  hash: string;
}

export const GENESIS_HASH = '0'.repeat(64);

function computeHash(entry: Omit<AuditEntry, 'hash'>): string {
  const payload = JSON.stringify({
    seq: entry.seq,
    ts: entry.timestamp,
    traceId: entry.traceId,
    kind: entry.kind,
    decision: entry.decision,
    wouldBe: entry.wouldBe ?? null,
    risk: entry.risk,
    canonical: entry.canonical,
    findings: entry.findings,
    engine: entry.engine,
    aiUsed: entry.aiUsed,
    prevHash: entry.prevHash,
  });
  return createHash('sha256').update(payload).digest('hex');
}

export function readAudit(filePath: string): AuditEntry[] {
  if (!existsSync(filePath)) return [];
  const text = readFileSync(filePath, 'utf8');
  const out: AuditEntry[] = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      out.push(JSON.parse(line) as AuditEntry);
    } catch {
      /* skip malformed line; verifyAudit reports it */
    }
  }
  return out;
}

/** Append a decision to a tamper-evident (hash-chained) JSONL audit log. */
export function appendAudit(filePath: string, record: AuditRecord): AuditEntry {
  const existing = readAudit(filePath);
  const last = existing[existing.length - 1];
  const seq = last ? last.seq + 1 : 0;
  const prevHash = last ? last.hash : GENESIS_HASH;
  const base: Omit<AuditEntry, 'hash'> = { seq, ...record, prevHash };
  const entry: AuditEntry = { ...base, hash: computeHash(base) };
  mkdirSync(dirname(filePath), { recursive: true });
  appendFileSync(filePath, JSON.stringify(entry) + '\n', 'utf8');
  return entry;
}

export interface AuditVerification {
  ok: boolean;
  entries: number;
  brokenAt?: number;
  error?: string;
}

/** Recompute the hash chain and report the first index where the log was altered. */
export function verifyAudit(filePath: string): AuditVerification {
  if (!existsSync(filePath)) return { ok: true, entries: 0 };
  const lines = readFileSync(filePath, 'utf8').split('\n').filter((l) => l.trim());
  let prev = GENESIS_HASH;
  for (let i = 0; i < lines.length; i++) {
    let entry: AuditEntry;
    try {
      entry = JSON.parse(lines[i]) as AuditEntry;
    } catch {
      return { ok: false, entries: lines.length, brokenAt: i, error: 'line is not valid JSON' };
    }
    if (entry.seq !== i) return { ok: false, entries: lines.length, brokenAt: i, error: `sequence gap (expected ${i}, got ${entry.seq})` };
    if (entry.prevHash !== prev) return { ok: false, entries: lines.length, brokenAt: i, error: 'prevHash does not match previous entry' };
    const { hash, ...rest } = entry;
    const expected = computeHash(rest);
    if (hash !== expected) return { ok: false, entries: lines.length, brokenAt: i, error: 'entry hash mismatch (record was modified)' };
    prev = hash;
  }
  return { ok: true, entries: lines.length };
}
