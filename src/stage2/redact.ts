/** Remove credential material from text before it leaves the machine for an external LLM. */

export interface RedactionResult {
  text: string;
  counts: Record<string, number>;
  total: number;
}

const RULES: Array<{ kind: string; re: RegExp; replacement: string }> = [
  {
    kind: 'private-key',
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED:private-key]',
  },
  { kind: 'github-token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replacement: '[REDACTED:github-token]' },
  { kind: 'aws-key', re: /\bAKIA[0-9A-Z]{16}\b|\bASIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED:aws-key]' },
  { kind: 'api-key', re: /\bsk-[A-Za-z0-9_-]{20,}\b|\bxox[abposr]-[A-Za-z0-9-]{10,}\b|\bAIza[0-9A-Za-z_-]{30,}\b|\bnpm_[A-Za-z0-9]{30,}\b/g, replacement: '[REDACTED:api-key]' },
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/g, replacement: '[REDACTED:jwt]' },
  { kind: 'bearer', re: /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/g, replacement: 'Bearer [REDACTED]' },
  {
    kind: 'assignment-secret',
    re: /\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*(['"]?)([^\s'"&]{6,})\2/gi,
    replacement: '$1=[REDACTED]',
  },
];

export function redactForModel(text: string): RedactionResult {
  let out = text;
  const counts: Record<string, number> = {};
  let total = 0;
  for (const rule of RULES) {
    out = out.replace(rule.re, (...args) => {
      const m = args[0] as string;
      // Do not redact placeholder text that is already a marker.
      if (m.includes('[REDACTED')) return m;
      counts[rule.kind] = (counts[rule.kind] ?? 0) + 1;
      total++;
      // Support $1 backreference replacement for the assignment rule.
      return rule.replacement.replace(/\$(\d)/g, (_x, d) => {
        const idx = Number(d);
        return String(args[idx] ?? '');
      });
    });
  }
  return { text: out, counts, total };
}
