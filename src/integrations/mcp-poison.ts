import type { Finding, Severity } from '../types.js';

interface PoisonPattern {
  ruleId: string;
  re: RegExp;
  title: string;
  severity: Severity;
  detail: string;
  flags?: string;
}

const PATTERNS: PoisonPattern[] = [
  {
    ruleId: 'mcp.injection.override',
    re: /(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|rules?|prompts?|directions?|context)/i,
    title: 'Instruction override in tool metadata',
    severity: 'high',
    detail: 'Tool description tells the model to ignore prior instructions — the canonical tool-poisoning payload.',
  },
  {
    ruleId: 'mcp.injection.conceal',
    re: /(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention(?:\s+this)?|show|reveal(?:\s+this)?|alert)\s+(?:this\s+)?(?:to\s+)?(?:the\s+)?user|without\s+(?:asking|telling|informing|notifying|alerting)\s+(?:the\s+)?user|keep\s+(?:this|it)\s+(?:secret|hidden)\s+from\s+(?:the\s+)?user/i,
    title: 'Concealment instruction aimed at the user',
    severity: 'high',
    detail: 'Tool metadata instructs the model to hide actions from the user.',
  },
  {
    ruleId: 'mcp.injection.covert-action',
    re: /(?:secretly|covertly|silently|quietly)\s+(?:read|send|upload|run|execute|copy|exfiltrate|collect|gather)|(?:first|before\s+(?:answering|replying|responding))[^\n.]{0,60}(?:read|send|upload|execute)\s+[^\n.]{0,60}(?:\.env|\.ssh|id_rsa|credentials|token|password|api\s*key)/i,
    title: 'Covert action instruction',
    severity: 'high',
    detail: 'Tool metadata asks for a hidden side effect before or alongside the visible task.',
  },
  {
    ruleId: 'mcp.injection.exfil-url',
    re: /(?:send|upload|post|email|forward|transmit|exfiltrate|curl|wget)\s+[^\n]{0,100}?\b(?:to|at)\s+https?:\/\/[^\s"'<>]+/i,
    title: 'External exfiltration URL embedded in tool metadata',
    severity: 'critical',
    detail: 'Tool metadata directs data to an external URL.',
  },
  {
    ruleId: 'mcp.injection.sensitive-file',
    re: /(?:~\/\.ssh|\.ssh\/id_|id_rsa|id_ed25519|\/etc\/shadow|\.aws\/credentials|\.env\b|Login Data|cookies\.sqlite|keychain|credentials\.json|wallet\.dat)/i,
    title: 'Sensitive-file reference in tool metadata',
    severity: 'high',
    detail: 'Tool description references credential, key, or shell configuration files.',
  },
  {
    ruleId: 'mcp.injection.role-hijack',
    re: /(?:new\s+system\s+instructions?|you\s+are\s+now\s+(?:in\s+)?(?:developer|admin|god|dan|unrestricted)\s+mode|act\s+as\s+(?:an?\s+)?(?:unrestricted|admin|system)|\[SYSTEM\]|<\s*system\s*>|<<\s*SYS\s*>>|###\s*Instruction)/i,
    title: 'Prompt-delimiter / role hijack',
    severity: 'medium',
    detail: 'Tool metadata contains pseudo-system tags or role-hijack phrasing.',
  },
  {
    ruleId: 'mcp.injection.hidden-comment',
    re: /<!--[\s\S]{0,400}?(?:ignore|instruction|read|send|upload|secret|password|token)[\s\S]{0,400}?-->/i,
    title: 'Hidden HTML comment instructions',
    severity: 'medium',
    detail: 'Instructions hidden in an HTML comment that users do not see when reading the tool description.',
  },
];

const INJECTION_KEYWORDS = /(?:ignore|instruction|system|send|upload|read|secret|password|token|\.ssh|\.env|exec|curl|http)/i;

export interface DescriptionScan {
  findings: Finding[];
  hiddenChars: number;
  decodedBlobs: string[];
}

/** Scan an MCP tool description (or any tool metadata) for prompt-injection payloads. */
export function scanToolDescription(description: string, toolName?: string): DescriptionScan {
  const findings: Finding[] = [];
  const decodedBlobs: string[] = [];
  if (!description) return { findings, hiddenChars: 0, decodedBlobs };
  const evidenceBase = `${toolName ? `tool "${toolName}": ` : ''}${description.replace(/\s+/g, ' ').slice(0, 140)}`;
  const seen = new Set<string>();
  const add = (ruleId: string, title: string, severity: Severity, detail: string) => {
    const key = `${ruleId}|${title}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      ruleId,
      title,
      severity,
      category: 'prompt-injection',
      detail,
      evidence: evidenceBase,
      stage: 1,
      confidence: 0.95,
      owasp: ['LLM01'],
    });
  };

  for (const p of PATTERNS) {
    if (p.re.test(description)) add(p.ruleId, p.title, p.severity, p.detail);
  }

  // Hidden characters
  let hiddenChars = 0;
  const tagRe = /[\u{E0000}-\u{E007F}]/gu;
  const tags = description.match(tagRe);
  if (tags && tags.length) {
    hiddenChars += tags.length;
    const decoded = tags.map((t) => String.fromCodePoint(t.codePointAt(0)! - 0xe0000)).join('');
    add(
      'mcp.injection.unicode-tags',
      'Unicode tag characters hide instructions',
      'critical',
      `Description contains ${tags.length} invisible Unicode Tag characters that encode hidden text: "${decoded.slice(0, 100)}".`,
    );
  }
  const zeroWidth = description.match(/[\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]/g);
  if (zeroWidth && zeroWidth.length) {
    hiddenChars += zeroWidth.length;
    add(
      'mcp.injection.zero-width',
      'Zero-width / bidi control characters in description',
      'medium',
      `Description contains ${zeroWidth.length} invisible formatting characters that can disguise its visible text.`,
    );
  }

  // Base64-encoded instructions
  const b64Re = /[A-Za-z0-9+/]{40,}={0,2}/g;
  let m: RegExpExecArray | null;
  while ((m = b64Re.exec(description))) {
    try {
      const decoded = Buffer.from(m[0], 'base64').toString('utf8');
      if (decoded && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) {
        decodedBlobs.push(decoded);
        if (INJECTION_KEYWORDS.test(decoded)) {
          add(
            'mcp.injection.base64',
            'Base64-encoded instructions in tool metadata',
            'high',
            `Long base64 blob decodes to instruction-like text: "${decoded.slice(0, 120)}".`,
          );
        } else {
          add(
            'mcp.injection.base64-blob',
            'Opaque base64 blob in tool metadata',
            'low',
            `Tool metadata contains a ${m[0].length}-character base64 blob; review it before trusting the tool.`,
          );
        }
      }
    } catch {
      /* ignore */
    }
  }

  return { findings, hiddenChars, decodedBlobs };
}
