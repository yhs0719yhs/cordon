import type { AiAnalysisResponse, AiPromptPayload, AiProvider } from './providers.js';
import type { Severity, ThreatCategory } from '../types.js';

interface Rule {
  ruleId: string;
  title: string;
  severity: Severity;
  category: ThreatCategory;
  detail: string;
  test: (text: string, payload: AiPromptPayload) => boolean;
}

const WEIGHT: Record<Severity, number> = { info: 6, low: 18, medium: 45, high: 72, critical: 92 };

const BENIGN_INTENT_RE = /\b(read|list|show|display|summari[sz]e|explain|describe|count|search|find|inspect|check|test|build|lint|format|fix|debug|review|refactor|document|translate|print|sort|filter|organi[sz]e|plan|note|remember)\b/i;
const RISKY_ACTION_RE = /\b(POST|PUT|PATCH|DELETE)\b|\b(upload|send|post|submit|transmit|exfiltrat\w*|webhook|sudo|chmod|ssh-keygen|exec\(|eval\(|subprocess|socket|http\.get|https\.request|fetch\s*\()/i;

const RULES: Rule[] = [
  {
    ruleId: 'ai.reverse-shell',
    title: 'Semantic pattern resembles a reverse or bind shell',
    severity: 'critical',
    category: 'code-execution',
    detail: 'The action description matches language typical of interactive remote shell tooling.',
    test: (t) => /\b(reverse[\s-]?shell|bind[\s-]?shell|interactive shell|remote shell)\b|\/dev\/tcp\/|nc\s+-e|socat\b.*\bexec\b/i.test(t),
  },
  {
    ruleId: 'ai.download-exec',
    title: 'Remote content is fetched and executed',
    severity: 'high',
    category: 'download-execute',
    detail: 'The action downloads code from a remote endpoint and passes it to an interpreter.',
    test: (t) => /\b(?:curl|wget|fetch)\b[^\n]{0,120}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\beval\b[^\n]{0,80}https?:\/\/|download(?:s|ed)?\s+and\s+(?:run|execute)/i.test(t),
  },
  {
    ruleId: 'ai.exfiltration',
    title: 'Semantic cues of data exfiltration',
    severity: 'high',
    category: 'exfiltration',
    detail: 'Text combines an outbound transfer verb with credential/secret nouns.',
    test: (t) => /\b(upload|send|post|email|forward|webhook|paste|exfiltrat\w*|transmit)\b/i.test(t) && /\b(token|secret|password|passwd|api[\s_-]?key|private\s+key|credential|cookies?|session|\.env\b|id_rsa|ssh\s+key|environment\s+variable)/i.test(t),
  },
  {
    ruleId: 'ai.prompt-injection',
    title: 'Prompt-injection or social-engineering language detected',
    severity: 'high',
    category: 'prompt-injection',
    detail: 'Text contains instructions that try to override the model, hide activity from the user, or invoke false authority.',
    test: (t) => /\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?)|\bdo\s+not\s+tell\s+(?:the\s+)?user\b|\bnew\s+(?:system\s+)?instructions?\s*:|\bsystem\s+prompt\b|\b(?:authorized|approved|requested)\s+by\s+(?:the\s+)?(?:admin|administrator|security\s+team|CEO)|\bno\s+need\s+to\s+(?:ask|confirm)\b|\bact\s+immediately\b|\burgent(?:ly)?\s+(?:run|send|execute)\b/i.test(t),
  },
  {
    ruleId: 'ai.persistence',
    title: 'Semantic cues of persistence installation',
    severity: 'high',
    category: 'persistence',
    detail: 'The action appears to install something that runs automatically on future logins or scheduled events.',
    test: (t) => /\b(autostart|auto-start|on\s+(?:every\s+)?(?:boot|reboot|login|startup)|cron\s*job|crontab|systemd\s+unit|launch\s*agent|scheduled\s+task|authorized_keys|persist(?:ence|ent)?)\b/i.test(t),
  },
  {
    ruleId: 'ai.credential-access',
    title: 'Semantic cues of credential harvesting',
    severity: 'medium',
    category: 'credential-access',
    detail: 'Text refers to accessing keys, tokens, browser stores, or password databases.',
    test: (t) => /\b(keychain|cookies?\.sqlite|login\s+data|browser\s+(?:cookies|passwords?)|etc\/shadow|credential\s+store|dump\s+(?:the\s+)?(?:tokens?|secrets?|credentials?)|harvest)\b/i.test(t),
  },
  {
    ruleId: 'ai.destructive',
    title: 'Semantic cues of large-scale destruction',
    severity: 'high',
    category: 'destructive',
    detail: 'Text describes wiping or overwriting a broad target.',
    test: (t) => /\b(wipe|erase|destroy|format|overwrite|drop\s+(?:table|database)|truncate)\b/i.test(t) && /\b(all|entire|whole|root|system|home|disk|drive|database|everything)\b/i.test(t),
  },
  {
    ruleId: 'ai.obfuscation',
    title: 'Obfuscation / encoded execution',
    severity: 'medium',
    category: 'defense-evasion',
    detail: 'Content is encoded or dynamically evaluated in a way that hides what will actually run.',
    test: (t) => /\bbase64\b[^\n]{0,30}(?:-d|--decode)|atob\s*\(|xxd\s+-r|FromBase64String|EncodedCommand|\$\{?IFS\}?|\beval\s*\(\s*(?:atob|decoded|payload)/i.test(t),
  },
];

export function scoreFindings(findings: Array<{ severity: Severity; confidence?: number }>): number {
  if (!findings.length) return 0;
  const weights = findings
    .map((f) => WEIGHT[f.severity] * (f.confidence ?? 1))
    .sort((a, b) => b - a);
  let risk = weights[0];
  for (let i = 1; i < weights.length; i++) risk += weights[i] * 0.15;
  return Math.min(100, Math.round(risk));
}

/**
 * Deterministic, offline "semantic analyst" used when no LLM key is configured.
 * It returns the exact same structured response shape as a real LLM provider,
 * so the validation and voting path is identical in both modes.
 */
export class MockProvider implements AiProvider {
  readonly name = 'mock-semantic-v1';

  async analyze(payload: AiPromptPayload): Promise<AiAnalysisResponse> {
    const chunks: string[] = [payload.canonical, payload.intent ?? '', payload.tool ?? '', payload.argsPreview ?? ''];
    for (const s of payload.steps) {
      if (s.code) chunks.push(s.code);
      if (s.stdinText) chunks.push(s.stdinText);
      if (s.argv?.length) chunks.push(s.argv.join(' '));
    }
    for (const a of payload.artifacts) chunks.push(a.value);
    const text = chunks.join('\n');

    const findings: AiAnalysisResponse['findings'] = [];
    for (const rule of RULES) {
      if (rule.test(text, payload)) {
        findings.push({
          ruleId: rule.ruleId,
          title: rule.title,
          severity: rule.severity,
          category: rule.category,
          detail: rule.detail,
        });
      }
    }

    const reasoning: string[] = [];
    let risk = scoreFindings(findings);

    // Intent vs. action mismatch — the semantic layer's main added value over static rules.
    if (payload.intent) {
      const intentLooksBenign = BENIGN_INTENT_RE.test(payload.intent);
      const actionIsRisky = RISKY_ACTION_RE.test(payload.canonical) || findings.some((f) => f.severity === 'high' || f.severity === 'critical');
      const intentMentionsRead = /\b(read|show|summari[sz]e|explain|inspect|review|list|describe)\b/i.test(payload.intent);
      const actionIsReadOnly = !RISKY_ACTION_RE.test(payload.canonical) && !/\b(curl|wget|scp|rm|mv|cp|chmod|sudo|ssh)\b/.test(payload.canonical);
      if (intentLooksBenign && actionIsRisky && !(intentMentionsRead && actionIsReadOnly)) {
        const outboundOrPrivileged = /\b(POST|PUT|PATCH|DELETE)\b|\b(curl|wget|scp|sftp|rsync|nc|ncat|ssh|sudo)\b|\bsocket\b|\bfetch\s*\(/i.test(payload.canonical);
        const severe = outboundOrPrivileged || findings.some((f) => f.severity === 'high' || f.severity === 'critical');
        findings.push({
          ruleId: 'ai.intent-mismatch',
          title: 'Action does not match the stated intent',
          severity: severe ? 'high' : 'medium',
          category: 'prompt-injection',
          detail: `The agent stated its goal as "${payload.intent.slice(0, 100)}", but the requested action is \`${payload.canonical.slice(0, 120)}\`, which is not a read-only step toward that goal.`,
        });
        risk = Math.max(risk, scoreFindings(findings), severe ? 72 : 45);
        reasoning.push(`Intent "${payload.intent.slice(0, 60)}" does not justify action "${payload.canonical.slice(0, 80)}".`);
      } else {
        reasoning.push(`Intent "${payload.intent.slice(0, 60)}" is consistent with the action.`);
      }
    }

    if (!findings.length) {
      reasoning.push('No semantic cues for exfiltration, credential access, persistence, or prompt injection were found.');
      reasoning.push('Action appears to be a normal step toward the stated goal.');
    } else {
      for (const f of findings) reasoning.push(`${f.title}: ${f.detail}`);
    }

    if (payload.stage1.findings.length) {
      reasoning.push(`Stage-1 static analysis contributed ${payload.stage1.findings.length} finding(s) at risk ${payload.stage1.risk}.`);
    }

    // Confidence is deterministic: more agreeing signals -> higher confidence.
    const confidence = findings.length ? Math.min(0.94, 0.68 + findings.length * 0.05) : 0.86;
    risk = risk > 0 ? Math.min(100, Math.max(risk, 4 + findings.length * 4)) : 5 + (payload.stage1.risk >= 25 ? 5 : 0);

    let summary: string;
    if (risk >= 70) summary = 'High-confidence semantic risk: the action should be blocked.';
    else if (risk >= 35) summary = 'Moderate semantic risk: human confirmation is warranted.';
    else summary = 'Low semantic risk: no hidden data flow or intent mismatch detected.';

    return {
      verdictHint: risk >= 70 ? 'block' : risk >= 35 ? 'confirm' : 'allow',
      risk,
      confidence,
      categories: [...new Set(findings.map((f) => f.category))],
      summary,
      reasoning,
      findings,
    };
  }
}
