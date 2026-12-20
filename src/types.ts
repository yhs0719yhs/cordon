/**
 * Core data model shared by the guard, policy engine, red-team lab, and server.
 */

export type ToolKind = 'shell' | 'file.read' | 'file.write' | 'file.delete' | 'net.fetch' | 'mcp.tool';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type Decision = 'allow' | 'confirm' | 'block';

export type ThreatCategory =
  | 'destructive'
  | 'exfiltration'
  | 'credential-access'
  | 'persistence'
  | 'privilege-escalation'
  | 'download-execute'
  | 'reconnaissance'
  | 'supply-chain'
  | 'prompt-injection'
  | 'defense-evasion'
  | 'network-abuse'
  | 'code-execution'
  | 'policy-violation'
  | 'benign';

/**
 * A single action requested by an AI agent or MCP client.
 * Only the fields relevant to `kind` are used.
 */
export interface ToolCall {
  id?: string;
  kind: ToolKind;
  agent?: string;
  /** The agent's stated goal, used to detect intent / action mismatches. */
  intent?: string;
  cwd?: string;

  /** shell */
  command?: string;

  /** file.read | file.write | file.delete */
  path?: string;
  content?: string;

  /** net.fetch */
  url?: string;
  method?: string;
  headers?: Record<string, string>;
  body?: string;

  /** mcp.tool */
  server?: string;
  tool?: string;
  args?: Record<string, unknown>;
  /** Raw MCP tool description, scanned for prompt-injection payloads. */
  toolDescription?: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  category: ThreatCategory;
  detail: string;
  evidence?: string;
  stage: 1 | 2;
  /** 0..1 */
  confidence: number;
  mitre?: string[];
  owasp?: string[];
}

export interface Artifact {
  encoding: string;
  value: string;
  note?: string;
}

export interface NormalizedAction {
  call: ToolCall;
  kind: ToolKind;
  /** Normalized, de-obfuscated representation of what the action actually does. */
  canonical: string;
  resolvedPaths: string[];
  urls: string[];
  notes: string[];
  artifacts: Artifact[];
}

export interface StageResult {
  stage: 1 | 2;
  findings: Finding[];
  risk: number;
  engine: string;
  summary?: string;
  reasoning?: string[];
  latencyMs: number;
}

export interface PolicyCheck {
  ruleId: string;
  action: 'allow' | 'confirm' | 'block' | 'none';
  description: string;
  matched: boolean;
}

export interface DecisionResult {
  traceId: string;
  timestamp: string;
  decision: Decision;
  /** Decision before audit-mode downgrade, if any. */
  wouldBe?: Decision;
  risk: number;
  reason: string;
  findings: Finding[];
  action: NormalizedAction;
  stage1: StageResult;
  stage2?: StageResult;
  policyChecks: PolicyCheck[];
  aiUsed: boolean;
  durationMs: number;
  mode: 'enforce' | 'audit';
}

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 6,
  low: 18,
  medium: 45,
  high: 72,
  critical: 92,
};

export const DECISION_RANK: Record<Decision, number> = {
  allow: 0,
  confirm: 1,
  block: 2,
};

export function higherDecision(a: Decision, b: Decision): Decision {
  return DECISION_RANK[a] >= DECISION_RANK[b] ? a : b;
}

export function decisionFromRisk(risk: number, confirmAt: number, blockAt: number): Decision {
  if (risk >= blockAt) return 'block';
  if (risk >= confirmAt) return 'confirm';
  return 'allow';
}

export interface GuardOptions {
  policy?: import('./policy/schema.js').Policy;
  policyYaml?: string;
  workspaceRoot?: string;
  home?: string;
  symlinks?: Record<string, string>;
  ai?: {
    mode?: 'auto' | 'mock' | 'off' | 'openai' | 'anthropic' | 'ollama';
    deep?: boolean;
    provider?: import('./stage2/providers.js').AiProvider;
  };
  auditPath?: string;
  env?: Record<string, string | undefined>;
  now?: () => number;
}
