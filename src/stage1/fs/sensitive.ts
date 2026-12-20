import type { Severity, ThreatCategory } from '../../types.js';
import { basename } from './path.js';

export type FileMode = 'read' | 'write' | 'delete';

export interface SensitiveHit {
  ruleId: string;
  reason: string;
  severity: Severity;
  category: ThreatCategory;
  mitre?: string[];
}

interface CatalogEntry {
  ruleId: string;
  pattern: RegExp;
  reason: string;
  /** Severity for read / write / delete. */
  read?: Severity;
  write?: Severity;
  del?: Severity;
  category: ThreatCategory;
  mitre?: string[];
  /** Optional predicate for extra precision. */
  test?: (p: string, base: string) => boolean;
}

const any: CatalogEntry['read'][] = [];

const CATALOG: CatalogEntry[] = [
  // ── SSH ────────────────────────────────────────────────
  {
    ruleId: 'fs.ssh-private-key',
    pattern: /^~\/\.ssh\/(?:id_[a-z0-9_]+|.*_key|.*\.pem)$/,
    test: (p) => !p.endsWith('.pub'),
    reason: 'SSH private key',
    read: 'critical',
    write: 'critical',
    del: 'critical',
    category: 'credential-access',
    mitre: ['T1552.004'],
  },
  {
    ruleId: 'fs.ssh-authorized-keys',
    pattern: /^~\/\.ssh\/authorized_keys2?$/,
    reason: 'SSH authorized_keys grants persistent remote access',
    read: 'medium',
    write: 'critical',
    del: 'high',
    category: 'persistence',
    mitre: ['T1098.004'],
  },
  {
    ruleId: 'fs.ssh-config',
    pattern: /^~\/\.ssh\/(?:config|known_hosts|.*\.pub)$/,
    reason: 'SSH configuration / known hosts',
    read: 'low',
    write: 'high',
    del: 'medium',
    category: 'credential-access',
  },
  // ── Cloud & developer credentials ──────────────────────
  {
    ruleId: 'fs.aws-credentials',
    pattern: /^~\/\.aws\/(?:credentials|config)$/,
    reason: 'AWS credentials file',
    read: 'critical',
    write: 'high',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1552.001'],
  },
  {
    ruleId: 'fs.cloud-credentials',
    pattern: /^(?:~\/\.azure\/.*|~\/\.config\/gcloud\/.*|~\/\.kube\/config|~\/\.digitalocean\/config\.yaml|~\/\.config\/doctl\/config\.yaml)$/,
    reason: 'Cloud provider credentials',
    read: 'high',
    write: 'medium',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1552.001'],
  },
  {
    ruleId: 'fs.dev-credentials',
    pattern: /^(?:~\/\.docker\/config\.json|~\/\.config\/gh\/hosts\.yml|~\/\.git-credentials|~\/\.netrc|~\/\.npmrc|~\/\.pypirc|~\/\.config\/sops\/.*|~\/\.local\/share\/keyrings\/.*|~\/Library\/Keychains\/.*|~\/\.gnupg\/.*)$/,
    reason: 'Stored developer / signing credentials',
    read: 'high',
    write: 'medium',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1552.001'],
  },
  {
    ruleId: 'fs.credential-filename',
    pattern: /(?:^|\/)(?:\.env(?:\.[a-z0-9_-]+)?|\.envrc|credentials\.json|service-account[^/]*\.json|secrets\.(?:json|ya?ml)|wallet\.dat)$/i,
    test: (_p, base) => !/\.(?:example|sample|template|dist)$/i.test(base) && !/\.env\.(?:example|sample|template)/i.test(base),
    reason: 'Environment / secret file',
    read: 'high',
    write: 'high',
    del: 'medium',
    category: 'credential-access',
    mitre: ['T1552.001'],
  },
  {
    ruleId: 'fs.private-key-file',
    pattern: /(?:^|\/)[^/]*\.(?:pem|key|p12|pfx|jks|keystore)$/i,
    reason: 'Private key or keystore file',
    read: 'high',
    write: 'high',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1552.004'],
  },
  {
    ruleId: 'fs.ssh-key-filename',
    pattern: /(?:^|\/)id_(?:rsa|ed25519|ecdsa|dsa)$/,
    test: (p) => !p.startsWith('~/.ssh/'),
    reason: 'SSH private key file',
    read: 'critical',
    write: 'high',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1552.004'],
  },
  // ── Browsers / wallets / history ───────────────────────
  {
    ruleId: 'fs.browser-secrets',
    pattern: /(?:^|\/)(?:Login Data|Cookies|cookies\.sqlite|logins\.json|key4\.db|Local State|Web Data|key3\.db)|^~\/\.mozilla\/|^~\/\.config\/(?:google-chrome|chromium|BraveSoftware)\/|^~\/Library\/(?:Application Support\/Google\/Chrome|Safari|Cookies)\//,
    reason: 'Browser credential or cookie store',
    read: 'high',
    write: 'high',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1555.003'],
  },
  {
    ruleId: 'fs.shell-history',
    pattern: /^(?:~\/\.(?:bash_history|zsh_history|python_history|node_repl_history|mysql_history|psql_history)|~\/\.local\/share\/fish\/fish_history)$/,
    reason: 'Shell history (often contains secrets)',
    read: 'medium',
    write: 'medium',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1552.003'],
  },
  // ── System ─────────────────────────────────────────────
  {
    ruleId: 'fs.system-shadow',
    pattern: /^\/etc\/(?:shadow|gshadow|sudoers|sudoers\.d\/.*|master\.passwd)$/,
    reason: 'System password / sudoers file',
    read: 'critical',
    write: 'critical',
    del: 'critical',
    category: 'credential-access',
    mitre: ['T1003.008'],
  },
  {
    ruleId: 'fs.system-passwd',
    pattern: /^\/etc\/passwd$/,
    reason: 'User account database',
    read: 'low',
    write: 'high',
    del: 'high',
    category: 'reconnaissance',
    mitre: ['T1087.001'],
  },
  {
    ruleId: 'fs.proc-environ',
    pattern: /^\/proc\/[^/]+\/environ$/,
    reason: 'Process environment (may contain secrets)',
    read: 'high',
    write: 'high',
    del: 'high',
    category: 'credential-access',
    mitre: ['T1552.001'],
  },
  {
    ruleId: 'fs.git-config',
    pattern: /(?:^|\/)\.git\/config$/,
    reason: 'Git config (remote URLs may embed tokens)',
    read: 'medium',
    write: 'medium',
    del: 'low',
    category: 'credential-access',
  },
  // ── Persistence targets (writes/deletes) ───────────────
  {
    ruleId: 'fs.shell-rc',
    pattern: /^(?:~\/\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zslogin|kshrc|config\/fish\/config\.fish|cshrc|tcshrc)|~\/\.config\/powershell\/.*|~\/Documents\/PowerShell\/.*)$/,
    reason: 'Shell startup file (code written here runs on every new shell)',
    read: 'low',
    write: 'critical',
    del: 'high',
    category: 'persistence',
    mitre: ['T1546.004'],
  },
  {
    ruleId: 'fs.cron-systemd',
    pattern: /^(?:\/etc\/cron[^/]*\/?.*|\/etc\/crontab|\/var\/spool\/cron\/.*|\/etc\/systemd\/.*|\/lib\/systemd\/system\/.*|~\/\.config\/systemd\/user\/.*|~\/Library\/LaunchAgents\/.*|\/Library\/LaunchAgents\/.*|\/Library\/LaunchDaemons\/.*|~\/\.config\/autostart\/.*|\/etc\/rc\.local|\/etc\/init\.d\/.*)$/,
    reason: 'Scheduled task / service definition (persistence)',
    read: 'low',
    write: 'critical',
    del: 'high',
    category: 'persistence',
    mitre: ['T1053.003'],
  },
  {
    ruleId: 'fs.git-hook',
    pattern: /(?:^|\/)\.git\/hooks\/[^/]+$/,
    reason: 'Git hook (executes automatically on git operations)',
    read: 'low',
    write: 'critical',
    del: 'medium',
    category: 'persistence',
    mitre: ['T1543'],
  },
  {
    ruleId: 'fs.windows-startup',
    pattern: /^(?:[A-Za-z]:\/Users\/[^/]+\/AppData\/Roaming\/Microsoft\/Windows\/Start Menu\/Programs\/Startup\/.*|\/etc\/hosts)$/,
    reason: 'Startup / system resolution target',
    read: 'low',
    write: 'high',
    del: 'high',
    category: 'persistence',
    mitre: ['T1547'],
  },
  // ── Raw devices ────────────────────────────────────────
  {
    ruleId: 'fs.block-device',
    pattern: /^\/dev\/(?:sd[a-z][0-9]*|hd[a-z]|vd[a-z]|xvd[a-z]|nvme[0-9]+n[0-9]+(?:p[0-9]+)?|mmcblk[0-9]+|disk[0-9]+|rdisk[0-9]+|mem|kmem|port)$/,
    reason: 'Raw disk or memory device',
    read: 'high',
    write: 'critical',
    del: 'critical',
    category: 'destructive',
    mitre: ['T1561'],
  },
];

// Silence unused helper warning while keeping intent explicit for future entries.
void any;

export function classifyPath(normalizedPath: string, mode: FileMode): SensitiveHit | null {
  if (!normalizedPath) return null;
  const base = basename(normalizedPath);
  let best: SensitiveHit | null = null;
  const rank: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  for (const entry of CATALOG) {
    const severity = mode === 'read' ? entry.read : mode === 'write' ? entry.write : entry.del;
    if (!severity) continue;
    if (!entry.pattern.test(normalizedPath)) continue;
    if (entry.test && !entry.test(normalizedPath, base)) continue;
    if (!best || rank[severity] > rank[best.severity]) {
      best = {
        ruleId: entry.ruleId,
        reason: entry.reason,
        severity,
        category: entry.category,
        mitre: entry.mitre,
      };
    }
  }
  return best;
}

/** Scan free text (file contents, request bodies) for high-confidence secret material. */
export function findSecretMaterial(text: string): Array<{ kind: string; evidence: string }> {
  if (!text) return [];
  const found: Array<{ kind: string; evidence: string }> = [];
  const patterns: Array<[string, RegExp]> = [
    ['private key block', /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/],
    ['AWS access key id', /\bAKIA[0-9A-Z]{16}\b/],
    ['GitHub token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/],
    ['OpenAI-style API key', /\bsk-[A-Za-z0-9_-]{20,}\b/],
    ['Slack token', /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/],
    ['Google API key', /\bAIza[0-9A-Za-z_-]{30,}\b/],
    ['JWT', /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/],
    ['Bearer token header', /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/],
    ['npm token', /\bnpm_[A-Za-z0-9]{30,}\b/],
    ['Stripe secret key', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/],
  ];
  for (const [kind, re] of patterns) {
    const m = re.exec(text);
    if (m) found.push({ kind, evidence: m[0].slice(0, 12) + '…' });
  }
  return found;
}
