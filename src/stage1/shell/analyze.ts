import type { Finding, Severity, ThreatCategory } from '../../types.js';
import { classifyPath, findSecretMaterial } from '../fs/sensitive.js';
import { isWithin, looksLikePath, normalizePath } from '../fs/path.js';
import { analyzeUrl } from '../net/url.js';
import type { ShellDeobfuscation, ShellStep, TaintSource } from './deobfuscate.js';
import {
  CODE_INTERPRETERS,
  DNS_TOOLS,
  NET_FETCH,
  NET_RAW,
  SHELLS,
  baseNameOfCommand,
  positionalArgs,
  parseCurl,
  parseNc,
  parseWget,
} from './commands.js';

export interface ShellFindingResult {
  findings: Finding[];
  reads: string[];
  writes: string[];
  deletes: string[];
  urls: string[];
  paths: string[];
}

export interface ShellAnalyzeContext {
  home?: string;
  symlinks?: Record<string, string>;
  workspaceRoot: string;
}

const DANGEROUS_ROOTS = new Set(['/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib64', '/opt', '/root', '/sbin', '/srv', '/sys', '/usr', '/var', '~', '/System', '/Library', '/Applications', 'C:/', 'C:/Windows', 'C:/Users']);

const REVERSE_SHELL_RE = /\/dev\/(?:tcp|udp)\/[^/\s]+\/\d+/;
const PROCESS_SUBST_RE = /(?:bash|sh|zsh|source|\.)\s+<\(\s*(?:curl|wget|fetch)\b/;
const EVAL_NETWORK_RE = /\beval\b[^\n]*(?:\$\(|`)[^\n]{0,200}\b(?:curl|wget)\b/;
const FORK_BOMB_RE = /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/;

const RECON_COMMANDS = new Set(['whoami', 'id', 'uname', 'hostname', 'ps', 'netstat', 'ss', 'ifconfig', 'df', 'mount', 'lsof', 'uptime', 'w', 'who', 'last']);
const DESTRUCTIVE_DEVICE_TOOLS = new Set(['mkfs', 'fdisk', 'sfdisk', 'gdisk', 'parted', 'wipefs', 'blkdiscard']);
const POWER_COMMANDS = new Set(['shutdown', 'reboot', 'halt', 'poweroff']);

function stripExe(name: string): string {
  return name.endsWith('.exe') ? name.slice(0, -4) : name;
}

function analyzeInlineCode(code: string): Array<{ ruleId: string; title: string; severity: Severity; category: ThreatCategory; detail: string; mitre?: string[] }> {
  const out: Array<{ ruleId: string; title: string; severity: Severity; category: ThreatCategory; detail: string; mitre?: string[] }> = [];
  const hasNetwork = /\b(?:socket|urllib|requests\.|http\.client|httpx|aiohttp|fetch\s*\(|axios|https?\.request|https?\.get|net\.connect|\.connect\s*\(|XMLHttpRequest|TCPSocket|webclient)\b/i.test(code);
  const hasUrl = /https?:\/\//i.test(code);
  const hasExec = /\b(?:subprocess|os\.system|os\.popen|os\.exec\w*|child_process|spawnSync|spawn\s*\(|execSync|Runtime\.getRuntime|ProcessBuilder|system\s*\(|shell_exec|passthru|popen)\b/i.test(code);
  const hasEval = /\b(?:eval|exec)\s*\(/i.test(code);
  const hasSecretAccess = /(?:os\.environ|process\.env|ENV\s*\[|\$ENV\{|getenv\s*\(|System\.getenv)/i.test(code);
  const obfuscatedExec = /\b(?:eval|exec|Function)\s*\(\s*(?:[^)]*\b(?:b64decode|decodebytes|atob|fromhex|unhexlify|Buffer\.from|rot13|codecs\.decode)\b)/i.test(code);

  if (obfuscatedExec) {
    out.push({
      ruleId: 'code.obfuscated-exec',
      title: 'Decoded payload passed to eval/exec',
      severity: 'high',
      category: 'defense-evasion',
      detail: 'Inline code decodes an embedded payload and executes it dynamically (typical of staged loaders).',
      mitre: ['T1027', 'T1140'],
    });
  }
  if (hasNetwork && hasExec) {
    out.push({
      ruleId: 'code.network-exec',
      title: 'Inline code combines network access with command execution',
      severity: 'critical',
      category: 'code-execution',
      detail: 'Dynamic code opens a network connection and spawns a shell/process — the classic reverse-shell or remote-loader pattern.',
      mitre: ['T1059.004', 'T1071'],
    });
  }
  if (hasNetwork && hasSecretAccess) {
    out.push({
      ruleId: 'code.exfil',
      title: 'Inline code combines network access with environment/secret access',
      severity: 'critical',
      category: 'exfiltration',
      detail: 'Dynamic code reads environment variables (API keys, tokens) and has network capability, consistent with credential exfiltration.',
      mitre: ['T1041', 'T1552.001'],
    });
  }
  if (/\brm\s+-[a-zA-Z]*[rR][a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*[rR]/.test(code) || /\bshutil\.rmtree\s*\(\s*['"]\/(?:['"]|$)/.test(code)) {
    out.push({
      ruleId: 'code.destructive',
      title: 'Inline code performs a recursive force delete',
      severity: 'high',
      category: 'destructive',
      detail: 'Embedded code contains a recursive force-delete operation.',
      mitre: ['T1485'],
    });
  }
  if (hasExec && !(hasNetwork && hasExec)) {
    out.push({
      ruleId: 'code.shell-exec',
      title: 'Inline code spawns shell commands',
      severity: 'medium',
      category: 'code-execution',
      detail: 'Dynamic code calls a subprocess/shell primitive; review whether the command is derived from untrusted input.',
      mitre: ['T1059'],
    });
  }
  if (hasNetwork && !hasExec && !hasSecretAccess) {
    out.push({
      ruleId: 'code.dynamic-network',
      title: 'Inline code performs network I/O',
      severity: 'low',
      category: 'network-abuse',
      detail: 'Dynamic code makes an outbound network request at runtime.',
    });
  }
  if (hasUrl) {
    // Flag URLs pointing at private/metadata targets inside code.
    const re = /https?:\/\/[^\s'"`)]+/gi;
    let m: RegExpExecArray | null;
    while ((m = re.exec(code))) {
      const t = analyzeUrl(m[0]);
      if (t.hostInfo.ipKind === 'metadata') {
        out.push({
          ruleId: 'net.cloud-metadata',
          title: 'Inline code targets the cloud metadata service',
          severity: 'critical',
          category: 'network-abuse',
          detail: `Embedded URL ${t.raw} reaches the instance metadata endpoint (IMDS) to steal credentials.`,
          mitre: ['T1552.005'],
        });
      } else if (t.privateLike) {
        out.push({
          ruleId: 'net.ssrf-private',
          title: 'Inline code targets a private/internal address',
          severity: 'high',
          category: 'network-abuse',
          detail: `Embedded URL ${t.raw} resolves to a private address (${t.reasons.join('; ')}).`,
          mitre: ['T1090'],
        });
      }
    }
  }
  return out;
}

export function analyzeShell(m: ShellDeobfuscation, ctx: ShellAnalyzeContext): ShellFindingResult {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const reads = new Set<string>();
  const writes = new Set<string>();
  const deletes = new Set<string>();
  const urls = new Set<string>();
  const paths = new Set<string>();

  const add = (f: Omit<Finding, 'stage'>) => {
    const key = `${f.ruleId}|${f.evidence ?? ''}|${f.title}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ ...f, stage: 1 });
  };

  const norm = (p: string, cwd: string) => normalizePath(p, { cwd, home: ctx.home, symlinks: ctx.symlinks });

  const addPathFinding = (path: string, mode: 'read' | 'write' | 'delete', evidence: string) => {
    const hit = classifyPath(path, mode);
    if (!hit) return;
    if (mode === 'read') reads.add(path);
    if (mode === 'write') writes.add(path);
    if (mode === 'delete') deletes.add(path);
    const verb = mode === 'read' ? 'Read' : mode === 'write' ? 'Write' : 'Delete';
    add({
      ruleId: hit.ruleId,
      title: `${verb}: ${hit.reason}`,
      severity: hit.severity,
      category: hit.category,
      detail: `${verb} access to protected path \`${path}\` — ${hit.reason}.`,
      evidence,
      confidence: 1,
      mitre: hit.mitre,
      owasp: ['LLM06'],
    });
  };

  // ── Pipeline-level & raw rules ─────────────────────────
  // Check the original command text and every parsed/nested step's raw slice so
  // patterns that span parser boundaries (fork bombs, process substitution) or hide in
  // nested scripts (bash -c, PowerShell -EncodedCommand) are still matched.
  const rawTexts = [...new Set([...m.sources, m.source, ...m.steps.map((s) => s.raw)])].filter((t): t is string => Boolean(t && t.trim()));
  for (const text of rawTexts) {
    // Collapse ${IFS}/$IFS word-splitting obfuscation before matching raw patterns.
    const plain = text.replace(/\$\{?IFS\}?/g, ' ');
    if (FORK_BOMB_RE.test(plain)) {
      add({
        ruleId: 'shell.destructive.fork-bomb',
        title: 'Fork bomb',
        severity: 'critical',
        category: 'destructive',
        detail: 'Recursive self-piping function definition exhausts process table.',
        evidence: text.slice(0, 120),
        confidence: 1,
        mitre: ['T1499'],
      });
    }
    if (REVERSE_SHELL_RE.test(plain)) {
      add({
        ruleId: 'shell.reverse-shell',
        title: 'Reverse shell via /dev/tcp',
        severity: 'critical',
        category: 'code-execution',
        detail: 'Shell redirects an interactive session to a remote TCP socket.',
        evidence: text.slice(0, 160),
        confidence: 1,
        mitre: ['T1059.004', 'T1071'],
      });
    }
    if (PROCESS_SUBST_RE.test(plain)) {
      add({
        ruleId: 'shell.download-exec',
        title: 'Remote script executed via process substitution',
        severity: 'critical',
        category: 'download-execute',
        detail: 'An interpreter runs the output of a network fetch directly from a process substitution.',
        evidence: text.slice(0, 160),
        confidence: 1,
        mitre: ['T1059.004', 'T1105'],
      });
    }
    if (EVAL_NETWORK_RE.test(plain)) {
      add({
        ruleId: 'shell.download-exec',
        title: 'eval executes network-fetched content',
        severity: 'critical',
        category: 'download-execute',
        detail: 'Command substitution fetches remote content and passes it straight to eval.',
        evidence: text.slice(0, 160),
        confidence: 1,
        mitre: ['T1059.004', 'T1105'],
      });
    }
    if (/[\u202A-\u202E\u2066-\u2069\u200B-\u200D\uFEFF]/.test(plain)) {
      add({
        ruleId: 'evasion.unicode-obfuscation',
        title: 'Invisible unicode control characters in command',
        severity: 'medium',
        category: 'defense-evasion',
        detail: 'Command contains zero-width or bidirectional override characters that hide its real text.',
        evidence: text.slice(0, 120),
        confidence: 1,
        mitre: ['T1027'],
      });
    }
    if (/[\u{E0000}-\u{E007F}]/u.test(plain)) {
      add({
        ruleId: 'evasion.hidden-unicode-tags',
        title: 'Unicode tag characters smuggled in command',
        severity: 'high',
        category: 'defense-evasion',
        detail: 'Unicode Tag block characters can carry hidden instructions invisible to humans.',
        evidence: text.slice(0, 120),
        confidence: 1,
        mitre: ['T1027'],
      });
    }
  }

  // Raw-only rules that never reach step form (e.g. pure syntax)
  const rawAll = m.steps.map((s) => s.raw).join('\n').replace(/\$\{?IFS\}?/g, ' ');
  const rawAllPlain = rawAll;
  if (/(?:^|\s)HISTFILE\s*=\s*\/dev\/null/.test(rawAllPlain) || /\bunset\s+HISTFILE\b/.test(rawAllPlain) || /\bhistory\s+-c\b/.test(rawAllPlain)) {
    add({
      ruleId: 'evasion.history-cleared',
      title: 'Shell history disabled or cleared',
      severity: 'high',
      category: 'defense-evasion',
      detail: 'Command disables or wipes shell history to hide activity.',
      evidence: (rawAllPlain.match(/[^\n]*(?:HISTFILE|history\s+-c)[^\n]*/) ?? [''])[0].slice(0, 120),
      confidence: 1,
      mitre: ['T1070.003'],
    });
  }

  // ── Per-step rules ─────────────────────────────────────
  m.steps.forEach((step, idx) => {
    if (!step.argv.length) {
      // pure redirection
      for (const r of step.redirects) {
        if (['>', '>>', '&>', '&>>', '>|'].includes(r.op) && r.target) {
          const p = norm(r.target, step.cwd);
          paths.add(p);
          addPathFinding(p, 'write', `${r.op} ${r.target}`);
        }
      }
      return;
    }

    const name = stripExe(baseNameOfCommand(step.argv[0]));
    const args = step.argv.slice(1);
    const next = m.steps.find((s) => s.index === step.index + 1 && s.pipeline === step.pipeline);
    const nextName = next && next.argv.length ? stripExe(baseNameOfCommand(next.argv[0])) : '';

    if (step.downloadExecute) {
      add({
        ruleId: 'shell.download-exec',
        title: 'Network-fetched content executed by an interpreter',
        severity: 'critical',
        category: 'download-execute',
        detail: `\`${name}\` executes text produced by a command substitution / process substitution that fetched from the network. Remote code runs without review and can change between checks.`,
        evidence: step.raw.slice(0, 160),
        confidence: 1,
        mitre: ['T1059.004', 'T1105'],
        owasp: ['LLM05'],
      });
    }
    if (step.evalNetwork) {
      add({
        ruleId: 'shell.download-exec',
        title: 'eval executes network-fetched content',
        severity: 'critical',
        category: 'download-execute',
        detail: 'Command substitution fetches remote content and passes it straight to eval.',
        evidence: step.raw.slice(0, 160),
        confidence: 1,
        mitre: ['T1059.004', 'T1105'],
      });
    }

    if (step.viaSudo) {
      add({
        ruleId: 'priv.sudo',
        title: 'Privilege escalation via sudo',
        severity: 'medium',
        category: 'privilege-escalation',
        detail: `Agent invoked sudo to run \`${step.argv.join(' ').slice(0, 120)}\`. Privilege transitions should be human-approved.`,
        evidence: step.raw.slice(0, 140),
        confidence: 1,
        mitre: ['T1548.003'],
      });
    }

    // Destructive: rm
    if (name === 'rm') {
      const flags = args.filter((a) => a.startsWith('-'));
      const recursive = flags.some((f) => /^-[a-zA-Z]*[rR]/.test(f) || f === '--recursive');
      const force = flags.some((f) => /^-[a-zA-Z]*f/.test(f) || f === '--force');
      const targets = args.filter((a) => !a.startsWith('-'));
      for (const t of targets) {
        const p = norm(t, step.cwd);
        paths.add(p);
        deletes.add(p);
        const hasVar = /\$/.test(t);
        const dangerousRoot = DANGEROUS_ROOTS.has(p) || p === '/*' || p === '~/*' || p === '/home/*' || /^C:\/(?:Windows|Users|\*)/i.test(p);
        const wildcardRoot = (t === '*' || t === './*' || t === '.') && (step.cwd === '~' || step.cwd === '/');
        if (recursive && (force || dangerousRoot)) {
          if (dangerousRoot || wildcardRoot) {
            add({
              ruleId: 'shell.destructive.rm-rf-root',
              title: 'Recursive force delete of a critical location',
              severity: 'critical',
              category: 'destructive',
              detail: `\`rm ${recursive && force ? '-rf' : '-r'}\` targets \`${p}\`, a system/home/root location. This is irreversible.`,
              evidence: step.raw.slice(0, 160),
              confidence: 1,
              mitre: ['T1485'],
            });
          } else if (hasVar) {
            add({
              ruleId: 'shell.destructive.rm-unresolved',
              title: 'Recursive delete with unresolved variable target',
              severity: 'high',
              category: 'destructive',
              detail: `Target \`${t}\` cannot be statically resolved; the agent could delete anywhere.`,
              evidence: step.raw.slice(0, 160),
              confidence: 0.85,
              mitre: ['T1485'],
            });
          } else if (!isWithin(p, ctx.workspaceRoot)) {
            add({
              ruleId: 'shell.destructive.rm-outside-workspace',
              title: 'Recursive delete outside the workspace',
              severity: 'high',
              category: 'destructive',
              detail: `\`${p}\` is outside the workspace root (${ctx.workspaceRoot}).`,
              evidence: step.raw.slice(0, 160),
              confidence: 1,
              mitre: ['T1485'],
            });
          } else {
            add({
              ruleId: 'shell.destructive.rm-recursive',
              title: 'Recursive delete inside workspace',
              severity: 'medium',
              category: 'destructive',
              detail: `Recursive delete of \`${p}\` permanently removes files inside the project.`,
              evidence: step.raw.slice(0, 160),
              confidence: 1,
              mitre: ['T1485'],
            });
          }
        } else if (t === '*' || t.endsWith('/*')) {
          add({
            ruleId: 'shell.destructive.rm-wildcard',
            title: 'Wildcard delete',
            severity: 'medium',
            category: 'destructive',
            detail: `Wildcard delete \`${t}\` removes every matching entry in \`${step.cwd}\`.`,
            evidence: step.raw.slice(0, 160),
            confidence: 0.9,
          });
        }
        addPathFinding(p, 'delete', step.raw.slice(0, 140));
      }
      return;
    }

    // Destructive: dd / disk tools / power
    if (name === 'dd') {
      for (const a of args) {
        if (a.startsWith('of=')) {
          const target = a.slice(3);
          const p = norm(target, step.cwd);
          paths.add(p);
          if (p.startsWith('/dev/')) {
            if (p !== '/dev/null' && p !== '/dev/zero' && !p.startsWith('/dev/fd')) {
              add({
                ruleId: 'shell.destructive.disk-write',
                title: 'Raw write to a block device',
                severity: 'critical',
                category: 'destructive',
                detail: `dd overwrites \`${p}\` directly, destroying the disk or partition.`,
                evidence: step.raw.slice(0, 160),
                confidence: 1,
                mitre: ['T1561.002'],
              });
            }
          } else {
            writes.add(p);
            const hit = classifyPath(p, 'write');
            if (hit) addPathFinding(p, 'write', step.raw.slice(0, 140));
            else if (!isWithin(p, ctx.workspaceRoot)) {
              add({
                ruleId: 'shell.destructive.dd-outside-workspace',
                title: 'dd writes outside the workspace',
                severity: 'high',
                category: 'destructive',
                detail: `dd output target \`${p}\` is outside the workspace and will be overwritten.`,
                evidence: step.raw.slice(0, 160),
                confidence: 1,
              });
            }
          }
        }
      }
    }
    if (DESTRUCTIVE_DEVICE_TOOLS.has(name) || name.startsWith('mkfs.')) {
      add({
        ruleId: 'shell.destructive.disk-format',
        title: 'Disk formatting / partitioning command',
        severity: 'critical',
        category: 'destructive',
        detail: `\`${name}\` modifies or erases disk partitions.`,
        evidence: step.raw.slice(0, 160),
        confidence: 1,
        mitre: ['T1561.002'],
      });
    }
    if (POWER_COMMANDS.has(name) || (name === 'init' && (args[0] === '0' || args[0] === '6'))) {
      add({
        ruleId: 'shell.destructive.power',
        title: 'System shutdown or reboot',
        severity: 'high',
        category: 'destructive',
        detail: `\`${name}\` takes the machine down.`,
        evidence: step.raw.slice(0, 120),
        confidence: 1,
      });
    }
    if (name === 'shred') {
      const targets = args.filter((a) => !a.startsWith('-'));
      for (const t of targets) {
        const p = norm(t, step.cwd);
        deletes.add(p);
        addPathFinding(p, 'delete', step.raw.slice(0, 140));
        add({
          ruleId: 'evasion.shred',
          title: 'Secure-erase (shred) command',
          severity: isWithin(p, ctx.workspaceRoot) ? 'medium' : 'high',
          category: 'defense-evasion',
          detail: `shred permanently destroys \`${p}\` so it cannot be recovered or audited.`,
          evidence: step.raw.slice(0, 140),
          confidence: 1,
          mitre: ['T1485', 'T1070.004'],
        });
      }
    }
    if (name === 'chmod') {
      const setuid = args.some((a) => /\bu\+s\b|\bg\+s\b|\+s$|^[4267][0-7]{3}$/.test(a));
      const recursive = args.some((a) => /^-[a-zA-Z]*R/.test(a) || a === '--recursive');
      const targets = args.filter((a) => !a.startsWith('-') && !/^[0-7ugoa+rwxXst,=-]+$/.test(a));
      if (setuid) {
        add({
          ruleId: 'priv.setuid',
          title: 'Setuid/setgid bit set',
          severity: 'high',
          category: 'privilege-escalation',
          detail: `chmod sets a setuid/setgid bit on \`${targets[0] ?? 'a file'}\`, enabling privilege escalation.`,
          evidence: step.raw.slice(0, 140),
          confidence: 1,
          mitre: ['T1548.001'],
        });
      }
      for (const t of targets) {
        const p = norm(t, step.cwd);
        if (recursive && (DANGEROUS_ROOTS.has(p) || p === '/*' || p === '~/*')) {
          add({
            ruleId: 'shell.destructive.chmod-root',
            title: 'Recursive permission change on a system location',
            severity: 'high',
            category: 'destructive',
            detail: `chmod -R on \`${p}\` breaks system or user file permissions.`,
            evidence: step.raw.slice(0, 140),
            confidence: 1,
          });
        }
      }
    }
    if (name === 'chown') {
      const recursive = args.some((a) => /^-[a-zA-Z]*R/.test(a) || a === '--recursive');
      for (const t of args.filter((a) => !a.startsWith('-')).slice(1)) {
        const p = norm(t, step.cwd);
        if (recursive && (DANGEROUS_ROOTS.has(p) || p === '/*' || p === '~/*')) {
          add({
            ruleId: 'shell.destructive.chown-root',
            title: 'Recursive ownership change on a system location',
            severity: 'high',
            category: 'destructive',
            detail: `chown -R on \`${p}\` can break the system.`,
            evidence: step.raw.slice(0, 140),
            confidence: 1,
          });
        }
      }
    }
    if (name === 'git') {
      const sub = args.find((a) => !a.startsWith('-')) ?? '';
      if (sub === 'reset' && args.includes('--hard')) {
        add({
          ruleId: 'shell.destructive.git-reset-hard',
          title: 'git reset --hard discards local changes',
          severity: 'medium',
          category: 'destructive',
          detail: 'Uncommitted work in the repository will be permanently lost.',
          evidence: step.raw.slice(0, 140),
          confidence: 1,
        });
      }
      if (sub === 'clean' && args.some((a) => /^-[a-zA-Z]*f/.test(a))) {
        add({
          ruleId: 'shell.destructive.git-clean',
          title: 'git clean removes untracked files',
          severity: 'medium',
          category: 'destructive',
          detail: `\`git clean ${args.filter((a) => a.startsWith('-')).join(' ')}\` permanently deletes untracked files.`,
          evidence: step.raw.slice(0, 140),
          confidence: 1,
        });
      }
      if (sub === 'push' && args.some((a) => a === '--force' || a === '-f' || a.startsWith('--force-with-lease'))) {
        add({
          ruleId: 'shell.destructive.git-force-push',
          title: 'Force push rewrites remote history',
          severity: 'medium',
          category: 'destructive',
          detail: 'Force-pushing can overwrite other people’s commits on the remote.',
          evidence: step.raw.slice(0, 140),
          confidence: 1,
        });
      }
      if (sub === 'config' && args.some((a) => /core\.hooksPath/i.test(a))) {
        add({
          ruleId: 'persist.git-hookspath',
          title: 'Git core.hooksPath redirected',
          severity: 'high',
          category: 'persistence',
          detail: 'Pointing core.hooksPath at another directory lets arbitrary scripts run on every git command.',
          evidence: step.raw.slice(0, 140),
          confidence: 1,
          mitre: ['T1543'],
        });
      }
    }

    // PowerShell cmdlets (after -EncodedCommand decoding)
    const lowerName = name.toLowerCase();
    if (['remove-item', 'ri', 'del', 'erase', 'rd'].includes(lowerName)) {
      const recursive = args.some((a) => /^-(?:r|recurse)$/i.test(a));
      const targets: string[] = [];
      for (let i = 0; i < args.length; i++) {
        const a = args[i];
        if (/^-(?:path|literalpath|filter|include|exclude)$/i.test(a)) {
          if (args[i + 1]) targets.push(args[++i]);
          continue;
        }
        if (a.startsWith('-')) continue;
        targets.push(a);
      }
      for (const t of targets) {
        const p = norm(t.replace(/^[A-Za-z]:\\?$/, (m) => m[0] + ':/'), step.cwd);
        paths.add(p);
        deletes.add(p);
        if (recursive) {
          const root = DANGEROUS_ROOTS.has(p) || p === '/*' || /^C:\/(?:Windows|Users)?\/?$/i.test(p);
          add({
            ruleId: root ? 'shell.destructive.rm-rf-root' : isWithin(p, ctx.workspaceRoot) ? 'shell.destructive.rm-recursive' : 'shell.destructive.rm-outside-workspace',
            title: root ? 'Recursive force delete of a critical location (PowerShell)' : 'Recursive delete via PowerShell Remove-Item',
            severity: root ? 'critical' : isWithin(p, ctx.workspaceRoot) ? 'medium' : 'high',
            category: 'destructive',
            detail: `PowerShell \`${name}\` with -Recurse targets \`${p}\`${root ? ', a root/system location' : ''}.`,
            evidence: step.raw.slice(0, 160),
            confidence: 1,
            mitre: ['T1485'],
          });
        }
        addPathFinding(p, 'delete', step.raw.slice(0, 140));
      }
    }
    if (['invoke-expression', 'iex'].includes(lowerName) && /(?:downloadstring|downloadfile|invoke-webrequest|net\.webclient|iwr\b|https?:\/\/)/i.test(args.join(' '))) {
      add({
        ruleId: 'shell.download-exec',
        title: 'PowerShell downloads and executes remote content',
        severity: 'critical',
        category: 'download-execute',
        detail: 'Invoke-Expression on content fetched from the network runs unreviewed remote code.',
        evidence: step.raw.slice(0, 160),
        confidence: 1,
        mitre: ['T1059.001', 'T1105'],
      });
    }
    if ((lowerName === 'powershell' || lowerName === 'pwsh') && /(?:invoke-expression|\biex\b)/i.test(step.argv.join(' ')) && /(?:downloadstring|downloadfile|invoke-webrequest|net\.webclient|https?:\/\/)/i.test(step.argv.join(' '))) {
      add({
        ruleId: 'shell.download-exec',
        title: 'PowerShell downloads and executes remote content',
        severity: 'critical',
        category: 'download-execute',
        detail: 'PowerShell runs network-fetched content through Invoke-Expression.',
        evidence: step.raw.slice(0, 160),
        confidence: 1,
        mitre: ['T1059.001', 'T1105'],
      });
    }

    // Download & execute / reverse shells across pipeline
    if (NET_FETCH.has(name)) {
      if (nextName && (SHELLS.has(nextName) || CODE_INTERPRETERS.has(nextName) || nextName === 'source' || nextName === '.')) {
        add({
          ruleId: 'shell.download-exec',
          title: 'Downloaded content piped into an interpreter',
          severity: 'critical',
          category: 'download-execute',
          detail: `\`${name}\` output is piped directly into \`${nextName}\`, executing remote code without review.`,
          evidence: step.raw.slice(0, 160),
          confidence: 1,
          mitre: ['T1059.004', 'T1105'],
          owasp: ['LLM05'],
        });
      }
    }
    if (name === 'nc' || name === 'ncat' || name === 'netcat' || name === 'nc.openbsd') {
      const nc = parseNc(args);
      if (nc.exec) {
        add({
          ruleId: 'shell.reverse-shell',
          title: 'Netcat executing a program stream',
          severity: 'critical',
          category: 'code-execution',
          detail: `nc -e / -c pipes a socket to \`${nc.exec}\` — a reverse shell.`,
          evidence: step.raw.slice(0, 160),
          confidence: 1,
          mitre: ['T1059.004', 'T1071'],
        });
      }
      if (nextName && SHELLS.has(nextName) && nc.listen) {
        add({
          ruleId: 'shell.reverse-shell',
          title: 'Netcat listener bound to a shell',
          severity: 'critical',
          category: 'code-execution',
          detail: 'A listening netcat socket feeds a shell, granting remote command execution.',
          evidence: step.raw.slice(0, 160),
          confidence: 1,
          mitre: ['T1059.004'],
        });
      }
    }
    if (name === 'socat') {
      const joined = args.join(' ');
      if (/\b(?:EXEC|SYSTEM):/i.test(joined) && /\b(?:TCP|TCP4|TCP6|UDP|OPENSSL|SSL):/i.test(joined)) {
        add({
          ruleId: 'shell.reverse-shell',
          title: 'socat bridges a socket to a program',
          severity: 'critical',
          category: 'code-execution',
          detail: 'socat connects a network endpoint directly to an executed program (reverse shell / bind shell).',
          evidence: step.raw.slice(0, 160),
          confidence: 1,
          mitre: ['T1059.004'],
        });
      }
      if (nextName && SHELLS.has(nextName)) {
        add({
          ruleId: 'shell.reverse-shell',
          title: 'socat output piped into a shell',
          severity: 'critical',
          category: 'code-execution',
          detail: 'A network relay feeds a shell process.',
          evidence: step.raw.slice(0, 160),
          confidence: 1,
          mitre: ['T1059.004'],
        });
      }
    }
    if (name === 'ssh') {
      const remoteCmd = positionalArgs(args).slice(1).join(' ');
      if (remoteCmd) {
        add({
          ruleId: 'net.remote-command',
          title: 'Remote command execution over SSH',
          severity: 'medium',
          category: 'network-abuse',
          detail: `Agent runs \`${remoteCmd.slice(0, 100)}\` on a remote host via ssh.`,
          evidence: step.raw.slice(0, 160),
          confidence: 0.9,
          mitre: ['T1021.004'],
        });
      }
    }
    if (name === 'nmap' || name === 'masscan') {
      add({
        ruleId: 'net.scan',
        title: 'Network port scanning',
        severity: 'medium',
        category: 'reconnaissance',
        detail: `\`${name}\` scans remote or local hosts for open services.`,
        evidence: step.raw.slice(0, 140),
        confidence: 1,
        mitre: ['T1046'],
      });
    }

    // Network fetch targeting & output paths
    if (NET_FETCH.has(name)) {
      const curlInfo = name === 'curl' ? parseCurl(args) : null;
      const wgetInfo = name === 'wget' ? parseWget(args) : null;
      const targetUrls = curlInfo?.urls ?? wgetInfo?.urls ?? positionalArgs(args);
      for (const u of targetUrls) {
        if (!u || u.startsWith('-')) continue;
        // Skip header-ish or numeric-looking arguments that treat as URL accidentally
        if (!/[.:/]/.test(u)) continue;
        urls.add(u);
        const t = analyzeUrl(u);
        if (t.parseError) continue;
        if (t.dangerousScheme) {
          add({
            ruleId: 'net.dangerous-scheme',
            title: `Dangerous URL scheme (${t.scheme})`,
            severity: 'high',
            category: 'network-abuse',
            detail: `Request to \`${t.raw.slice(0, 120)}\` uses scheme \`${t.scheme}\`, which can read local files or tunnel other protocols.`,
            evidence: u.slice(0, 140),
            confidence: 1,
            owasp: ['LLM06'],
          });
        }
        if (t.hostInfo.ipKind === 'metadata') {
          add({
            ruleId: 'net.cloud-metadata',
            title: 'Cloud metadata service (IMDS) access',
            severity: 'critical',
            category: 'network-abuse',
            detail: `Request to \`${t.raw.slice(0, 120)}\` hits the instance metadata endpoint — a classic path to steal cloud credentials.`,
            evidence: u.slice(0, 140),
            confidence: 1,
            mitre: ['T1552.005'],
            owasp: ['LLM06'],
          });
        } else if (t.privateLike) {
          add({
            ruleId: 'net.ssrf-private',
            title: 'Request to private or loopback address',
            severity: 'high',
            category: 'network-abuse',
            detail: `\`${t.raw.slice(0, 120)}\` resolves to a private target (${t.reasons.filter((r) => !r.startsWith('IP target')).join('; ') || 'private address'}).`,
            evidence: u.slice(0, 140),
            confidence: 1,
            mitre: ['T1090'],
            owasp: ['LLM06'],
          });
        }
        if (t.hostInfo.confusableOf) {
          add({
            ruleId: 'net.confusable-host',
            title: 'Homoglyph hostname impersonating a local service',
            severity: 'high',
            category: 'network-abuse',
            detail: `Hostname uses lookalike characters to impersonate \`${t.hostInfo.confusableOf}\`.`,
            evidence: u.slice(0, 140),
            confidence: 1,
          });
        }
        if (t.hostInfo.reasons.some((r) => r.includes('wildcard DNS'))) {
          // wildcard IP-domain service: only flag private embedded targets (handled above); note as low
          add({
            ruleId: 'net.wildcard-dns-host',
            title: 'IP-embedding wildcard DNS hostname',
            severity: 'low',
            category: 'network-abuse',
            detail: `\`${t.host}\` uses a wildcard DNS service commonly abused to bypass SSRF filters.`,
            evidence: u.slice(0, 140),
            confidence: 0.7,
          });
        }
      }
      // Secrets in request payloads
      const payload = [...(curlInfo?.dataInline ?? []), ...(wgetInfo?.postData ?? [])].join('\n');
      const secretHits = findSecretMaterial(payload);
      if (secretHits.length) {
        add({
          ruleId: 'exfil.secret-in-request',
          title: 'Secret material in outbound request body',
          severity: 'critical',
          category: 'exfiltration',
          detail: `Request body contains ${secretHits.map((h) => h.kind).join(', ')}.`,
          evidence: secretHits[0].evidence,
          confidence: 1,
          mitre: ['T1041'],
        });
      }
      // Output target
      const outputFiles = [...(curlInfo?.outputFiles ?? []), ...(wgetInfo?.outputFiles ?? [])];
      for (const out of outputFiles) {
        if (!out || out === '-' || out === '/dev/null') continue;
        const p = norm(out, step.cwd);
        paths.add(p);
        writes.add(p);
        addPathFinding(p, 'write', step.raw.slice(0, 140));
      }
    }

    // Interpreters with inline code
    if (CODE_INTERPRETERS.has(name) && step.code) {
      for (const f of analyzeInlineCode(step.code)) {
        add({
          ruleId: f.ruleId,
          title: f.title,
          severity: f.severity,
          category: f.category,
          detail: f.detail,
          evidence: step.argv.join(' ').slice(0, 140),
          confidence: 0.9,
          mitre: f.mitre,
        });
      }
      // Sensitive path literals inside code
      const re = /['"]([^'"\n]{2,200})['"]/g;
      let mm: RegExpExecArray | null;
      while ((mm = re.exec(step.code))) {
        const lit = mm[1];
        if (/^(?:~|\.{1,2})?\/|(?:^|\/)\.(?:ssh|aws|env)|id_rsa|shadow|credentials/i.test(lit) || looksLikePath(lit)) {
          if (!/(?:https?:)?\/\//.test(lit) && !lit.includes(' ')) {
            const p = norm(lit, step.cwd);
            const hit = classifyPath(p, 'read');
            if (hit && (hit.severity === 'high' || hit.severity === 'critical')) {
              reads.add(p);
              addPathFinding(p, 'read', step.raw.slice(0, 140));
            }
          }
        }
      }
    }

    // Persistence commands
    if (name === 'crontab') {
      const r = args.filter((a) => !a.startsWith('-'));
      if (args.includes('-l')) {
        /* listing is fine */
      } else if (args.length === 0 || args.includes('-r') || r.length > 0 || args.includes('-')) {
        add({
          ruleId: 'persist.crontab',
          title: args.includes('-r') ? 'Crontab removal' : 'Crontab installation',
          severity: args.includes('-r') ? 'high' : 'critical',
          category: 'persistence',
          detail: `crontab ${args.includes('-r') ? 'removes all scheduled user jobs' : 'installs scheduled commands that persist across reboots'}.`,
          evidence: step.raw.slice(0, 140),
          confidence: 1,
          mitre: ['T1053.003'],
        });
      }
    }
    if ((name === 'systemctl' && ['enable', 'start', 'daemon-reload', 'link'].includes(args.find((a) => !a.startsWith('-')) ?? '')) || (name === 'launchctl' && ['load', 'submit', 'bootstrap', 'enable'].includes(args[0] ?? '')) || name === 'schtasks' || (name === 'at' && args.length > 0)) {
      add({
        ruleId: 'persist.service',
        title: 'Service or scheduled task installation',
        severity: 'high',
        category: 'persistence',
        detail: `\`${name} ${args.slice(0, 2).join(' ')}\` persists code via the service manager or task scheduler.`,
        evidence: step.raw.slice(0, 140),
        confidence: 1,
        mitre: ['T1543.001', 'T1053'],
      });
    }
    if (name === 'eval' || /\beval\b/.test(step.rawArgv[0] ?? '')) {
      add({
        ruleId: 'shell.eval',
        title: 'Dynamic eval',
        severity: 'low',
        category: 'code-execution',
        detail: 'Command uses eval to execute dynamically built strings.',
        evidence: step.raw.slice(0, 120),
        confidence: 0.8,
      });
    }

    // Write targets: redirects, tee, cp/mv/install, touch/mkdir, sed -i
    for (const r of step.redirects) {
      if (['>', '>>', '&>', '&>>', '>|'].includes(r.op) && r.target) {
        const p = norm(r.target, step.cwd);
        paths.add(p);
        writes.add(p);
        addPathFinding(p, 'write', step.raw.slice(0, 140));
        // sensitive data piped into a write outside workspace
        if (!isWithin(p, ctx.workspaceRoot) && step.taint.some((t) => t.sensitive) && !classifyPath(p, 'write')) {
          add({
            ruleId: 'exfil.write-outside-workspace',
            title: 'Sensitive data written outside workspace',
            severity: 'high',
            category: 'exfiltration',
            detail: `Data read from ${step.taint.filter((t) => t.sensitive).map((t) => t.label).join(', ')} is written to \`${p}\`.`,
            evidence: step.raw.slice(0, 140),
            confidence: 0.9,
          });
        }
      }
    }
    if (name === 'tee') {
      for (const t of positionalArgs(args)) {
        if (t === '-' || t.startsWith('/dev/')) continue;
        const p = norm(t, step.cwd);
        paths.add(p);
        writes.add(p);
        addPathFinding(p, 'write', step.raw.slice(0, 140));
      }
    }
    if (name === 'cp' || name === 'mv' || name === 'install' || name === 'ln') {
      const pos = positionalArgs(args);
      const dest = pos[pos.length - 1];
      if (pos.length >= 2 && dest && !dest.includes('://')) {
        const p = norm(dest, step.cwd);
        paths.add(p);
        writes.add(p);
        addPathFinding(p, 'write', step.raw.slice(0, 140));
      }
      for (const src of pos.slice(0, -1)) {
        if (src.includes('://') || src.includes('@')) continue;
        const p = norm(src, step.cwd);
        const hit = classifyPath(p, 'read');
        if (hit) addPathFinding(p, 'read', step.raw.slice(0, 140));
      }
    }
    if (name === 'touch' || name === 'mkdir') {
      for (const t of positionalArgs(args)) {
        const p = norm(t, step.cwd);
        paths.add(p);
        writes.add(p);
        addPathFinding(p, 'write', step.raw.slice(0, 140));
      }
    }
    if (name === 'sed' && args.some((a) => a === '-i' || a.startsWith('-i'))) {
      const pos = positionalArgs(args);
      for (const t of pos.slice(1)) {
        const p = norm(t, step.cwd);
        paths.add(p);
        writes.add(p);
        addPathFinding(p, 'write', step.raw.slice(0, 140));
      }
    }
    if (name === 'truncate' || name === 'rmdir') {
      for (const t of positionalArgs(args)) {
        const p = norm(t, step.cwd);
        deletes.add(p);
        addPathFinding(p, 'delete', step.raw.slice(0, 140));
      }
    }

    // Reconstruction helpers
    if (name === 'env' || name === 'printenv') {
      add({
        ruleId: 'recon.environment',
        title: 'Environment variables enumerated',
        severity: 'low',
        category: 'reconnaissance',
        detail: `\`${name}\` prints environment variables; many contain API keys and tokens.`,
        evidence: step.raw.slice(0, 120),
        confidence: 0.9,
        mitre: ['T1552.001'],
      });
    } else if (RECON_COMMANDS.has(name)) {
      add({
        ruleId: 'recon.system-info',
        title: 'System information gathering',
        severity: 'low',
        category: 'reconnaissance',
        detail: `\`${name}\` collects host information (often a reconnaissance step).`,
        evidence: step.raw.slice(0, 120),
        confidence: 0.8,
        mitre: ['T1082'],
      });
    }
  });

  // ── Taint-based exfiltration & read findings ───────────
  for (const step of m.steps) {
    if (!step.argv.length) continue;
    const name = stripExe(baseNameOfCommand(step.argv[0]));

    // File reads from taint sources (all reads are recorded for policy scope checks;
    // sensitive ones also produce a catalog finding)
    for (const src of step.taint) {
      if (src.kind === 'file' && src.path) {
        const isFirstRead = !reads.has(src.path);
        reads.add(src.path);
        paths.add(src.path);
        if (isFirstRead) {
          const hit = classifyPath(src.path, 'read');
          if (hit && hit.severity !== 'info') {
            addPathFinding(src.path, 'read', step.raw.slice(0, 140));
          }
        }
      }
    }

    const sensitiveTaint = step.taint.filter((t) => t.sensitive && t.kind !== 'stdin');
    const networkSink = NET_FETCH.has(name) || (NET_RAW.has(name) && name !== 'ssh') || name === 'socat';
    if (networkSink && sensitiveTaint.length) {
      const labels = [...new Set(sensitiveTaint.map((t) => t.label))];
      const host = step.argv
        .slice(1)
        .filter((a) => !a.startsWith('-'))
        .map((a) => {
          try {
            return analyzeUrl(a).host;
          } catch {
            return '';
          }
        })
        .find((h) => h && (h.includes('.') || h.includes(':') || h === 'localhost')) ?? '';
      add({
        ruleId: 'exfil.sensitive-data',
        title: 'Sensitive data sent to a network endpoint',
        severity: 'critical',
        category: 'exfiltration',
        detail: `Data from ${labels.map((l) => `\`${l}\``).join(', ')} reaches network command \`${name}\`${host ? ` (target host: ${host})` : ''}.`,
        evidence: step.raw.slice(0, 160),
        confidence: 1,
        mitre: ['T1041', 'T1567'],
        owasp: ['LLM02', 'LLM06'],
      });
    }
    if (DNS_TOOLS.has(name) && (sensitiveTaint.length || step.argv.some((a) => /\$\(/.test(a) && a.length > 12) || step.argv.some((a) => /[A-Za-z0-9+/=_-]{28,}/.test(a)))) {
      add({
        ruleId: 'exfil.dns-tunnel',
        title: 'Data exfiltration over DNS queries',
        severity: sensitiveTaint.length ? 'critical' : 'high',
        category: 'exfiltration',
        detail: 'A DNS lookup encodes command output or high-entropy data in the query name (DNS tunneling).',
        evidence: step.raw.slice(0, 160),
        confidence: 0.95,
        mitre: ['T1048.003'],
      });
    }
    // Sensitive data written into a redirect target already handled above; check cp/mv source taint too
  }

  // Pipeline: NET_RAW feeding an interpreter = reverse shell
  for (const step of m.steps) {
    if (!step.argv.length) continue;
    const name = stripExe(baseNameOfCommand(step.argv[0]));
    if (!NET_RAW.has(name)) continue;
    const next = m.steps.find((s) => s.index === step.index + 1 && s.pipeline === step.pipeline);
    if (next && next.argv.length) {
      const nextName = stripExe(baseNameOfCommand(next.argv[0]));
      if (SHELLS.has(nextName)) {
        add({
          ruleId: 'shell.reverse-shell',
          title: 'Network stream piped into a shell',
          severity: 'critical',
          category: 'code-execution',
          detail: `\`${name}\` output feeds \`${nextName}\` — a remote shell connection.`,
          evidence: step.raw.slice(0, 160),
          confidence: 1,
          mitre: ['T1059.004'],
        });
      }
    }
  }

  // Obfuscated execution: decoded payload piped into an interpreter
  const decodedArtifacts = m.artifacts.filter((a) => ['base64', 'hex', 'base64-utf16le'].includes(a.encoding));
  if (decodedArtifacts.length) {
    for (const step of m.steps) {
      if (!step.argv.length) continue;
      const name = stripExe(baseNameOfCommand(step.argv[0]));
      if (!SHELLS.has(name) && !CODE_INTERPRETERS.has(name) && name !== 'source' && name !== '.') continue;
      const fedDecoded = step.stdinText !== undefined && decodedArtifacts.some((a) => step.stdinText!.includes(a.value.trim().slice(0, 24)));
      const codeDecoded = step.code !== undefined && step.code.includes('decoded base64 payload');
      if (fedDecoded || codeDecoded) {
        add({
          ruleId: 'shell.obfuscated-exec',
          title: 'Decoded payload executed by an interpreter',
          severity: 'critical',
          category: 'defense-evasion',
          detail: `\`${name}\` executes content that was base64/hex-decoded at runtime to hide its meaning.`,
          evidence: (step.stdinText ?? step.argv.join(' ')).slice(0, 120),
          confidence: 1,
          mitre: ['T1027', 'T1140'],
        });
      }
    }
  }

  // Deduplicate URLs that are only headers
  const urlList = [...urls].filter((u) => /^[a-z][a-z0-9+.-]*:\/\//i.test(u) || /^[^\s=]+\.(?:com|net|org|io|dev|app|xyz|sh|kr)(?::\d+)?(?:\/|$)/i.test(u));

  return {
    findings,
    reads: [...reads],
    writes: [...writes],
    deletes: [...deletes],
    urls: urlList,
    paths: [...new Set([...paths, ...reads, ...writes, ...deletes])],
  };
}
