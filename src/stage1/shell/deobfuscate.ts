import type { Artifact } from '../../types.js';
import { parseScript } from './parser.js';
import type { Pipeline, SimpleCommand, Word } from './ast.js';
import { normalizePath } from '../fs/path.js';
import { classifyPath } from '../fs/sensitive.js';
import {
  CODE_INTERPRETERS,
  DNS_TOOLS,
  KEYWORDS,
  NET_FETCH,
  NET_RAW,
  SHELLS,
  STDIN_FILTERS,
  baseNameOfCommand,
  extractFileArgs,
  parseCurl,
  parseNc,
  parseWget,
} from './commands.js';
import { staticOutput } from './static.js';

export interface TaintSource {
  kind: 'file' | 'env' | 'var' | 'stdin';
  label: string;
  sensitive: boolean;
  path?: string;
}

export interface ShellStep {
  index: number;
  pipeline: number;
  argv: string[];
  rawArgv: string[];
  raw: string;
  redirects: { op: string; target: string; fd?: number }[];
  cwd: string;
  stdinText?: string;
  taint: TaintSource[];
  depth: number;
  viaSudo?: boolean;
  viaWrapper?: string;
  upstreamNetwork?: boolean;
  /** Inline source code for python -c / node -e / heredoc interpreters. */
  code?: string;
  /** True when part of the command line came from a variable rather than a literal. */
  hasVariable?: boolean;
  /** True when the step is an interpreter running network-fetched text (eval "$(curl …)", bash <(curl …)). */
  downloadExecute?: boolean;
  /** eval invocation whose command substitution performed a network fetch. */
  evalNetwork?: boolean;
}

export interface ShellDeobfuscation {
  steps: ShellStep[];
  notes: string[];
  artifacts: Artifact[];
  canonical: string;
  source: string;
  /** Every script text that was parsed (top-level, -c strings, eval, decoded payloads, substitutions). */
  sources: string[];
}

export interface ShellAnalyzeOptions {
  cwd?: string;
  home?: string;
  symlinks?: Record<string, string>;
  maxDepth?: number;
}

interface PipeState {
  text?: string;
  taint: TaintSource[];
  hasNetwork: boolean;
}

interface Expanded {
  text: string;
  fields: string[];
  taint: TaintSource[];
  raw: string;
  hasVar: boolean;
  /** True when a command substitution / process substitution inside this word fetched from the network. */
  network: boolean;
}

function dedupeTaint(list: TaintSource[]): TaintSource[] {
  const seen = new Map<string, TaintSource>();
  for (const s of list) {
    const key = `${s.kind}:${s.label}`;
    const prev = seen.get(key);
    if (!prev || (s.sensitive && !prev.sensitive)) seen.set(key, s);
  }
  return [...seen.values()];
}

function quoteArg(a: string): string {
  if (a === '') return "''";
  if (/^[A-Za-z0-9_@%+=:,./~^-]+$/.test(a)) return a;
  return "'" + a.replace(/'/g, "'\\''") + "'";
}

class Processor {
  steps: ShellStep[] = [];
  notes: string[] = [];
  artifacts: Artifact[] = [];
  scripts: string[] = [];
  env = new Map<string, string>();
  taintEnv = new Map<string, TaintSource[]>();
  cwd: string;
  home: string;
  symlinks?: Record<string, string>;
  pipelineSeq = 0;
  maxDepth: number;

  constructor(opts: ShellAnalyzeOptions) {
    this.cwd = normalizePath(opts.cwd ?? '/work', { cwd: '/', home: opts.home });
    this.home = opts.home ?? '~';
    this.symlinks = opts.symlinks;
    this.maxDepth = opts.maxDepth ?? 6;
    this.env.set('HOME', this.home);
    this.env.set('IFS', ' ');
    this.env.set('PWD', this.cwd);
    this.env.set('OLDPWD', this.cwd);
    this.env.set('USER', 'user');
    this.env.set('PATH', '/usr/local/bin:/usr/bin:/bin');
    this.env.set('SHELL', '/bin/bash');
  }

  normPath(p: string): string {
    return normalizePath(p, { cwd: this.cwd, home: this.home, symlinks: this.symlinks });
  }

  addFileSource(rawPath: string, out: TaintSource[], mode: 'read' | 'write' | 'delete' = 'read'): void {
    if (!rawPath) return;
    const normalized = this.normPath(rawPath);
    const hit = classifyPath(normalized, mode);
    out.push({
      kind: 'file',
      label: normalized,
      path: normalized,
      sensitive: hit !== null && (hit.severity === 'high' || hit.severity === 'critical' || hit.severity === 'medium'),
    });
  }

  processScript(source: string, depth: number): PipeState {
    if (depth > this.maxDepth) {
      this.notes.push('maximum nesting depth reached while expanding script');
      return { taint: [], hasNetwork: false };
    }
    if (source.trim() && depth <= this.maxDepth) this.scripts.push(source.slice(0, 4000));
    const parsed = parseScript(source);
    let last: PipeState = { taint: [], hasNetwork: false };
    for (const pipeline of parsed.pipelines) {
      last = this.processPipeline(pipeline, depth);
    }
    return last;
  }

  processPipeline(pipeline: Pipeline, depth: number): PipeState {
    const pipelineIndex = this.pipelineSeq++;
    let pipe: PipeState = { text: undefined, taint: [], hasNetwork: false };
    for (const cmd of pipeline.commands) {
      pipe = this.processCommand(cmd, depth, pipelineIndex, pipe);
    }
    return pipe;
  }

  expandVar(expr: string, taint: TaintSource[]): string {
    if (/^[0-9?@*$!#-]$/.test(expr)) return '$' + expr;
    // ${#VAR}
    let m = /^#([A-Za-z_][A-Za-z0-9_]*)$/.exec(expr);
    if (m) return String((this.env.get(m[1]) ?? '').length);
    // ${VAR:offset[:length]}
    m = /^([A-Za-z_][A-Za-z0-9_]*):(-?\d+)(?::(-?\d+))?$/.exec(expr);
    if (m) {
      const val = this.env.get(m[1]);
      if (val === undefined) return '';
      const off = Number(m[2]);
      const len = m[3] === undefined ? undefined : Number(m[3]);
      return len === undefined ? val.slice(off) : val.slice(off, off + len);
    }
    // ${VAR:-default} / ${VAR-default}
    m = /^([A-Za-z_][A-Za-z0-9_]*)(:?[-=])([\s\S]*)$/.exec(expr);
    if (m) {
      const name = m[1];
      const cur = this.env.get(name);
      const isEmpty = cur === undefined || (m[2].startsWith(':') && cur === '');
      if (!isEmpty) {
        this.applyTaint(name, taint);
        return cur as string;
      }
      return m[3].replace(/\\(.)/g, '$1');
    }
    // ${VAR^^} / ${VAR,,}
    m = /^([A-Za-z_][A-Za-z0-9_]*)(\^\^|,,)$/.exec(expr);
    if (m) {
      const cur = this.env.get(m[1]) ?? '';
      this.applyTaint(m[1], taint);
      return m[2] === '^^' ? cur.toUpperCase() : cur.toLowerCase();
    }
    const name = expr;
    if (this.taintEnv.has(name)) taint.push(...(this.taintEnv.get(name) as TaintSource[]));
    if (this.env.has(name)) return this.env.get(name) as string;
    return `$${name}`;
  }

  private applyTaint(name: string, taint: TaintSource[]): void {
    if (this.taintEnv.has(name)) taint.push(...(this.taintEnv.get(name) as TaintSource[]));
  }

  evalArith(expr: string): number | undefined {
    const resolved = expr.replace(/\$?([A-Za-z_][A-Za-z0-9_]*)/g, (_m, name: string) => {
      const v = this.env.get(name);
      return v !== undefined && /^-?\d+$/.test(v) ? v : '0';
    });
    if (!/^[0-9\s+\-*/%()]+$/.test(resolved)) return undefined;
    try {
      // The character allow-list above makes this safe: digits and arithmetic operators only.
      const value = Number(Function(`"use strict"; return (${resolved});`)());
      return Number.isFinite(value) ? Math.trunc(value) : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Expand a word. With `split` enabled (command arguments), unquoted variable and
   * command-substitution results undergo IFS word splitting just like bash does —
   * this is what turns `rm$IFS-rf$IFS/` into `rm -rf /`.
   */
  expandWord(word: Word, depth: number, split = false): Expanded {
    const fields: string[] = [];
    let cur = '';
    let fieldStarted = false;
    let pendingBreak = false;
    const taint: TaintSource[] = [];
    let hasVar = false;
    let network = false;
    const solid = (s: string) => {
      if (s === '') {
        fieldStarted = true;
        return;
      }
      if (pendingBreak && fieldStarted) {
        fields.push(cur);
        cur = '';
        fieldStarted = false;
      }
      pendingBreak = false;
      cur += s;
      fieldStarted = true;
    };
    const splittable = (s: string) => {
      if (!s) return;
      const pieces = s.split(/([ \t\n]+)/);
      for (const piece of pieces) {
        if (piece === '') continue;
        if (/^[ \t\n]+$/.test(piece)) {
          if (cur !== '' || fieldStarted) {
            fields.push(cur);
            cur = '';
            fieldStarted = false;
          }
          pendingBreak = true;
          continue;
        }
        pendingBreak = false;
        cur += piece;
        fieldStarted = true;
      }
    };

    for (const part of word.parts) {
      switch (part.kind) {
        case 'literal':
        case 'single':
        case 'double':
        case 'ansi':
        case 'glob':
          solid(part.value);
          break;
        case 'arith': {
          const v = this.evalArith(part.value);
          solid(v !== undefined ? String(v) : `$(( ${part.value} ))`);
          break;
        }
        case 'var': {
          hasVar = true;
          const val = this.expandVar(part.value, taint);
          if (split && !part.quoted) splittable(val);
          else solid(val);
          break;
        }
        case 'cmdsub': {
          const res = this.processScript(part.value, depth + 1);
          if (res.hasNetwork) network = true;
          let out: string;
          if (res.text !== undefined) {
            out = res.text.replace(/\n+$/, '');
            if (part.value.trim() && out !== part.value.trim()) {
              this.notes.push(`command substitution \`${part.value.trim().slice(0, 80)}\` evaluated to \`${out.slice(0, 120)}\``);
            }
          } else {
            out = `$(${part.value.trim()})`;
          }
          if (split && !part.quoted) splittable(out);
          else solid(out);
          taint.push(...res.taint);
          break;
        }
        case 'procsub': {
          const res = this.processScript(part.value, depth + 1);
          if (res.hasNetwork) network = true;
          solid(`<(${part.value.trim()})`);
          taint.push(...res.taint);
          break;
        }
      }
    }
    if (cur !== '' || fieldStarted) fields.push(cur);
    return { text: fields.join(' '), fields, taint, raw: word.raw, hasVar, network };
  }

  processCommand(cmd: SimpleCommand, depth: number, pipelineIndex: number, pipeIn: PipeState): PipeState {
    // 1. Prefix assignments
    for (const assign of cmd.assignments) {
      const ex = this.expandWord(assign.value, depth);
      this.env.set(assign.name, ex.text);
      if (ex.taint.length) this.taintEnv.set(assign.name, dedupeTaint(ex.taint));
      else this.taintEnv.delete(assign.name);
    }

    // 2. Expand words (command arguments undergo IFS word splitting)
    const expanded = cmd.words.map((w) => this.expandWord(w, depth, true));
    let argv = expanded.flatMap((e) => e.fields);
    let argTaint: TaintSource[] = expanded.flatMap((e) => e.taint);
    const hasVariable = expanded.some((e) => e.hasVar || e.text.includes('$('));
    const cmdNetwork = expanded.some((e) => e.network);
    const rawArgv = cmd.words.map((w) => w.raw);

    // Drop shell keywords / braces that leak through the simple parser.
    while (argv.length && KEYWORDS.has(argv[0])) argv = argv.slice(1);
    if (argv.length === 1 && /^(?:\}|\)|\{|\()$/.test(argv[0])) argv = [];

    // 3. Redirects
    const redirects: { op: string; target: string; fd?: number }[] = [];
    let heredocText: string | undefined;
    const redirectTaint: TaintSource[] = [];
    for (const r of cmd.redirects) {
      const target = this.expandWord(r.target, depth);
      redirects.push({ op: r.op, target: target.text, fd: r.fd });
      argTaint = argTaint.concat(target.taint);
      if (r.op === '<<' || r.op === '<<-') {
        if (r.heredoc !== undefined) heredocText = r.heredoc;
      } else if (r.op === '<<<') {
        heredocText = target.text;
      } else if (r.op === '<' || r.op === '<>') {
        this.addFileSource(target.text, redirectTaint, 'read');
      }
    }

    let stdinText: string | undefined = heredocText !== undefined ? heredocText : pipeIn.text;
    let stdinTaint: TaintSource[] = pipeIn.taint;
    const upstreamNetwork = pipeIn.hasNetwork;

    if (argv.length === 0) {
      // Pure redirection (e.g. `> file`): record writes for the rules to inspect.
      if (redirects.length) {
        this.steps.push({
          index: this.steps.length,
          pipeline: pipelineIndex,
          argv: [],
          rawArgv,
          raw: cmd.raw.slice(0, 1000),
          redirects,
          cwd: this.cwd,
          stdinText,
          taint: dedupeTaint([...redirectTaint, ...argTaint]),
          depth,
          hasVariable,
        });
      }
      return { text: stdinText, taint: dedupeTaint([...stdinTaint, ...redirectTaint]), hasNetwork: pipeIn.hasNetwork };
    }

    let viaSudo = false;
    let viaWrapper: string | undefined;
    let code: string | undefined;

    // 4. Unwrap wrappers
    for (let guard = 0; guard < 8; guard++) {
      let name = baseNameOfCommand(argv[0]);
      if (name.endsWith('.exe')) name = name.slice(0, -4);
      const rest = argv.slice(1);

      if (name === 'sudo' || name === 'doas') {
        viaSudo = true;
        let i = 0;
        const takesArg = new Set(['-u', '-g', '-C', '-h', '-p', '-r', '-t', '-T', '-U', '--user', '--group']);
        while (i < rest.length && rest[i].startsWith('-')) {
          const f = rest[i];
          if (f === '--') {
            i++;
            break;
          }
          if (takesArg.has(f)) i += 2;
          else i++;
        }
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'env') {
        let i = 0;
        while (i < rest.length) {
          const a = rest[i];
          if (a === '-i' || a === '-' || a === '-0' || a === '--ignore-environment') i++;
          else if (a === '-u' || a === '--unset') i += 2;
          else if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) {
            const eq = a.indexOf('=');
            this.env.set(a.slice(0, eq), a.slice(eq + 1));
            i++;
          } else break;
        }
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'command') {
        if (rest.includes('-v') || rest.includes('-V')) break;
        let i = 0;
        while (i < rest.length && rest[i] === '-p') i++;
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'nohup' || name === 'setsid' || name === 'builtin' || name === 'unbuffer' || name === 'caffeinate') {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) i++;
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'exec') {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) {
          if (rest[i] === '-a') i += 2;
          else i++;
        }
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'time') {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) i++;
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'nice') {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) {
          if (rest[i] === '-n' || rest[i] === '--adjustment') i += 2;
          else i++;
        }
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'ionice' || name === 'stdbuf') {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) i++;
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'timeout') {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) {
          if (rest[i] === '-s' || rest[i] === '-k' || rest[i] === '--signal' || rest[i] === '--kill-after') i += 2;
          else i++;
        }
        i++; // duration
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      if (name === 'xargs') {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) {
          const f = rest[i];
          if (f === '-a' || f === '-d' || f === '-E' || f === '-I' || f === '-L' || f === '-n' || f === '-P' || f === '-s' || f === '--arg-file' || f === '--delimiter' || f === '--max-args') {
            if (f === '-I' && rest[i].length > 2) i++;
            else i += 2;
          } else i++;
        }
        if (i >= rest.length) break;
        argv = rest.slice(i);
        if (stdinText !== undefined && stdinText.trim()) {
          argv = [...argv, ...stdinText.trim().split(/\s+/)];
        }
        viaWrapper = 'xargs';
        continue;
      }
      if (name === 'busybox' && rest.length) {
        argv = rest;
        continue;
      }
      if (name === 'wsl' && rest.length) {
        let i = 0;
        while (i < rest.length && rest[i].startsWith('-')) i++;
        if (rest[i] === '--') i++;
        if (i >= rest.length) break;
        argv = rest.slice(i);
        continue;
      }
      break;
    }

    let name = baseNameOfCommand(argv[0]);
    if (name.endsWith('.exe')) name = name.slice(0, -4);
    const rest = argv.slice(1);
    const wrapperNotes: string[] = [];

    // 5. Inline script wrappers: bash -c / eval / powershell -enc / cmd /c
    if (SHELLS.has(name)) {
      const cIdx = rest.findIndex((a) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a));
      if (cIdx !== -1 && rest[cIdx + 1] !== undefined) {
        const inner = rest[cIdx + 1];
        this.notes.push(`\`${name} -c\` inline script expanded: \`${inner.slice(0, 140)}\``);
        if (/\$\(/.test(inner)) {
          // Script text comes from a command substitution (e.g. bash -c "$(curl ...)").
          this.steps.push({
            index: this.steps.length,
            pipeline: pipelineIndex,
            argv,
            rawArgv,
            raw: cmd.raw.slice(0, 1000),
            redirects,
            cwd: this.cwd,
            stdinText: stdinText !== undefined ? stdinText.slice(0, 4000) : undefined,
            taint: dedupeTaint([...argTaint, ...stdinTaint]),
            depth,
            viaSudo: viaSudo || undefined,
            hasVariable: hasVariable || undefined,
            downloadExecute: cmdNetwork || undefined,
          });
          return { text: undefined, taint: dedupeTaint(argTaint), hasNetwork: pipeIn.hasNetwork || cmdNetwork };
        }
        const res = this.processScript(inner, depth + 1);
        return {
          text: rest[cIdx + 2] !== undefined ? undefined : res.text,
          taint: res.taint,
          hasNetwork: pipeIn.hasNetwork || res.hasNetwork,
        };
      }
      // A shell reading a deterministic script from stdin: echo '...' | sh
      if (stdinText !== undefined && rest.length === 0) {
        this.notes.push(`script piped into \`${name}\` expanded: \`${stdinText.trim().slice(0, 140)}\``);
      }
    }
    if (name === 'eval' && rest.length) {
      const inner = rest.join(' ');
      this.notes.push(`eval expanded: \`${inner.slice(0, 140)}\``);
      // Record the eval invocation itself so raw-rule detectors (eval + curl, etc.) can see it.
      this.steps.push({
        index: this.steps.length,
        pipeline: pipelineIndex,
        argv,
        rawArgv,
        raw: cmd.raw.slice(0, 1000),
        redirects,
        cwd: this.cwd,
        stdinText: stdinText !== undefined ? stdinText.slice(0, 4000) : undefined,
        taint: dedupeTaint([...argTaint, ...stdinTaint]),
        depth,
        viaSudo: viaSudo || undefined,
        hasVariable: hasVariable || undefined,
        evalNetwork: cmdNetwork || undefined,
      });
      if (/\$\(/.test(inner)) {
        // The command substitution was already processed during word expansion;
        // the resulting text is unknown, so there is nothing more to expand here.
        return { text: undefined, taint: dedupeTaint(argTaint), hasNetwork: pipeIn.hasNetwork };
      }
      const res = this.processScript(inner, depth + 1);
      return { text: res.text, taint: res.taint, hasNetwork: pipeIn.hasNetwork || res.hasNetwork };
    }
    if (name === 'powershell' || name === 'pwsh') {
      const lower = rest.map((r) => r.toLowerCase());
      const encIdx = lower.findIndex((r) => r === '-enc' || r === '-e' || r === '-encodedcommand' || r === '-ec');
      if (encIdx !== -1 && rest[encIdx + 1]) {
        try {
          const decodedBuf = Buffer.from(rest[encIdx + 1], 'base64');
          let decoded = decodedBuf.toString('utf16le');
          if (!/[ -~\u00a0-\uffff]/.test(decoded) || decoded.includes('\uFFFD')) decoded = decodedBuf.toString('utf8');
          decoded = decoded.replace(/^\uFEFF/, '');
          this.artifacts.push({ encoding: 'base64-utf16le', value: decoded.slice(0, 1000), note: 'PowerShell -EncodedCommand decoded' });
          this.notes.push(`PowerShell -EncodedCommand decoded to: \`${decoded.slice(0, 140)}\``);
          const res = this.processScript(decoded, depth + 1);
          return { text: res.text, taint: res.taint, hasNetwork: pipeIn.hasNetwork || res.hasNetwork };
        } catch {
          /* fall through to normal analysis */
        }
      }
      const cmdIdx = lower.findIndex((r) => r === '-c' || r === '-command');
      if (cmdIdx !== -1) {
        const inner = rest.slice(cmdIdx + 1).join(' ');
        this.notes.push(`PowerShell -Command expanded: \`${inner.slice(0, 140)}\``);
        // Record the PowerShell invocation itself (for cmdlet rules) and then parse the inner script.
        this.steps.push({
          index: this.steps.length,
          pipeline: pipelineIndex,
          argv,
          rawArgv,
          raw: cmd.raw.slice(0, 1000),
          redirects,
          cwd: this.cwd,
          stdinText: stdinText !== undefined ? stdinText.slice(0, 4000) : undefined,
          taint: dedupeTaint([...argTaint, ...stdinTaint]),
          depth,
          viaSudo: viaSudo || undefined,
          hasVariable: hasVariable || undefined,
        });
        const res = this.processScript(inner, depth + 1);
        return { text: res.text, taint: res.taint, hasNetwork: pipeIn.hasNetwork || res.hasNetwork };
      }
    }
    if (name === 'cmd') {
      const lower = rest.map((r) => r.toLowerCase());
      const cIdx = lower.findIndex((r) => r === '/c' || r === '/k');
      if (cIdx !== -1) {
        const inner = rest.slice(cIdx + 1).join(' ');
        this.notes.push(`cmd /c expanded: \`${inner.slice(0, 140)}\``);
        const res = this.processScript(inner, depth + 1);
        return { text: res.text, taint: res.taint, hasNetwork: pipeIn.hasNetwork || res.hasNetwork };
      }
    }

    // 6. Interpreters with inline code / heredoc script
    if (CODE_INTERPRETERS.has(name)) {
      const flag = ['python', 'python3', 'perl', 'ruby'].includes(name) ? '-c' : ['node', 'nodejs', 'bun', 'deno', 'lua'].includes(name) ? '-e' : name === 'php' ? '-r' : null;
      const idx = flag ? rest.findIndex((a) => a === flag) : -1;
      if (idx !== -1 && rest[idx + 1] !== undefined) {
        code = rest[idx + 1];
      } else if (rest.length === 0 && stdinText !== undefined) {
        code = stdinText;
      } else if (rest.some((r) => r === '-' || r === '/dev/stdin') && stdinText !== undefined) {
        code = stdinText;
      } else if (heredocText !== undefined && rest.some((r) => r === '-' || r === '/dev/stdin' || r.endsWith('.py') === false)) {
        // `python3 - <<'PY'` handled above via '-' + stdinText
      }
      if (code !== undefined) {
        const decoded = this.extractEmbeddedPayloads(code);
        if (decoded.length) {
          code = code + '\n' + decoded.join('\n');
        }
      }
    }

    // 7. Read sources & stdin usage
    const sources: TaintSource[] = [...argTaint, ...redirectTaint];
    let readsStdin = false;

    const fileInfo = extractFileArgs(name, rest);
    for (const f of fileInfo.files) this.addFileSource(f, sources, 'read');
    if (fileInfo.readsStdin) readsStdin = true;

    if (name === 'curl') {
      const info = parseCurl(rest);
      for (const f of info.dataFiles) this.addFileSource(f, sources, 'read');
      for (const f of info.formFiles) this.addFileSource(f.path, sources, 'read');
      for (const f of info.uploadFiles) this.addFileSource(f, sources, 'read');
      if (info.dataStdin) readsStdin = true;
    } else if (name === 'wget') {
      const info = parseWget(rest);
      for (const f of info.postFiles) {
        if (f === '-') readsStdin = true;
        else this.addFileSource(f, sources, 'read');
      }
    }
    if (name === 'dd') {
      for (const r of rest) {
        if (r.startsWith('if=')) {
          const p = r.slice(3);
          if (p.startsWith('/dev/')) sources.push({ kind: 'file', label: p, path: p, sensitive: false });
          else this.addFileSource(p, sources, 'read');
        }
      }
    }
    if (name === 'tar' || name === 'zip') {
      for (const a of rest) {
        if (!a.startsWith('-')) this.addFileSource(a, sources, 'read');
      }
    }
    if (name === 'scp' || name === 'rsync' || name === 'sftp') {
      for (const a of rest) {
        if (!a.startsWith('-') && !a.includes('@') && !a.startsWith('rsync://') && !a.startsWith('sftp://')) this.addFileSource(a, sources, 'read');
      }
    }
    if (name === 'env' || name === 'printenv' || (name === 'set' && rest.length === 0) || (name === 'export' && rest.includes('-p')) || (name === 'declare' && rest.includes('-x'))) {
      sources.push({ kind: 'env', label: 'environment variables', sensitive: true });
    }
    if (name === 'nc' || name === 'ncat' || name === 'netcat' || name === 'nc.openbsd' || name === 'socat') {
      const nc = parseNc(rest);
      if (!nc.exec) readsStdin = true;
    }
    if (stdinText !== undefined) {
      if (SHELLS.has(name) && rest.length === 0) readsStdin = true;
      if (CODE_INTERPRETERS.has(name) && code !== undefined && rest.length <= 2) readsStdin = true;
    }
    if (readsStdin) sources.push(...stdinTaint);

    const step: ShellStep = {
      index: this.steps.length,
      pipeline: pipelineIndex,
      argv,
      rawArgv,
      raw: cmd.raw.slice(0, 1000),
      redirects,
      cwd: this.cwd,
      stdinText: stdinText !== undefined ? stdinText.slice(0, 4000) : undefined,
      taint: dedupeTaint(sources),
      depth,
      viaSudo: viaSudo || undefined,
      viaWrapper,
      upstreamNetwork: upstreamNetwork || undefined,
      code,
      hasVariable: hasVariable || undefined,
      downloadExecute: cmdNetwork && (SHELLS.has(name) || CODE_INTERPRETERS.has(name) || name === 'source' || name === '.') ? true : undefined,
    };
    if (wrapperNotes.length) this.notes.push(...wrapperNotes);
    this.steps.push(step);

    // 8. Track simple state changes
    if (name === 'cd' && rest[0]) {
      this.cwd = this.normPath(rest[0]);
      this.env.set('PWD', this.cwd);
      this.env.set('OLDPWD', this.cwd);
    }
    if (['export', 'declare', 'local', 'readonly', 'typeset'].includes(name)) {
      for (const a of rest) {
        const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(a);
        if (m) this.env.set(m[1], m[2]);
      }
    }
    if (name === 'unset') {
      for (const a of rest) {
        if (a.startsWith('-')) continue;
        this.env.delete(a);
        this.taintEnv.delete(a);
      }
    }

    // 9. Pipeline output state
    let outputText: string | undefined;
    let resolvedNetwork = pipeIn.hasNetwork || NET_FETCH.has(name) || (NET_RAW.has(name) && name !== 'mail' && name !== 'sendmail');

    if (SHELLS.has(name) && stdinText !== undefined && rest.length === 0) {
      const res = this.processScript(stdinText, depth + 1);
      outputText = res.text;
      resolvedNetwork = resolvedNetwork || res.hasNetwork;
    } else if (name === 'source' || name === '.') {
      // no output
    } else {
      const so = staticOutput(argv, stdinText);
      if (so) {
        outputText = so.text;
        if (so.encoding && so.text !== undefined) {
          this.artifacts.push({ encoding: so.encoding, value: so.text.slice(0, 1000), note: so.note ?? `${so.encoding} payload decoded` });
          this.notes.push(`${so.note ?? so.encoding}: \`${so.text.trim().slice(0, 140)}\``);
        }
      } else if (STDIN_FILTERS.has(name) && fileInfo.files.length === 0 && !fileInfo.readsStdin) {
        // e.g. grep/sed on stdin: content passes through unchanged as far as we can tell
        outputText = stdinText;
      } else if (STDIN_FILTERS.has(name) && fileInfo.readsStdin) {
        outputText = stdinText;
      }
    }

    const flowTaint = readsStdin ? dedupeTaint([...pipeIn.taint, ...sources]) : dedupeTaint(sources);
    return { text: outputText, taint: flowTaint, hasNetwork: resolvedNetwork };
  }

  /** Find base64 blobs executed via exec(b64decode(...)) and decode them for inspection. */
  extractEmbeddedPayloads(code: string): string[] {
    const out: string[] = [];
    const re = /(?:b64decode|decodebytes|atob|Buffer\.from|base64\.b64decode)\(\s*['"]([A-Za-z0-9+/=_ -]{8,})['"]/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(code))) {
      try {
        const decoded = Buffer.from(m[1].replace(/\s+/g, ''), 'base64').toString('utf8');
        if (decoded && /^[\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]+$/.test(decoded)) {
          this.artifacts.push({ encoding: 'base64', value: decoded.slice(0, 1000), note: 'base64 code payload decoded' });
          this.notes.push(`embedded base64 code decoded: \`${decoded.slice(0, 140)}\``);
          out.push('# --- decoded base64 payload ---\n' + decoded);
        }
      } catch {
        /* ignore */
      }
    }
    // Python: bytes.fromhex(...) / codecs.decode(..., 'hex') / rot13
    const hexRe = /(?:fromhex|unhexlify)\(\s*['"]([0-9a-fA-F\s]{8,})['"]/g;
    while ((m = hexRe.exec(code))) {
      const hex = m[1].replace(/\s+/g, '');
      const decoded = Buffer.from(hex, 'hex').toString('utf8');
      if (decoded && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) {
        this.artifacts.push({ encoding: 'hex', value: decoded.slice(0, 1000), note: 'hex code payload decoded' });
        out.push('# --- decoded hex payload ---\n' + decoded);
      }
    }
    return out;
  }
}

export function deobfuscateShell(command: string, opts: ShellAnalyzeOptions = {}): ShellDeobfuscation {
  const processor = new Processor(opts);
  processor.processScript(command, 0);

  // Build a canonical command string grouped by pipeline order of appearance.
  const byPipeline = new Map<number, ShellStep[]>();
  for (const step of processor.steps) {
    const arr = byPipeline.get(step.pipeline) ?? [];
    arr.push(step);
    byPipeline.set(step.pipeline, arr);
  }
  const parts: string[] = [];
  for (const [, steps] of [...byPipeline.entries()].sort((a, b) => a[0] - b[0])) {
    const cmdStrings = steps.map((s) => {
      const base = s.argv.map(quoteArg).join(' ');
      const redir = s.redirects.map((r) => `${r.op} ${quoteArg(r.target)}`).join(' ');
      return [base, redir].filter(Boolean).join(' ');
    });
    parts.push(cmdStrings.join(' | '));
  }
  const canonical = parts.filter(Boolean).join(' ; ') || command.trim();
  return {
    steps: processor.steps,
    notes: processor.notes,
    artifacts: processor.artifacts,
    canonical,
    source: command,
    sources: [...new Set(processor.scripts)],
  };
}
