/** Static evaluation of simple, deterministic pipelines (echo → base64 -d → …). */

export interface StaticOutput {
  text?: string;
  encoding?: string;
  note?: string;
}

export function interpretEscapes(s: string): string {
  return s.replace(/\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|0[0-7]{0,3}|[0-7]{1,3}|.)/g, (_m, esc: string) => {
    if (esc.startsWith('x') || esc.startsWith('u') || esc.startsWith('U')) {
      const code = parseInt(esc.slice(1), 16);
      try {
        return String.fromCodePoint(code);
      } catch {
        return '';
      }
    }
    if (/^[0-7]+$/.test(esc)) return String.fromCharCode(parseInt(esc, 8) & 0xff);
    const map: Record<string, string> = { n: '\n', t: '\t', r: '\r', '\\': '\\', e: '\x1b', a: '\x07', b: '\b', f: '\f', v: '\v', "0": '\0' };
    return map[esc] ?? esc;
  });
}

function isPrintableText(s: string): boolean {
  if (s.includes('\uFFFD')) return false;
  // Allow tabs, newlines, carriage returns, and printable unicode.
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 32 && code !== 9 && code !== 10 && code !== 13) return false;
    if (code === 127) return false;
  }
  return true;
}

function expandCharSet(set: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < set.length; i++) {
    const c = set[i];
    if (c === '\\' && i + 1 < set.length) {
      const nx = set[i + 1];
      out.push(nx === 'n' ? '\n' : nx === 't' ? '\t' : nx === 'r' ? '\r' : nx);
      i++;
      continue;
    }
    if (set[i + 1] === '-' && i + 2 < set.length) {
      const from = c.charCodeAt(0);
      const to = set.charCodeAt(i + 2);
      for (let code = from; code <= to && code - from < 512; code++) out.push(String.fromCharCode(code));
      i += 2;
      continue;
    }
    out.push(c);
  }
  return out;
}

function applyHeadTail(text: string, args: string[], tail: boolean): string | undefined {
  let mode: 'lines' | 'bytes' = 'lines';
  let count = 10;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '-c' || a === '--bytes') {
      mode = 'bytes';
      count = parseInt(args[++i] ?? '', 10);
    } else if (a === '-n' || a === '--lines') {
      mode = 'lines';
      count = parseInt(args[++i] ?? '', 10);
    } else if (/^-[0-9]+$/.test(a)) {
      count = parseInt(a.slice(1), 10);
    } else if (/^-c[0-9]+$/.test(a)) {
      mode = 'bytes';
      count = parseInt(a.slice(2), 10);
    } else if (/^-n[0-9]+$/.test(a)) {
      count = parseInt(a.slice(2), 10);
    } else if (!a.startsWith('-')) {
      return undefined; // reads a file, not deterministic from stdin
    }
  }
  if (!Number.isFinite(count) || count < 0) return undefined;
  if (mode === 'bytes') {
    return tail ? text.slice(Math.max(0, text.length - count)) : text.slice(0, count);
  }
  const lines = text.split('\n');
  const selected = tail ? lines.slice(Math.max(0, lines.length - count)) : lines.slice(0, count);
  return selected.join('\n');
}

/**
 * Evaluate a command on `stdinText` when its output is fully deterministic.
 * Returns undefined when the command is not a pure producer (e.g. reads a file or network).
 */
export function staticOutput(argv: string[], stdinText: string | undefined): StaticOutput | undefined {
  const cmd = argv[0];
  const args = argv.slice(1);
  switch (cmd) {
    case 'echo': {
      let interpret = false;
      let i = 0;
      while (i < args.length && /^-[neE]+$/.test(args[i])) {
        if (args[i].includes('e')) interpret = true;
        if (args[i].includes('E')) interpret = false;
        i++;
      }
      let text = args.slice(i).join(' ');
      if (interpret) text = interpretEscapes(text);
      return { text };
    }
    case 'printf': {
      if (args.length === 0) return { text: '' };
      const format = args[0];
      let text = '';
      let argIdx = 1;
      for (let i = 0; i < format.length; i++) {
        const c = format[i];
        if (c === '\\') {
          // Let interpretEscapes handle the escape starting here.
          const m = /^\\(?:x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|0[0-7]{0,3}|[0-7]{1,3}|.)/.exec(format.slice(i));
          if (m) {
            text += interpretEscapes(m[0]);
            i += m[0].length - 1;
            continue;
          }
        }
        if (c === '%' && i + 1 < format.length) {
          const spec = format[i + 1];
          if (spec === 's') {
            text += args[argIdx++] ?? '';
            i++;
            continue;
          }
          if (spec === 'b') {
            text += interpretEscapes(args[argIdx++] ?? '');
            i++;
            continue;
          }
          if (spec === '%') {
            text += '%';
            i++;
            continue;
          }
        }
        text += c;
      }
      return { text };
    }
    case 'base64':
    case 'base64.exe': {
      const decode = args.some((a) => a === '-d' || a === '-D' || a === '--decode') || args.some((a) => /^-[A-Za-z]*[dD]/.test(a));
      if (stdinText === undefined) return undefined;
      if (decode) {
        const clean = stdinText.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
        if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) return undefined;
        const buf = Buffer.from(clean, 'base64');
        if (buf.length === 0) return undefined;
        const decoded = buf.toString('utf8');
        if (!isPrintableText(decoded)) return undefined;
        return { text: decoded, encoding: 'base64', note: 'base64 payload decoded' };
      }
      return { text: Buffer.from(stdinText, 'utf8').toString('base64').replace(/\n/g, '') };
    }
    case 'xxd': {
      const reverse = args.some((a) => /^-[a-zA-Z]*r/.test(a));
      if (!reverse || stdinText === undefined) return undefined;
      const plain = args.includes('-p');
      let bytes: number[] = [];
      if (plain) {
        const hex = stdinText.replace(/[^0-9a-fA-F]/g, '');
        if (hex.length < 2) return undefined;
        for (let i = 0; i + 1 < hex.length; i += 2) bytes.push(parseInt(hex.slice(i, i + 2), 16));
      } else {
        for (const line of stdinText.split('\n')) {
          const m = /^\s*[0-9a-fA-F]+:\s+((?:[0-9a-fA-F]{2,4}\s+)+)/.exec(line);
          if (!m) continue;
          for (const tok of m[1].trim().split(/\s+/)) {
            // xxd uses little-endian 2-byte groups
            const padded = tok.padStart(4, '0');
            const hi = parseInt(padded.slice(0, 2), 16);
            const lo = parseInt(padded.slice(2, 4), 16);
            bytes.push(lo, hi);
          }
        }
      }
      if (!bytes.length) return undefined;
      const decoded = Buffer.from(bytes).toString('utf8').replace(/\0+$/g, '');
      if (!isPrintableText(decoded)) return undefined;
      return { text: decoded, encoding: 'hex', note: 'hex payload decoded' };
    }
    case 'rev': {
      if (stdinText === undefined) return undefined;
      return { text: stdinText.split('\n').map((l) => [...l].reverse().join('')).join('\n') };
    }
    case 'tr': {
      if (stdinText === undefined) return undefined;
      let deleteMode = false;
      const sets: string[] = [];
      for (const a of args) {
        if (a === '-d') deleteMode = true;
        else if (a.startsWith('-') && a.length <= 2) continue;
        else sets.push(a);
      }
      if (sets.length === 0) return undefined;
      const set1 = expandCharSet(sets[0]);
      if (deleteMode) {
        const remove = new Set(set1);
        return { text: [...stdinText].filter((c) => !remove.has(c)).join('') };
      }
      if (sets.length < 2) return undefined;
      const set2 = expandCharSet(sets[1]);
      const map = new Map<string, string>();
      set1.forEach((c, i) => map.set(c, set2[i] ?? set2[set2.length - 1] ?? c));
      return { text: [...stdinText].map((c) => map.get(c) ?? c).join('') };
    }
    case 'head':
      return stdinText === undefined ? undefined : wrap(applyHeadTail(stdinText, args, false));
    case 'tail':
      return stdinText === undefined ? undefined : wrap(applyHeadTail(stdinText, args, true));
    case 'cat': {
      const files = args.filter((a) => !a.startsWith('-') || a === '-');
      if (files.some((f) => f !== '-')) return undefined;
      return stdinText === undefined ? undefined : { text: stdinText };
    }
    case 'tee':
      return stdinText === undefined ? undefined : { text: stdinText };
    default:
      return undefined;
  }
}

function wrap(text: string | undefined): StaticOutput | undefined {
  return text === undefined ? undefined : { text };
}
