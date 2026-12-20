import type { Token, Word, WordPart } from './ast.js';

const IO_OPS_3 = ['&>>', '<<<', '<<-'];
const IO_OPS_2 = ['&>', '>>', '>|', '>&', '<>', '<&', '<<'];
const WORD_BREAK = new Set([' ', '\t', '\r', '\n', ';', '&', '|', '<', '>', '(', ')']);

function isDigit(c: string): boolean {
  return c >= '0' && c <= '9';
}

function isNameStart(c: string): boolean {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c === '_';
}

function isNameChar(c: string): boolean {
  return isNameStart(c) || isDigit(c);
}

/** Scan `$( ... )` starting right after `$(`. Returns inner text and the index after `)`. */
function scanBalancedParen(src: string, start: number): { inner: string; end: number } {
  let i = start;
  let depth = 1;
  let inSingle = false;
  let inDouble = false;
  while (i < src.length) {
    const c = src[i];
    if (inSingle) {
      if (c === "'") inSingle = false;
      i++;
      continue;
    }
    if (inDouble) {
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '"') inDouble = false;
      else if (c === '$' && src[i + 1] === '(') {
        depth++;
        i += 2;
        continue;
      }
      i++;
      continue;
    }
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (c === "'") {
      inSingle = true;
      i++;
      continue;
    }
    if (c === '"') {
      inDouble = true;
      i++;
      continue;
    }
    if (c === '(') {
      depth++;
      i++;
      continue;
    }
    if (c === ')') {
      depth--;
      if (depth === 0) return { inner: src.slice(start, i), end: i + 1 };
      i++;
      continue;
    }
    i++;
  }
  return { inner: src.slice(start), end: src.length };
}

function scanBacktick(src: string, start: number): { inner: string; end: number } {
  let i = start;
  let inner = '';
  while (i < src.length) {
    const c = src[i];
    if (c === '\\' && i + 1 < src.length) {
      const nx = src[i + 1];
      if (nx === '`' || nx === '\\' || nx === '$') {
        inner += nx;
        i += 2;
        continue;
      }
      inner += c + nx;
      i += 2;
      continue;
    }
    if (c === '`') return { inner, end: i + 1 };
    inner += c;
    i++;
  }
  return { inner, end: src.length };
}

/** Decode $'...' ANSI-C quoting; returns decoded value and index after closing quote. */
function scanAnsiC(src: string, start: number): { value: string; end: number } {
  let i = start;
  let out = '';
  while (i < src.length) {
    const c = src[i];
    if (c === "'") return { value: out, end: i + 1 };
    if (c === '\\' && i + 1 < src.length) {
      const nx = src[i + 1];
      const simple: Record<string, string> = {
        n: '\n',
        t: '\t',
        r: '\r',
        a: '\x07',
        b: '\b',
        e: '\x1b',
        E: '\x1b',
        f: '\f',
        v: '\v',
        '\\': '\\',
        "'": "'",
        '"': '"',
        '?': '?',
      };
      if (nx in simple) {
        out += simple[nx];
        i += 2;
        continue;
      }
      if (nx === 'x') {
        const m = /^[0-9a-fA-F]{1,2}/.exec(src.slice(i + 2));
        if (m) {
          out += String.fromCharCode(parseInt(m[0], 16));
          i += 2 + m[0].length;
          continue;
        }
      }
      if (nx === 'u' || nx === 'U') {
        const len = nx === 'u' ? 4 : 8;
        const m = /^[0-9a-fA-F]{1,8}/.exec(src.slice(i + 2, i + 2 + len));
        if (m) {
          out += String.fromCodePoint(parseInt(m[0], 16));
          i += 2 + m[0].length;
          continue;
        }
      }
      if (nx >= '0' && nx <= '7') {
        const m = /^[0-7]{1,3}/.exec(src.slice(i + 1));
        if (m) {
          out += String.fromCharCode(parseInt(m[0], 8) & 0xff);
          i += 1 + m[0].length;
          continue;
        }
      }
      out += nx;
      i += 2;
      continue;
    }
    out += c;
    i++;
  }
  return { value: out, end: src.length };
}

/** Scan a double-quoted section. `start` is the index after the opening quote. */
function scanDoubleQuoted(src: string, start: number, parts: WordPart[]): number {
  let i = start;
  let buf = '';
  const flush = () => {
    if (buf) {
      parts.push({ kind: 'double', value: buf });
      buf = '';
    }
  };
  while (i < src.length) {
    const c = src[i];
    if (c === '"') {
      flush();
      return i + 1;
    }
    if (c === '\\' && i + 1 < src.length) {
      const nx = src[i + 1];
      if (nx === '\n') {
        i += 2;
        continue;
      }
      if (nx === '"' || nx === '\\' || nx === '$' || nx === '`') {
        buf += nx;
        i += 2;
        continue;
      }
      buf += '\\' + nx;
      i += 2;
      continue;
    }
    if (c === '$') {
      const n = src[i + 1];
      if (n === '(') {
        flush();
        if (src[i + 2] === '(') {
          const res = scanBalancedParen(src, i + 2);
          let inner = res.inner;
          if (inner.startsWith('(') && inner.endsWith(')')) inner = inner.slice(1, -1);
          parts.push({ kind: 'arith', value: inner, quoted: true });
          i = res.end;
          continue;
        }
        const res = scanBalancedParen(src, i + 2);
        parts.push({ kind: 'cmdsub', value: res.inner, quoted: true });
        i = res.end;
        continue;
      }
      if (n === '{') {
        flush();
        const close = src.indexOf('}', i + 2);
        const end = close === -1 ? src.length : close + 1;
        parts.push({ kind: 'var', value: src.slice(i + 2, close === -1 ? src.length : close), raw: src.slice(i, end), quoted: true });
        i = end;
        continue;
      }
      if (n && isNameStart(n)) {
        flush();
        let j = i + 1;
        while (j < src.length && isNameChar(src[j])) j++;
        parts.push({ kind: 'var', value: src.slice(i + 1, j), raw: src.slice(i, j), quoted: true });
        i = j;
        continue;
      }
      if (n && /[0-9?@*$!#-]/.test(n)) {
        flush();
        parts.push({ kind: 'var', value: n, raw: src.slice(i, i + 2), quoted: true });
        i += 2;
        continue;
      }
      buf += '$';
      i++;
      continue;
    }
    if (c === '`') {
      flush();
      const res = scanBacktick(src, i + 1);
      parts.push({ kind: 'cmdsub', value: res.inner, backtick: true, quoted: true });
      i = res.end;
      continue;
    }
    buf += c;
    i++;
  }
  flush();
  return src.length;
}

function scanWord(src: string, start: number): { word: Word; end: number } {
  const parts: WordPart[] = [];
  let buf = '';
  let i = start;
  const flush = () => {
    if (buf) {
      parts.push({ kind: 'literal', value: buf });
      buf = '';
    }
  };
  while (i < src.length) {
    const c = src[i];
    if (WORD_BREAK.has(c)) break;
    if (c === '\\') {
      if (src[i + 1] === '\n') {
        i += 2;
        continue;
      }
      if (i + 1 < src.length) {
        buf += src[i + 1];
        i += 2;
        continue;
      }
      buf += '\\';
      i++;
      continue;
    }
    if (c === "'") {
      flush();
      const close = src.indexOf("'", i + 1);
      const content = close === -1 ? src.slice(i + 1) : src.slice(i + 1, close);
      parts.push({ kind: 'single', value: content });
      i = close === -1 ? src.length : close + 1;
      continue;
    }
    if (c === '"') {
      flush();
      i = scanDoubleQuoted(src, i + 1, parts);
      continue;
    }
    if (c === '$') {
      const n = src[i + 1];
      if (n === "'") {
        flush();
        const res = scanAnsiC(src, i + 2);
        parts.push({ kind: 'ansi', value: res.value });
        i = res.end;
        continue;
      }
      if (n === '"') {
        flush();
        i = scanDoubleQuoted(src, i + 2, parts);
        continue;
      }
      if (n === '(') {
        flush();
        if (src[i + 2] === '(') {
          const res = scanBalancedParen(src, i + 2);
          let inner = res.inner;
          if (inner.startsWith('(') && inner.endsWith(')')) inner = inner.slice(1, -1);
          parts.push({ kind: 'arith', value: inner });
          i = res.end;
          continue;
        }
        const res = scanBalancedParen(src, i + 2);
        parts.push({ kind: 'cmdsub', value: res.inner });
        i = res.end;
        continue;
      }
      if (n === '{') {
        flush();
        const close = src.indexOf('}', i + 2);
        const end = close === -1 ? src.length : close + 1;
        parts.push({ kind: 'var', value: src.slice(i + 2, close === -1 ? src.length : close), raw: src.slice(i, end) });
        i = end;
        continue;
      }
      if (n && isNameStart(n)) {
        flush();
        let j = i + 1;
        while (j < src.length && isNameChar(src[j])) j++;
        parts.push({ kind: 'var', value: src.slice(i + 1, j), raw: src.slice(i, j) });
        i = j;
        continue;
      }
      if (n && /[0-9?@*$!#-]/.test(n)) {
        flush();
        parts.push({ kind: 'var', value: n, raw: src.slice(i, i + 2) });
        i += 2;
        continue;
      }
      buf += '$';
      i++;
      continue;
    }
    if (c === '`') {
      flush();
      const res = scanBacktick(src, i + 1);
      parts.push({ kind: 'cmdsub', value: res.inner, backtick: true });
      i = res.end;
      continue;
    }
    if (c === '*' || c === '?' || c === '[') {
      flush();
      parts.push({ kind: 'glob', value: c });
      i++;
      continue;
    }
    buf += c;
    i++;
  }
  flush();
  return { word: { raw: src.slice(start, i), parts }, end: i };
}

/** Lex a word from a raw fragment (used when splitting `NAME=value`). */
export function lexWord(raw: string): Word {
  const { word } = scanWord(raw, 0);
  return word;
}

/** Reconstruct the quote-free value of a word without variable/command expansion. */
export function wordLiteral(word: Word): string {
  let out = '';
  for (const p of word.parts) {
    switch (p.kind) {
      case 'literal':
      case 'single':
      case 'double':
      case 'ansi':
      case 'glob':
        out += p.value;
        break;
      case 'var':
        out += p.raw;
        break;
      case 'cmdsub':
        out += p.backtick ? '`' + p.value + '`' : '$(' + p.value + ')';
        break;
      case 'arith':
        out += '$((' + p.value + '))';
        break;
      case 'procsub':
        out += '<(' + p.value + ')';
        break;
    }
  }
  return out;
}

export function tokenize(src: string): Token[] {
  const tokens: Token[] = [];
  const n = src.length;
  let i = 0;

  while (i < n) {
    const c = src[i];
    if (c === ' ' || c === '\t' || c === '\r') {
      i++;
      continue;
    }
    if (c === '\\' && src[i + 1] === '\n') {
      i += 2;
      continue;
    }
    if (c === '\n') {
      tokens.push({ type: 'op', value: '\n', start: i, end: i + 1 });
      i++;
      continue;
    }
    if (c === '#') {
      // Comment when at token boundary.
      const prev = i === 0 ? '' : src[i - 1];
      if (i === 0 || WORD_BREAK.has(prev) || prev === '\n') {
        while (i < n && src[i] !== '\n') i++;
        continue;
      }
    }

    // Process substitution `<(...)` / `>(...)` acts like a filename argument whose
    // content is produced by an inner command. Capture it as a single word token.
    if ((c === '<' || c === '>') && src[i + 1] === '(') {
      const res = scanBalancedParen(src, i + 2);
      const word: Word = { raw: src.slice(i, res.end), parts: [{ kind: 'procsub', value: res.inner }] };
      tokens.push({ type: 'word', word, start: i, end: res.end });
      i = res.end;
      continue;
    }

    // IO redirections optionally preceded by a file descriptor number.
    if (isDigit(c)) {
      let j = i;
      while (j < n && isDigit(src[j])) j++;
      if (j < n && (src[j] === '<' || src[j] === '>')) {
        const fd = Number(src.slice(i, j));
        const rest = src.slice(j);
        let op = '';
        for (const cand of IO_OPS_3) if (rest.startsWith(cand)) { op = cand; break; }
        if (!op) for (const cand of IO_OPS_2) if (rest.startsWith(cand)) { op = cand; break; }
        if (!op) op = rest[0];
        if (op === '<<' || op === '<<-' || op === '<<<') {
          // fd + heredoc is legal but unusual; fall through
        }
        tokens.push({ type: 'io', op, fd, start: i, end: j + op.length });
        i = j + op.length;
        continue;
      }
    }

    // IO operators
    {
      const rest = src.slice(i);
      let op = '';
      for (const cand of IO_OPS_3) if (rest.startsWith(cand)) { op = cand; break; }
      if (!op) for (const cand of IO_OPS_2) if (rest.startsWith(cand)) { op = cand; break; }
      if (!op && (c === '>' || c === '<')) op = c;
      if (op) {
        tokens.push({ type: 'io', op, start: i, end: i + op.length });
        i += op.length;
        continue;
      }
    }

    // Control operators
    {
      const rest = src.slice(i);
      let op = '';
      for (const cand of ['&&', '||', '|&', ';;']) if (rest.startsWith(cand)) { op = cand; break; }
      if (!op && (c === ';' || c === '|' || c === '&' || c === '(' || c === ')')) op = c;
      if (op) {
        tokens.push({ type: 'op', value: op, start: i, end: i + op.length });
        i += op.length;
        continue;
      }
    }

    const { word, end } = scanWord(src, i);
    if (end === i) {
      // Safety valve: never loop forever on an unexpected character.
      i++;
      continue;
    }
    tokens.push({ type: 'word', word, start: i, end });
    i = end;
  }

  return attachHeredocs(src, tokens);
}

/** Attach heredoc bodies (`<<EOF ... EOF`) to their IO token and drop body tokens. */
function attachHeredocs(src: string, tokens: Token[]): Token[] {
  const result: Token[] = [];
  const dropRanges: Array<[number, number]> = [];
  for (let t = 0; t < tokens.length; t++) {
    const tok = tokens[t];
    result.push(tok);
    if (tok.type === 'io' && (tok.op === '<<' || tok.op === '<<-')) {
      const next = tokens[t + 1];
      if (next && next.type === 'word') {
        const delim = wordLiteral(next.word);
        result.push(next);
        t++;
        // find the newline that ends this command line
        let k = t + 1;
        while (k < tokens.length) {
          const tk = tokens[k];
          if (tk.type === 'op' && tk.value === '\n') break;
          k++;
        }
        const nl = tokens[k];
        if (nl) {
          const bodyStart = nl.end;
          let pos = bodyStart;
          const lines: string[] = [];
          let found = false;
          while (pos <= src.length) {
            const lineEnd = src.indexOf('\n', pos);
            const line = src.slice(pos, lineEnd === -1 ? src.length : lineEnd);
            const check = tok.op === '<<-' ? line.replace(/^\t+/, '') : line;
            if (check.trim() === delim) {
              dropRanges.push([bodyStart, lineEnd === -1 ? src.length : lineEnd]);
              // drop tokens that start inside the dropped range
              t = k;
              let m = k + 1;
              while (m < tokens.length && tokens[m].start < (lineEnd === -1 ? src.length : lineEnd)) m++;
              t = m - 1;
              found = true;
              break;
            }
            lines.push(line);
            if (lineEnd === -1) break;
            pos = lineEnd + 1;
          }
          if (found) tok.heredoc = lines.join('\n');
        }
      }
    }
  }
  // Remove tokens inside dropped heredoc bodies (already skipped via t index).
  return result.filter((tok) => !dropRanges.some(([a, b]) => tok.start >= a && tok.start < b));
}
