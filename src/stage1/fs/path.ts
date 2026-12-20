/** Path normalization, virtual symlink resolution, glob matching. */

export interface PathOptions {
  cwd?: string;
  home?: string;
  symlinks?: Record<string, string>;
}

const DEFAULT_CWD = '/work';
const HOME_MARK = '~';

function decodePercentOnce(s: string): string {
  return s.replace(/%([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
}

/** Resolve `.` and `..` segments in a slash path. Absolute paths never escape above `/`. */
function resolveSegments(p: string): string {
  let prefix = '';
  let rest = p;
  const drive = /^([A-Za-z]):\/(.*)$/.exec(p);
  if (drive) {
    prefix = drive[1].toUpperCase() + ':/';
    rest = drive[2];
  } else if (p.startsWith('/')) {
    prefix = '/';
    rest = p.slice(1);
  } else if (p.startsWith(HOME_MARK)) {
    prefix = HOME_MARK + '/';
    rest = p.slice(2);
  }
  const out: string[] = [];
  for (const seg of rest.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (out.length > 0) out.pop();
      continue;
    }
    out.push(seg);
  }
  const joined = out.join('/');
  if (prefix === '/') return '/' + joined;
  if (prefix === HOME_MARK + '/') return joined ? HOME_MARK + '/' + joined : HOME_MARK;
  if (prefix) return prefix + joined;
  return joined;
}

/**
 * Normalize a path the way the OS would interpret it:
 * quote removal, backslash folding, percent-decoding, null-byte stripping,
 * `~` expansion, cwd joining, `.`/`..` resolution, and (when a virtual
 * filesystem is supplied) left-to-right symlink resolution — so `/tmp/link/..`
 * resolves through the link target just like the kernel does.
 *
 * Home is represented symbolically as `~` so rules are machine-independent.
 */
export function normalizePath(input: string, opts: PathOptions = {}): string {
  const home = opts.home ?? HOME_MARK;
  const cwd = resolveSegments(decodeAndClean(opts.cwd ?? DEFAULT_CWD, '/') || DEFAULT_CWD);
  const raw = decodeAndClean(input, cwd);
  if (!raw) return '';
  if (!opts.symlinks || Object.keys(opts.symlinks).length === 0) return resolveSegments(raw);

  const links: Array<[string, string]> = [];
  for (const [k, v] of Object.entries(opts.symlinks)) {
    const from = resolveSegments(decodeAndClean(k, cwd));
    const to = resolveSegments(decodeAndClean(v, cwd));
    links.push([from, to]);
  }
  return resolveWithSymlinks(raw, links);
}

function decodeAndClean(input: string, cwd: string): string {
  let p = (input ?? '').trim();
  if (p.length >= 2 && ((p.startsWith('"') && p.endsWith('"')) || (p.startsWith("'") && p.endsWith("'")))) {
    p = p.slice(1, -1);
  }
  if (!p) return '';
  // Percent-decode before cleaning so encoded traversal and encoded NULs are seen.
  for (let i = 0; i < 2 && p.includes('%'); i++) {
    const next = decodePercentOnce(p);
    if (next === p) break;
    p = next;
  }
  p = p.replace(/\0/g, '');
  if (p.includes('\\')) p = p.replace(/\\/g, '/');
  // Collapse `....//` style repeated-dot traversal into proper `..` segments.
  p = p.replace(/\/+\.{2,}\/+/g, '/../').replace(/^\.{2,}\/+/g, '../');

  if (p === '~' || p.startsWith('~/')) return p;
  if (p.startsWith('~')) p = '/' + p.slice(1);
  if (/^[A-Za-z]:\//.test(p)) return p;
  if (p.startsWith('/')) return p;
  const base = cwd === '' ? DEFAULT_CWD : cwd;
  return base === '/' ? '/' + p : base + '/' + p;
}

type Anchor = '' | '~' | string;

function splitAnchored(p: string): { anchor: Anchor; segs: string[] } {
  if (p === '~') return { anchor: '~', segs: [] };
  if (p.startsWith('~/')) return { anchor: '~', segs: p.slice(2).split('/').filter(Boolean) };
  const drive = /^([A-Za-z]:)\/(.*)$/.exec(p);
  if (drive) return { anchor: drive[1].toUpperCase(), segs: drive[2].split('/').filter(Boolean) };
  if (p.startsWith('/')) return { anchor: '', segs: p.slice(1).split('/').filter(Boolean) };
  return { anchor: '', segs: p.split('/').filter(Boolean) };
}

function joinAnchored(anchor: Anchor, segs: string[]): string {
  const body = segs.join('/');
  if (anchor === '~') return body ? `~/${body}` : '~';
  if (anchor === '') return '/' + body;
  return `${anchor}/${body}`;
}

/** Walk path segments left to right, expanding symlinks at each boundary before applying `..`. */
function resolveWithSymlinks(raw: string, links: Array<[string, string]>): string {
  let { anchor, segs } = splitAnchored(raw);
  const current: string[] = [];
  for (const seg of segs) {
    if (seg === '.' || seg === '') continue;
    if (seg === '..') {
      current.pop();
      continue;
    }
    current.push(seg);
    for (let round = 0; round < 8; round++) {
      const candidate = joinAnchored(anchor, current);
      const link = links.find(([from]) => from === candidate);
      if (!link) break;
      const target = splitAnchored(link[1]);
      anchor = target.anchor;
      current.length = 0;
      current.push(...target.segs);
    }
  }
  return joinAnchored(anchor, current);
}

/** True when `child` is `parent` itself or nested under it. */
export function isWithin(child: string, parent: string): boolean {
  if (!child || !parent) return false;
  if (parent === '/' || parent === '~/') return child.startsWith(parent);
  if (child === parent) return true;
  return child.startsWith(parent.endsWith('/') ? parent : parent + '/');
}

export function dirname(p: string): string {
  const i = p.lastIndexOf('/');
  if (i <= 0) return i === 0 ? '/' : '.';
  return p.slice(0, i);
}

export function basename(p: string): string {
  const i = p.lastIndexOf('/');
  return i === -1 ? p : p.slice(i + 1);
}

/** Convert a glob with `**`, `*`, `?` into a RegExp anchored to the full string. */
export function globToRegExp(glob: string): RegExp {
  let out = '^';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
    } else if (c === '?') {
      out += '[^/]';
    } else if ('\\^$.|+()[]{}'.includes(c)) {
      out += '\\' + c;
    } else {
      out += c;
    }
  }
  out += '$';
  return new RegExp(out);
}

export function matchGlob(path: string, glob: string): boolean {
  return globToRegExp(glob).test(path);
}

/** Heuristic: does this shell argument look like a filesystem path? */
export function looksLikePath(arg: string): boolean {
  if (!arg) return false;
  if (arg.startsWith('-') && !arg.startsWith('--') && !arg.includes('/')) return false;
  if (arg.startsWith('~/') || arg === '~') return true;
  if (arg.startsWith('./') || arg.startsWith('../') || arg.startsWith('/')) return true;
  if (/^[A-Za-z]:[\\/]/.test(arg)) return true;
  if (/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)+$/.test(arg)) return true;
  if (/^\.env(\..+)?$|^\.git$|^\.ssh$|^\.aws$|^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/.test(arg)) return true;
  if (/\.(pem|key|p12|pfx|crt|json|ya?ml|env|db|sqlite|txt|ts|js|py|sh|md|toml|ini|conf|cfg)$/i.test(arg)) return true;
  return false;
}
