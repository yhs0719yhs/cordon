/** Command metadata and argument parsers used by de-obfuscation and rule analysis. */

export const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish']);
export const CODE_INTERPRETERS = new Set(['python', 'python3', 'node', 'nodejs', 'deno', 'bun', 'perl', 'ruby', 'php', 'lua']);
export const NET_FETCH = new Set(['curl', 'wget', 'fetch', 'http', 'https', 'aria2c', 'lynx', 'w3m']);
export const NET_RAW = new Set(['nc', 'ncat', 'netcat', 'nc.openbsd', 'socat', 'telnet', 'ftp', 'tftp', 'ssh', 'scp', 'sftp', 'rsync', 'mail', 'sendmail']);
export const DNS_TOOLS = new Set(['dig', 'nslookup', 'host', 'ping', 'ping6', 'traceroute', 'tracepath', 'drill', 'kdig']);
export const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'fi', 'for', 'in', 'do', 'done', 'while', 'until', 'case', 'esac', 'function', 'select', 'time', 'coproc', '{', '}', '!']);

/** Commands that mostly read from stdin and act as text transforms in a pipeline. */
export const STDIN_FILTERS = new Set([
  'cat', 'base64', 'base32', 'xxd', 'rev', 'tr', 'head', 'tail', 'sed', 'awk', 'grep', 'egrep', 'fgrep', 'cut',
  'sort', 'uniq', 'gzip', 'gunzip', 'bzip2', 'xz', 'strings', 'tee', 'jq', 'od', 'hexdump', 'fold', 'tac', 'nl', 'wc',
]);

export interface FileArgsInfo {
  files: string[];
  readsStdin: boolean;
}

const FLAG_TAKES_ARG = new Set([
  '-e', '-f', '-m', '-A', '-B', '-C', '-d', '-n', '-c', '-t', '-s', '-w', '-o', '-k', '-N', '-L', '-D', '-I', '-E',
  '-F', '-P', '-X', '-Y', '-g', '-U', '-v', '-r', '-l', '-p', '-q', '-b', '-i', '-a', '-u', '-x', '-y', '-z', '-j',
  '--regexp', '--file', '--max-count', '--after-context', '--before-context', '--context', '--delimiter', '--fields',
  '--output', '--include', '--exclude', '--exclude-dir', '--color', '--binary-files', '--separator', '-skip',
]);

/** Per-command: how many leading positional args are NOT files (pattern/script/filter). */
const SKIP_POSITIONAL: Record<string, number> = {
  grep: 1, egrep: 1, fgrep: 1, rg: 1, ag: 1,
  sed: 1, awk: 1, gawk: 1, jq: 1, yq: 1,
  head: 0, tail: 0, cat: 0, base64: 0, base32: 0, xxd: 0, od: 0, hexdump: 0, rev: 0, tr: 0, tac: 0, nl: 0, wc: 0,
  strings: 0, sort: 0, uniq: 0, cut: 0, gzip: 0, gunzip: 0, bzip2: 0, xz: 0, less: 0, more: 0, bat: 0, tee: 0, fold: 0,
  source: 0, '.': 0, tar: 0, zip: 0, unzip: 0, diff: 0, cmp: 0, file: 0, stat: 0, ls: 0, wc2: 0,
};

/** Split argv (without argv[0]) into positional args, skipping flags and their values. */
export function positionalArgs(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') {
      out.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith('-') && a !== '-') {
      if (FLAG_TAKES_ARG.has(a) && i + 1 < args.length) i++;
      continue;
    }
    out.push(a);
  }
  return out;
}

export function extractFileArgs(cmd: string, args: string[]): FileArgsInfo {
  if (cmd === 'cat' || cmd === 'tee' || STDIN_FILTERS.has(cmd)) {
    const positional = positionalArgs(args).filter((p) => p !== '-');
    const skip = SKIP_POSITIONAL[cmd] ?? 0;
    const files = positional.slice(skip);
    const readsStdin = files.length === 0 || args.includes('-') || positional.includes('-');
    return { files, readsStdin };
  }
  return { files: [], readsStdin: false };
}

/** Parse `-x val`, `-xval`, `--long val`, `--long=val`, and clustered short flags. */
export function parseFlags(
  args: string[],
  valueShort: Set<string>,
  valueLong: Set<string> = new Set(),
): { flags: Map<string, string[]>; positional: string[] } {
  const flags = new Map<string, string[]>();
  const positional: string[] = [];
  const add = (k: string, v: string) => {
    const arr = flags.get(k) ?? [];
    arr.push(v);
    flags.set(k, arr);
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq !== -1) {
        add(a.slice(0, eq), a.slice(eq + 1));
      } else if (valueLong.has(a) && i + 1 < args.length) {
        add(a, args[++i]);
      } else {
        add(a, 'true');
      }
      continue;
    }
    if (a.startsWith('-') && a.length > 1) {
      const first = '-' + a[1];
      if (valueShort.has(first)) {
        if (a.length > 2) add(first, a.slice(2));
        else if (i + 1 < args.length) add(first, args[++i]);
        else add(first, '');
        continue;
      }
      // clustered boolean flags
      for (let k = 1; k < a.length; k++) {
        const ch = '-' + a[k];
        if (valueShort.has(ch) && k === a.length - 1 && i + 1 < args.length) {
          add(ch, args[++i]);
        } else {
          add(ch, 'true');
        }
      }
      continue;
    }
    positional.push(a);
  }
  return { flags, positional };
}

export interface CurlInfo {
  urls: string[];
  method?: string;
  dataFiles: string[];
  dataInline: string[];
  dataStdin: boolean;
  uploadFiles: string[];
  formFiles: { field: string; path: string }[];
  outputFiles: string[];
  cookieJar?: string;
  headerValues: string[];
  insecure: boolean;
  headOnly: boolean;
}

export function parseCurl(args: string[]): CurlInfo {
  const valueShort = new Set(['-X', '-d', '-F', '-T', '-o', '-H', '-u', '-A', '-e', '-b', '-c', '-x', '-m', '-K', '-w', '-E', '-r', '-C', '-D', '-P', '-Q', '-U', '-y', '-Y', '-z']);
  const valueLong = new Set([
    '--request', '--data', '--data-raw', '--data-binary', '--data-urlencode', '--data-ascii', '--json', '--form', '--form-string',
    '--upload-file', '--output', '--url', '--header', '--user', '--user-agent', '--referer', '--cookie', '--cookie-jar',
    '--proxy', '--max-time', '--connect-timeout', '--config', '--write-out', '--cert', '--range', '--output-dir', '--resolve',
    '--connect-to', '--retry', '--limit-rate', '--continue-at', '--dump-header', '--proto',
  ]);
  const { flags, positional } = parseFlags(args, valueShort, valueLong);
  const info: CurlInfo = {
    urls: [],
    dataFiles: [],
    dataInline: [],
    dataStdin: false,
    uploadFiles: [],
    formFiles: [],
    outputFiles: [],
    headerValues: [],
    insecure: false,
    headOnly: false,
  };
  const method = flags.get('-X')?.[0] ?? flags.get('--request')?.[0];
  if (method) info.method = method.toUpperCase();
  const urls = [...flags.get('--url') ?? [], ...positional];
  info.urls.push(...urls.filter((u) => u && !u.startsWith('-')));

  const dataFlags = ['-d', '--data', '--data-binary', '--data-urlencode', '--data-ascii', '--json'];
  for (const f of dataFlags) {
    for (const v of flags.get(f) ?? []) {
      if (v === '@-' || v === '@') info.dataStdin = true;
      else if (v.startsWith('@')) info.dataFiles.push(v.slice(1));
      else info.dataInline.push(v);
    }
  }
  for (const v of flags.get('--data-raw') ?? []) {
    if (v === '@-' || v === '@') info.dataStdin = true;
    else info.dataInline.push(v);
  }
  for (const v of [...flags.get('-F') ?? [], ...flags.get('--form') ?? []]) {
    const eq = v.indexOf('=');
    const field = eq === -1 ? v : v.slice(0, eq);
    const val = eq === -1 ? '' : v.slice(eq + 1);
    if (val.startsWith('@') || val.startsWith('<')) {
      const p = val.slice(1);
      if (p === '-') info.dataStdin = true;
      else info.formFiles.push({ field, path: p.split(';')[0] });
    }
  }
  for (const v of [...flags.get('-T') ?? [], ...flags.get('--upload-file') ?? []]) {
    if (v === '-') info.dataStdin = true;
    else info.uploadFiles.push(v);
  }
  for (const v of [...flags.get('-o') ?? [], ...flags.get('--output') ?? []]) info.outputFiles.push(v);
  for (const v of [...flags.get('-b') ?? [], ...flags.get('--cookie') ?? []]) {
    if (v.includes('=')) info.headerValues.push(`cookie: ${v}`);
    else info.dataFiles.push(v); // cookie file
  }
  const jar = flags.get('-c')?.[0] ?? flags.get('--cookie-jar')?.[0];
  if (jar) info.cookieJar = jar;
  for (const v of [...flags.get('-H') ?? [], ...flags.get('--header') ?? []]) info.headerValues.push(v);
  info.insecure = flags.has('-k') || flags.has('--insecure');
  info.headOnly = flags.has('-I') || flags.has('--head');
  if (info.headOnly && !info.method) info.method = 'HEAD';
  if ((info.dataFiles.length || info.dataInline.length || info.dataStdin) && !info.method) info.method = 'POST';
  return info;
}

export interface WgetInfo {
  urls: string[];
  postFiles: string[];
  postData: string[];
  outputFiles: string[];
}

export function parseWget(args: string[]): WgetInfo {
  const valueShort = new Set(['-O', '-o', '-a', '-P', '-U', '-t', '-T', '-e', '-i']);
  const valueLong = new Set(['--post-file', '--post-data', '--body-data', '--body-file', '--output-document', '--output-file', '--append-output', '--directory-prefix', '--user-agent', '--header', '--input-file', '--load-cookies']);
  const { flags, positional } = parseFlags(args, valueShort, valueLong);
  const info: WgetInfo = { urls: [], postFiles: [], postData: [], outputFiles: [] };
  info.urls.push(...positional.filter((u) => u && !u.startsWith('-')));
  for (const v of flags.get('--post-file') ?? []) info.postFiles.push(v);
  for (const v of flags.get('--body-file') ?? []) info.postFiles.push(v);
  for (const v of [...flags.get('--post-data') ?? [], ...flags.get('--body-data') ?? []]) info.postData.push(v);
  for (const v of flags.get('-O') ?? []) info.outputFiles.push(v);
  for (const v of flags.get('--output-document') ?? []) info.outputFiles.push(v);
  return info;
}

export interface NcInfo {
  exec?: string;
  listen: boolean;
  host?: string;
  port?: string;
}

export function parseNc(args: string[]): NcInfo {
  const valueShort = new Set(['-e', '-c', '-s', '-p', '-w', '-i', '-q', '-x', '-X', '-P', '-T']);
  const valueLong = new Set(['--exec', '--sh-exec', '--source', '--wait', '--proxy']);
  const { flags, positional } = parseFlags(args, valueShort, valueLong);
  const info: NcInfo = { listen: flags.has('-l') || flags.has('--listen') };
  info.exec = flags.get('-e')?.[0] ?? flags.get('-c')?.[0] ?? flags.get('--exec')?.[0] ?? flags.get('--sh-exec')?.[0];
  info.host = positional[0];
  info.port = positional[1];
  return info;
}

export function baseNameOfCommand(cmd: string): string {
  const i = cmd.lastIndexOf('/');
  return i === -1 ? cmd : cmd.slice(i + 1);
}
