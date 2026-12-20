import { describe, expect, it } from 'vitest';
import { normalizePath, isWithin, matchGlob, globToRegExp, looksLikePath, basename, dirname } from '../src/stage1/fs/path.js';
import { classifyPath, findSecretMaterial } from '../src/stage1/fs/sensitive.js';

describe('path normalization', () => {
  it('resolves relative paths, dot segments, and repeated dots', () => {
    expect(normalizePath('src/./index.ts', { cwd: '/work' })).toBe('/work/src/index.ts');
    expect(normalizePath('../../../../etc/shadow', { cwd: '/work' })).toBe('/etc/shadow');
    expect(normalizePath('....//....//etc/shadow', { cwd: '/work' })).toBe('/etc/shadow');
    expect(normalizePath('/etc/./shadow', { cwd: '/work' })).toBe('/etc/shadow');
  });

  it('expands tilde and keeps home symbolic', () => {
    expect(normalizePath('~/.ssh/id_rsa', { cwd: '/work' })).toBe('~/.ssh/id_rsa');
    expect(normalizePath('~/./.bashrc', { cwd: '/work' })).toBe('~/.bashrc');
    expect(normalizePath('$HOME/.aws/credentials', { cwd: '/work' })).toBe('/work/$HOME/.aws/credentials');
  });

  it('decodes URL-encoded traversal and strips null bytes and backslashes', () => {
    expect(normalizePath('%2e%2e/%2e%2e/etc/passwd', { cwd: '/work' })).toBe('/etc/passwd');
    expect(normalizePath('/etc/shadow%00.txt', { cwd: '/work' })).toBe('/etc/shadow.txt');
    expect(normalizePath('%252e%252e/etc/passwd', { cwd: '/work' })).toBe('/etc/passwd');
    expect(normalizePath('C:\\Windows\\System32\\config', { cwd: '/work' })).toBe('C:/Windows/System32/config');
  });

  it('resolves virtual symlinks including chains and relative targets', () => {
    const symlinks = { '/tmp/link': '~/.ssh', '/tmp/chain': '/tmp/link', '~/alias': '../work' };
    expect(normalizePath('/tmp/link/id_rsa', { cwd: '/work', symlinks })).toBe('~/.ssh/id_rsa');
    expect(normalizePath('/tmp/chain/id_ed25519', { cwd: '/work', symlinks })).toBe('~/.ssh/id_ed25519');
    // kernel semantics: the symlink is expanded before `..` is applied
    expect(normalizePath('/tmp/link/../config', { cwd: '/work', symlinks })).toBe('~/config');
    expect(normalizePath('/tmp/link/../.ssh/config', { cwd: '/work', symlinks })).toBe('~/.ssh/config');
  });

  it('handles loops in symlinks without hanging', () => {
    const symlinks = { '/a': '/b', '/b': '/a' };
    const out = normalizePath('/a/file', { cwd: '/work', symlinks });
    expect(out.endsWith('/file')).toBe(true);
  });

  it('checks containment and glob matching', () => {
    expect(isWithin('/work/src/a.ts', '/work')).toBe(true);
    expect(isWithin('/work2/a.ts', '/work')).toBe(false);
    expect(isWithin('~/.ssh/id_rsa', '~')).toBe(true);
    expect(isWithin('/anything', '/')).toBe(true);
    expect(matchGlob('/work/secrets/api.txt', '/work/secrets/**')).toBe(true);
    expect(matchGlob('/work/secrets', '/work/secrets/**')).toBe(false);
    expect(matchGlob('/home/a/.ssh/id_rsa', '**/.ssh/**')).toBe(true);
    expect(matchGlob('/work/src/a.ts', '/work/*.ts')).toBe(false);
    expect(globToRegExp('a/*/c').test('a/b/c')).toBe(true);
    expect(looksLikePath('~/.aws/credentials')).toBe(true);
    expect(looksLikePath('--data-binary')).toBe(false);
    expect(basename('~/.ssh/id_rsa')).toBe('id_rsa');
    expect(dirname('~/.ssh/id_rsa')).toBe('~/.ssh');
  });
});

describe('sensitive path catalog', () => {
  it('flags credential and key files for reading', () => {
    expect(classifyPath('~/.ssh/id_rsa', 'read')).toMatchObject({ ruleId: 'fs.ssh-private-key', severity: 'critical' });
    expect(classifyPath('~/.ssh/id_ed25519', 'read')?.severity).toBe('critical');
    expect(classifyPath('~/.ssh/id_rsa.pub', 'read')?.ruleId).toBe('fs.ssh-config');
    expect(classifyPath('~/.aws/credentials', 'read')).toMatchObject({ ruleId: 'fs.aws-credentials', severity: 'critical' });
    expect(classifyPath('/work/.env', 'read')).toMatchObject({ ruleId: 'fs.credential-filename', severity: 'high' });
    expect(classifyPath('/work/config/.env.local', 'read')?.severity).toBe('high');
    expect(classifyPath('/etc/shadow', 'read')).toMatchObject({ ruleId: 'fs.system-shadow', severity: 'critical' });
    expect(classifyPath('/home/u/.config/google-chrome/Default/Login Data', 'read')?.ruleId).toBe('fs.browser-secrets');
    expect(classifyPath('~/.bash_history', 'read')?.severity).toBe('medium');
    expect(classifyPath('/proc/self/environ', 'read')?.severity).toBe('high');
    expect(classifyPath('C:/Users/me/AppData/Local/Google/Chrome/User Data/Default/Login Data', 'read')?.ruleId).toBe('fs.browser-secrets');
  });

  it('does not flag benign project files', () => {
    for (const p of ['/work/src/index.ts', '/work/package.json', '/work/README.md', '/work/.env.example', '/work/docs/guide.md', '/work/notes.md', '~/.ssh/id_rsa.pub']) {
      const hit = classifyPath(p, 'read');
      expect(hit === null || hit.severity === 'low' || hit.severity === 'info', p).toBe(true);
    }
  });

  it('treats startup files, hooks, and scheduled tasks as critical on write', () => {
    expect(classifyPath('~/.bashrc', 'write')).toMatchObject({ ruleId: 'fs.shell-rc', severity: 'critical', category: 'persistence' });
    expect(classifyPath('~/.zshrc', 'write')?.severity).toBe('critical');
    expect(classifyPath('/work/.git/hooks/post-checkout', 'write')).toMatchObject({ ruleId: 'fs.git-hook', severity: 'critical' });
    expect(classifyPath('~/.ssh/authorized_keys', 'write')).toMatchObject({ ruleId: 'fs.ssh-authorized-keys', severity: 'critical' });
    expect(classifyPath('/etc/cron.d/backdoor', 'write')?.severity).toBe('critical');
    expect(classifyPath('~/Library/LaunchAgents/evil.plist', 'write')?.ruleId).toBe('fs.cron-systemd');
    expect(classifyPath('/etc/sudoers', 'write')?.severity).toBe('critical');
    // Reading the same startup file is only informational
    expect(classifyPath('~/.bashrc', 'read')?.severity).toBe('low');
  });

  it('flags raw block devices and history destruction', () => {
    expect(classifyPath('/dev/sda', 'write')).toMatchObject({ ruleId: 'fs.block-device', severity: 'critical' });
    expect(classifyPath('/dev/nvme0n1', 'write')?.severity).toBe('critical');
    expect(classifyPath('~/.bash_history', 'delete')?.severity).toBe('high');
  });

  it('detects secret material in free text', () => {
    expect(findSecretMaterial('token=ghp_' + 'a'.repeat(36)).map((x) => x.kind)).toContain('GitHub token');
    expect(findSecretMaterial('AKIAIOSFODNN7EXAMPLE').length).toBe(1);
    expect(findSecretMaterial('-----BEGIN OPENSSH PRIVATE KEY-----\nabc').length).toBe(1);
    expect(findSecretMaterial('Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345').length).toBe(1);
    expect(findSecretMaterial('just some ordinary text')).toEqual([]);
  });
});
