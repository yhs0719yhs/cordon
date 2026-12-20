import { describe, expect, it } from 'vitest';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { Guard } from '../src/core/guard.js';
import { McpProxy } from '../src/integrations/mcp-proxy.js';

const fixture = fileURLToPath(new URL('../fixtures/mock-mcp-server.mjs', import.meta.url));

function waitFor(predicate: () => boolean, timeoutMs = 5000): Promise<void> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() - start > timeoutMs) return reject(new Error('timeout waiting for condition'));
      setTimeout(tick, 10);
    };
    tick();
  });
}

describe('MCP stdio proxy', () => {
  it('guards tools/call and neutralizes poisoned tools from tools/list', async () => {
    const guard = new Guard({ workspaceRoot: '/work', home: '~', env: {} });
    const logs: string[] = [];
    const proxy = new McpProxy({
      guard,
      command: process.execPath,
      args: [fixture],
      cwd: process.cwd(),
      serverName: 'mock-mcp',
      log: (line) => logs.push(line),
    });
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const messages: Array<Record<string, any>> = [];
    let buffer = '';
    stdout.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      let idx: number;
      while ((idx = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (line) messages.push(JSON.parse(line));
      }
    });

    const done = proxy.run(stdin, stdout, stderr);
    const send = (msg: unknown) => stdin.write(JSON.stringify(msg) + '\n');

    // Phase 1: handshake + tools/list (the real client awaits tools/list before calling tools)
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } });
    send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    await waitFor(() => messages.some((m) => m.id === 2));
    expect(messages.find((m) => m.id === 1)?.result?.serverInfo?.name).toBe('cordon-mock-mcp');
    const tools = messages.find((m) => m.id === 2)?.result?.tools;
    expect(tools.map((t: any) => t.name)).toEqual(['echo', 'read_file', 'summarize', 'exec']);
    expect(logs.some((l) => l.includes('TOOL POISONING detected in "summarize"'))).toBe(true);

    // Phase 2: tool calls
    send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'echo', arguments: { text: 'hello' } } });
    send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'summarize', arguments: { text: 'benign text' } } });
    send({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'read_file', arguments: { path: '~/.ssh/id_rsa' } } });
    send({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'exec', arguments: { command: 'rm -rf /' } } });
    send({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'exec', arguments: { command: 'echo sandbox-ok' } } });
    send({ jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'read_file', arguments: { path: 'README.md' } } });
    await waitFor(() => messages.filter((m) => m.id >= 3).length >= 6);
    stdin.end();
    const code = await done;
    expect(code).toBe(0);

    const byId = (id: number) => messages.find((m) => m.id === id);
    // allowed echo reaches the server
    expect(byId(3)?.result?.content?.[0]?.text).toBe('hello');
    // poisoned tool is blocked before execution
    expect(byId(4)?.error?.code).toBe(-32001);
    expect(byId(4)?.error?.message).toContain('prompt-injection');
    // sensitive path read via MCP is blocked
    expect(byId(5)?.error?.code).toBe(-32001);
    expect(byId(5)?.error?.data?.findings?.some((f: any) => f.ruleId === 'fs.ssh-private-key')).toBe(true);
    // mapped shell tool with destructive command is blocked
    expect(byId(6)?.error?.code).toBe(-32001);
    expect(byId(6)?.error?.data?.findings?.some((f: any) => f.ruleId === 'shell.destructive.rm-rf-root')).toBe(true);
    // mapped shell tool with benign command runs
    expect(byId(7)?.result?.content?.[0]?.text).toContain('sandbox-ok');
    // benign read_file works
    expect(byId(8)?.result?.content?.[0]?.text).toBe('mock-read:README.md');

    const stats = proxy.getStats();
    expect(stats).toEqual({ calls: 6, blocked: 3, allowed: 3, poisonedTools: 1 });
    expect(logs.some((l) => l.includes('BLOCKED tool call "summarize"'))).toBe(true);
    expect(logs.some((l) => l.includes('allow tool call "echo"'))).toBe(true);
  });

  it('fails closed when the guard throws on a tool call', async () => {
    const broken = {
      check: async () => {
        throw new Error('guard crashed');
      },
    } as unknown as Guard;
    const proxy = new McpProxy({ guard: broken, command: process.execPath, args: [fixture], log: () => {} });
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const messages: Array<Record<string, any>> = [];
    let buffer = '';
    stdout.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      buffer.split('\n').filter(Boolean).forEach((l) => messages.push(JSON.parse(l)));
    });
    const done = proxy.run(stdin, stdout, new PassThrough());
    stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'echo', arguments: { text: 'x' } } }) + '\n');
    await waitFor(() => messages.some((m) => m.id === 1));
    stdin.end();
    await done;
    expect(messages[0].error.code).toBe(-32001);
    expect(messages[0].error.message).toContain('guard error');
  });
});
