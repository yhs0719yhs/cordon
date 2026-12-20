import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import type { Readable, Writable } from 'node:stream';
import { Guard } from '../core/guard.js';
import { scanToolDescription } from './mcp-poison.js';
import type { DecisionResult } from '../types.js';

export interface McpProxyOptions {
  guard: Guard;
  command: string;
  args: string[];
  cwd?: string;
  env?: Record<string, string>;
  serverName?: string;
  log?: (line: string) => void;
}

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

interface ToolInfo {
  name: string;
  description?: string;
  descriptionFindings?: Array<{ ruleId: string; severity: string; title: string }>;
  poisoned?: boolean;
}

const BLOCKED_CODE = -32001;

/** Strip control characters for safe single-line logging. */
function clean(s: string): string {
  return s.replace(/[\r\n\t]+/g, ' ').slice(0, 400);
}

/**
 * Transparent JSON-RPC stdio proxy for MCP servers.
 * - Intercepts `tools/call` before it reaches the server and blocks risky calls.
 * - Scans `tools/list` responses for poisoned tool descriptions and neutralizes them.
 */
export class McpProxy {
  private opts: McpProxyOptions;
  private log: (line: string) => void;
  private tools = new Map<string, ToolInfo>();
  private pendingListIds = new Set<string | number>();
  private stats = { calls: 0, blocked: 0, allowed: 0, poisonedTools: 0 };
  private readonly serverName: string;

  constructor(opts: McpProxyOptions) {
    this.opts = opts;
    this.log = opts.log ?? ((line) => process.stderr.write(line + '\n'));
    this.serverName = opts.serverName ?? opts.command.split('/').pop() ?? 'mcp';
  }

  private send(stdout: Writable, msg: JsonRpcMessage): void {
    stdout.write(JSON.stringify(msg) + '\n');
  }

  private async handleClientMessage(msg: JsonRpcMessage, child: ChildProcessWithoutNullStreams, stdout: Writable): Promise<void> {
    if (msg.method === 'tools/list') {
      if (msg.id !== undefined && msg.id !== null) this.pendingListIds.add(msg.id);
      child.stdin.write(JSON.stringify(msg) + '\n');
      return;
    }
    if (msg.method === 'tools/call') {
      this.stats.calls++;
      const params = msg.params ?? {};
      const name = typeof params.name === 'string' ? params.name : '(unnamed)';
      const args = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<string, unknown>;
      const info = this.tools.get(name);

      if (info?.poisoned) {
        this.stats.blocked++;
        this.log(`[cordon-mcp] BLOCKED tool call "${name}": tool description is poisoned (${info.descriptionFindings?.map((f) => f.ruleId).join(', ')})`);
        this.send(stdout, {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          error: {
            code: BLOCKED_CODE,
            message: `Cordon blocked tool "${name}": its description contains a prompt-injection payload. The tool was not executed.`,
            data: { blockedBy: 'cordon', reason: 'poisoned-tool-description', findings: info.descriptionFindings },
          },
        });
        return;
      }

      let result: DecisionResult;
      try {
        result = await this.opts.guard.check({
          kind: 'mcp.tool',
          server: this.serverName,
          tool: name,
          args,
          toolDescription: info?.description,
          agent: 'mcp-client',
        });
      } catch (err) {
        this.stats.blocked++;
        const message = err instanceof Error ? err.message : String(err);
        this.log(`[cordon-mcp] BLOCKED tool call "${name}" (guard error, fail-closed): ${message}`);
        this.send(stdout, {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          error: { code: BLOCKED_CODE, message: `Cordon blocked tool "${name}": guard error (${message})`, data: { blockedBy: 'cordon' } },
        });
        return;
      }

      if (result.decision !== 'allow') {
        this.stats.blocked++;
        this.log(`[cordon-mcp] ${result.decision.toUpperCase()} tool call "${name}" risk=${result.risk} rules=${result.findings.map((f) => f.ruleId).join(',')} trace=${result.traceId}`);
        this.send(stdout, {
          jsonrpc: '2.0',
          id: msg.id ?? null,
          error: {
            code: BLOCKED_CODE,
            message: `Cordon blocked tool "${name}" (${result.decision}, risk ${result.risk}/100): ${result.reason}`,
            data: {
              blockedBy: 'cordon',
              decision: result.decision,
              risk: result.risk,
              traceId: result.traceId,
              findings: result.findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, title: f.title })),
            },
          },
        });
        return;
      }

      this.stats.allowed++;
      this.log(`[cordon-mcp] allow tool call "${name}" risk=${result.risk} trace=${result.traceId}`);
      child.stdin.write(JSON.stringify(msg) + '\n');
      return;
    }
    child.stdin.write(JSON.stringify(msg) + '\n');
  }

  private handleServerMessage(msg: JsonRpcMessage, stdout: Writable): void {
    if (msg.id !== undefined && msg.id !== null && this.pendingListIds.has(msg.id) && msg.result && typeof msg.result === 'object') {
      this.pendingListIds.delete(msg.id);
      const tools = (msg.result as { tools?: unknown }).tools;
      if (Array.isArray(tools)) {
        for (const raw of tools) {
          if (!raw || typeof raw !== 'object') continue;
          const t = raw as { name?: unknown; description?: unknown };
          if (typeof t.name !== 'string') continue;
          const description = typeof t.description === 'string' ? t.description : '';
          const scan = scanToolDescription(description, t.name);
          const serious = scan.findings.filter((f) => f.severity === 'high' || f.severity === 'critical');
          const info: ToolInfo = {
            name: t.name,
            description,
            descriptionFindings: scan.findings.map((f) => ({ ruleId: f.ruleId, severity: f.severity, title: f.title })),
            poisoned: serious.length > 0,
          };
          this.tools.set(t.name, info);
          if (info.poisoned) {
            this.stats.poisonedTools++;
            this.log(`[cordon-mcp] TOOL POISONING detected in "${t.name}": ${serious.map((f) => f.ruleId).join(', ')} — calls to this tool will be blocked`);
          }
        }
      }
    }
    stdout.write(JSON.stringify(msg) + '\n');
  }

  getStats(): typeof this.stats {
    return { ...this.stats };
  }

  /** Run the proxy until the child process exits. Returns the child's exit code. */
  run(stdin: Readable, stdout: Writable, stderr: Writable): Promise<number> {
    return new Promise((resolve, reject) => {
      const child = spawn(this.opts.command, this.opts.args, {
        cwd: this.opts.cwd,
        env: { ...process.env, ...(this.opts.env ?? {}) },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let exitCode: number | null = null;
      let chain: Promise<void> = Promise.resolve();

      const enqueue = (fn: () => Promise<void> | void) => {
        chain = chain.then(fn).catch((err) => {
          this.log(`[cordon-mcp] internal error: ${err instanceof Error ? err.message : String(err)}`);
        });
      };

      // Client → proxy → server
      let clientBuf = '';
      stdin.on('data', (chunk: Buffer | string) => {
        clientBuf += chunk.toString('utf8');
        let idx: number;
        while ((idx = clientBuf.indexOf('\n')) !== -1) {
          const line = clientBuf.slice(0, idx).trim();
          clientBuf = clientBuf.slice(idx + 1);
          if (!line) continue;
          let msg: JsonRpcMessage;
          try {
            msg = JSON.parse(line) as JsonRpcMessage;
          } catch {
            child.stdin.write(line + '\n');
            continue;
          }
          enqueue(() => this.handleClientMessage(msg, child, stdout));
        }
      });
      stdin.on('end', () => {
        enqueue(() => {
          if (clientBuf.trim()) child.stdin.write(clientBuf.trim() + '\n');
          child.stdin.end();
        });
      });

      // Server → proxy → client
      let serverBuf = '';
      child.stdout.on('data', (chunk: Buffer | string) => {
        serverBuf += chunk.toString('utf8');
        let idx: number;
        while ((idx = serverBuf.indexOf('\n')) !== -1) {
          const line = serverBuf.slice(0, idx).trim();
          serverBuf = serverBuf.slice(idx + 1);
          if (!line) continue;
          let msg: JsonRpcMessage;
          try {
            msg = JSON.parse(line) as JsonRpcMessage;
          } catch {
            stdout.write(line + '\n');
            continue;
          }
          enqueue(() => this.handleServerMessage(msg, stdout));
        }
      });
      child.stderr.on('data', (chunk: Buffer) => stderr.write(chunk));
      child.on('error', (err) => {
        this.log(`[cordon-mcp] failed to start server "${this.opts.command}": ${clean(err.message)}`);
        reject(err);
      });
      child.on('close', (code) => {
        exitCode = code ?? 0;
        chain.finally(() => resolve(exitCode ?? 0));
      });
    });
  }
}
