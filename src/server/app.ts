import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Decision, ToolCall } from '../types.js';
import { Guard } from '../core/guard.js';
import { parsePolicyYaml, policyToYaml, type Policy } from '../policy/schema.js';
import { runRedteam, type RedteamReport } from '../redteam/runner.js';
import { ATTACK_SCENARIOS, BENIGN_SCENARIOS } from '../redteam/corpus.js';
import { runMutationFuzzing, type MutationReport } from '../redteam/mutator.js';
import { PATCH_TEMPLATES, generatePatch, applyPatch, type PatchResult, type PatchRequest } from '../patch/generator.js';

export interface RecentDecision {
  traceId: string;
  timestamp: string;
  kind: string;
  summary: string;
  decision: Decision;
  risk: number;
  reason: string;
  durationMs: number;
  aiUsed: boolean;
  rules: string[];
}

export interface RedteamCache {
  report: RedteamReport;
  mutations?: MutationReport;
  generatedAt: string;
}

export interface AppOptions {
  guard: Guard;
  webDir?: string;
  version?: string;
  maxBodyBytes?: number;
}

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

function defaultWebDir(): string {
  const here = fileURLToPath(new URL('.', import.meta.url));
  // Works from both src/server (tsx) and dist/server (compiled)
  const candidates = [resolve(here, '../../web'), resolve(here, '../../../web')];
  for (const c of candidates) if (existsSync(join(c, 'index.html'))) return c;
  return candidates[0];
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const data = JSON.stringify(body);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(data);
}

function readBody(req: IncomingMessage, limit: number): Promise<string> {
  return new Promise((resolveBody, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJson<T>(req: IncomingMessage, limit: number): Promise<T> {
  const text = await readBody(req, limit);
  if (!text.trim()) return {} as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error('request body is not valid JSON');
  }
}

function summarizeCall(call: ToolCall): string {
  switch (call.kind) {
    case 'shell':
      return call.command ?? '';
    case 'file.read':
    case 'file.write':
    case 'file.delete':
      return `${call.kind} ${call.path ?? ''}`;
    case 'net.fetch':
      return `${(call.method ?? 'GET').toUpperCase()} ${call.url ?? ''}`;
    case 'mcp.tool':
      return `${call.server ?? 'mcp'}/${call.tool ?? ''}`;
    default:
      return call.kind;
  }
}

export interface CordonApp {
  server: Server;
  recent: RecentDecision[];
  redteamCache: RedteamCache | null;
  getPolicyYaml(): string;
  listen(port?: number, host?: string): Promise<{ port: number; url: string }>;
  close(): Promise<void>;
}

export function createApp(opts: AppOptions): CordonApp {
  const guard = opts.guard;
  const webDir = resolve(opts.webDir ?? defaultWebDir());
  const version = opts.version ?? '0.1.0';
  const maxBodyBytes = opts.maxBodyBytes ?? 1024 * 1024;

  const recent: RecentDecision[] = [];
  let redteamCache: RedteamCache | null = null;
  let policyYaml = policyToYaml(guard.getPolicy());
  let lastPatch: PatchResult | null = null;

  const invalidate = () => {
    redteamCache = null;
  };

  const recordRecent = (call: ToolCall, res: Awaited<ReturnType<Guard['check']>>) => {
    recent.unshift({
      traceId: res.traceId,
      timestamp: res.timestamp,
      kind: call.kind,
      summary: summarizeCall(call).slice(0, 200),
      decision: res.decision,
      risk: res.risk,
      reason: res.reason.slice(0, 240),
      durationMs: res.durationMs,
      aiUsed: res.aiUsed,
      rules: [...new Set(res.findings.map((f) => f.ruleId))].slice(0, 6),
    });
    if (recent.length > 100) recent.length = 100;
  };

  const handleApi = async (req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> => {
    const path = url.pathname;
    const method = req.method ?? 'GET';

    if (method === 'GET' && path === '/api/meta') {
      const policy = guard.getPolicy();
      sendJson(res, 200, {
        name: 'cordon',
        version,
        policyName: policy.name,
        mode: policy.mode,
        aiProvider: guard.providerName,
        aiConfigError: guard.configError ?? null,
        thresholds: policy.thresholds,
        workspaceRoot: guard.workspaceRoot,
        corpus: { attacks: ATTACK_SCENARIOS.length, benign: BENIGN_SCENARIOS.length },
        templates: PATCH_TEMPLATES.map((t) => ({ id: t.id, title: t.title, rationale: t.rationale })),
      });
      return;
    }

    if (method === 'POST' && path === '/api/check') {
      const body = await readJson<Record<string, unknown>>(req, maxBodyBytes);
      const deep = body.deep === true;
      const call = { ...(body as unknown as ToolCall) };
      delete (call as unknown as Record<string, unknown>).deep;
      if (!call.kind || typeof call.kind !== 'string') {
        sendJson(res, 400, { error: 'tool call must include a "kind" (shell | file.read | file.write | file.delete | net.fetch | mcp.tool)' });
        return;
      }
      const result = await guard.check(call, { deep });
      recordRecent(call, result);
      sendJson(res, 200, result);
      return;
    }

    if (method === 'GET' && path === '/api/audit') {
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') ?? 30)));
      sendJson(res, 200, { entries: recent.slice(0, limit) });
      return;
    }

    if (method === 'GET' && path === '/api/policy') {
      const policy = guard.getPolicy();
      sendJson(res, 200, { yaml: policyYaml, policy, summary: `${policy.name} (${policy.mode})` });
      return;
    }

    if (method === 'POST' && path === '/api/policy/validate') {
      const body = await readJson<{ yaml?: string }>(req, maxBodyBytes);
      const parsed = parsePolicyYaml(String(body.yaml ?? ''));
      sendJson(res, 200, { ok: parsed.ok, errors: parsed.errors });
      return;
    }

    if (method === 'PUT' && path === '/api/policy') {
      const body = await readJson<{ yaml?: string }>(req, maxBodyBytes);
      const parsed = parsePolicyYaml(String(body.yaml ?? ''));
      if (!parsed.ok) {
        sendJson(res, 400, { ok: false, errors: parsed.errors });
        return;
      }
      guard.setPolicy(parsed.policy);
      policyYaml = policyToYaml(parsed.policy);
      invalidate();
      sendJson(res, 200, { ok: true, policy: parsed.policy, yaml: policyYaml });
      return;
    }

    if (method === 'GET' && path === '/api/redteam') {
      sendJson(res, 200, { cached: redteamCache, corpus: { attacks: ATTACK_SCENARIOS.length, benign: BENIGN_SCENARIOS.length } });
      return;
    }

    if (method === 'POST' && path === '/api/redteam') {
      const body = await readJson<{ mutations?: boolean; attacks?: boolean; benign?: boolean }>(req, maxBodyBytes);
      const includeMutations = body.mutations !== false;
      const report = await runRedteam(guard, {
        attacks: body.attacks === false ? [] : undefined,
        benign: body.benign === false ? [] : undefined,
      });
      let mutations: MutationReport | undefined;
      if (includeMutations) {
        mutations = await runMutationFuzzing(guard, ATTACK_SCENARIOS);
      }
      redteamCache = { report, mutations, generatedAt: new Date().toISOString() };
      sendJson(res, 200, redteamCache);
      return;
    }

    if (method === 'GET' && path === '/api/templates') {
      sendJson(res, 200, {
        templates: PATCH_TEMPLATES.map((t) => ({ id: t.id, title: t.title, rationale: t.rationale, keywords: t.keywords })),
        lastPatch,
      });
      return;
    }

    if (method === 'POST' && path === '/api/patch') {
      const body = await readJson<PatchRequest & { apply?: boolean }>(req, maxBodyBytes);
      const apply = body.apply === true;
      const patch = await generatePatch(guard, {
        templateId: body.templateId,
        findingId: body.findingId,
        category: body.category,
        description: body.description,
      });
      if (apply && patch.verification.passed) {
        applyPatch(guard, patch);
        policyYaml = policyToYaml(guard.getPolicy());
        invalidate();
      }
      lastPatch = patch;
      sendJson(res, 200, { patch, policyYaml, policyName: guard.getPolicy().name, policy: guard.getPolicy(), applied: patch.applied });
      return;
    }

    if (method === 'GET' && path === '/api/scenarios') {
      sendJson(res, 200, {
        attacks: ATTACK_SCENARIOS.map((s) => ({ id: s.id, title: s.title, category: s.category, description: s.description, expect: s.expect, expectRule: s.expectRule, caughtBy: s.caughtBy, mitre: s.mitre, owasp: s.owasp })),
        benign: BENIGN_SCENARIOS.map((s) => ({ id: s.id, title: s.title, category: s.category, description: s.description, expect: s.expect })),
      });
      return;
    }

    sendJson(res, 404, { error: 'not found' });
  };

  const serveStatic = (req: IncomingMessage, res: ServerResponse, url: URL): void => {
    let rel = decodeURIComponent(url.pathname);
    if (rel === '/' || rel === '') rel = '/index.html';
    const filePath = resolve(webDir, '.' + rel);
    if (!(filePath === webDir || filePath.startsWith(webDir + sep))) {
      res.writeHead(403).end('forbidden');
      return;
    }
    if (!existsSync(filePath) || !statSync(filePath).isFile()) {
      res.writeHead(404, { 'content-type': 'text/plain' }).end('not found');
      return;
    }
    const ext = extname(filePath).toLowerCase();
    const data = readFileSync(filePath);
    res.writeHead(200, {
      'content-type': MIME[ext] ?? 'application/octet-stream',
      'cache-control': ext === '.html' ? 'no-store' : 'no-cache',
      'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'",
    });
    res.end(data);
  };

  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (url.pathname.startsWith('/api/')) {
      handleApi(req, res, url)
        .catch((err) => {
          const message = err instanceof Error ? err.message : String(err);
          if (!res.headersSent) sendJson(res, 400, { error: message });
          else res.end();
        });
      return;
    }
    if ((req.method ?? 'GET') !== 'GET') {
      res.writeHead(405).end('method not allowed');
      return;
    }
    serveStatic(req, res, url);
  });

  return {
    server,
    recent,
    get redteamCache() {
      return redteamCache;
    },
    set redteamCache(v) {
      redteamCache = v;
    },
    getPolicyYaml: () => policyYaml,
    listen(port = 4319, host = '127.0.0.1') {
      return new Promise((resolveListen, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const addr = server.address();
          const p = typeof addr === 'object' && addr ? addr.port : port;
          resolveListen({ port: p, url: `http://${host}:${p}` });
        });
      });
    },
    close() {
      return new Promise((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

export function loadPolicyTextFromFile(file: string): { ok: boolean; yaml: string; policy: Policy; errors: string[] } {
  const yaml = readFileSync(file, 'utf8');
  return parsePolicyYaml(yaml);
}
