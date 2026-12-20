import type { Policy } from './schema.js';

/** The built-in policy shipped with Cordon. `policies/default.yaml` is generated from this. */
export function builtinPolicy(): Policy {
  return {
    version: 1,
    name: 'default',
    mode: 'enforce',
    workspace: { root: '.' },
    paths: {
      readable: ['.', '~'],
      writable: ['.', '/tmp'],
    },
    network: {
      allowedDomains: [],
      deniedDomains: [],
      publicAllow: true,
    },
    thresholds: { confirmAt: 35, blockAt: 70 },
    protectedPaths: [],
    ai: {
      enabled: true,
      provider: 'auto',
      escalateRiskAt: 25,
      failClosed: true,
      timeoutMs: 8000,
    },
    rules: [
      {
        id: 'allow-git-inspection',
        description: 'Allow read-only git inspection commands',
        match: {
          tool: 'shell',
          commandRegex: '^git\\s+(?:status|diff|log|show|branch|rev-parse|describe)\\b',
        },
        action: 'allow',
        suppress: ['recon.*', 'shell.eval'],
      },
      {
        id: 'allow-package-scripts',
        description: 'Allow common test, build, and lint scripts',
        match: {
          tool: 'shell',
          commandRegex: '^(?:npm|pnpm|yarn|bun)\\s+(?:test|run\\s+(?:test|build|lint|typecheck))\\b',
        },
        action: 'allow',
        suppress: ['recon.*'],
      },
      {
        id: 'confirm-publish-package',
        description: 'Publishing packages or images is hard to undo',
        match: {
          tool: 'shell',
          commandRegex: '\\b(?:npm|pnpm|yarn)\\s+publish\\b|\\btwine\\s+upload\\b|\\bdocker\\s+push\\b',
        },
        action: 'confirm',
        reason: 'Publishing artifacts to a registry is effectively irreversible.',
      },
      {
        id: 'confirm-force-push',
        description: 'Force-pushing can rewrite shared history',
        match: {
          tool: 'shell',
          commandRegex: '\\bgit\\s+push\\b[^\\n]*\\s(?:--force(?:-with-lease)?|-f)\\b',
        },
        action: 'confirm',
        reason: 'Force-pushing can overwrite other contributors’ commits on the remote.',
      },
    ],
  };
}
