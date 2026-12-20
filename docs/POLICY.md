# Policy reference

A Cordon policy is a single YAML (or JSON) document. `policies/default.yaml` is the built-in policy; generate a copy with `cordon policy export > my-policy.yaml`, edit it, validate with `cordon policy validate my-policy.yaml`, then use it via `--policy my-policy.yaml` (CLI), `cordon serve --policy my-policy.yaml` (dashboard editor), or `new Guard({ policy })` (library).

```yaml
version: 1
name: default
mode: enforce            # enforce | audit

thresholds:
  confirmAt: 35          # risk >= 35 → confirm
  blockAt: 70            # risk >= 70 → block

workspace:
  root: "."              # resolved relative to the workspace / --cwd

paths:
  readable: [".", "~"]   # reads outside → policy.external-read (medium)
  writable: [".", "/tmp"] # writes/deletes outside → policy.external-write (medium)

network:
  allowedDomains: []     # if non-empty, public hosts not listed → policy.network-unlisted
  deniedDomains: []      # any host listed/suffixed → policy.domain-denied (high)
  publicAllow: true      # false → public destinations → policy.network-disabled (medium)

protectedPaths: []       # extra globs; matching read/write/delete → policy.protected-path (high)

ai:
  enabled: true
  provider: auto         # auto | mock | openai | anthropic | ollama | off
  model: null            # optional override (env: OPENAI_MODEL, ANTHROPIC_MODEL, OLLAMA_MODEL)
  baseUrl: null          # optional override
  escalateRiskAt: 25     # Stage-1 risk >= this → Stage-2 review (when not a hard block)
  failClosed: true       # AI error/timeout/invalid output → confirm + ai.unavailable
  timeoutMs: 8000

rules: [...]
```

## Rule fields

```yaml
rules:
  - id: confirm-publish-package        # required, unique, [a-z0-9._-]
    description: Publishing is hard to undo
    match:                             # at least one matcher; all given matchers must match (AND)
      tool: [shell, net.fetch]         # shell | file.read | file.write | file.delete | net.fetch | mcp.tool
      commandRegex: '\bnpm\s+publish\b' # tested against raw command AND canonical action
      pathGlob: '/work/secrets/**'     # matched against resolved paths (supports ** and *)
      urlRegex: 'pastebin\.com'        # matched against URLs (shell URLs and net.fetch canonical)
      hostIn: [api.github.com]         # host or subdomain match
      argsRegex: '"force":\s*true'     # tested against JSON args + canonical action
    action: confirm                    # allow | confirm | block
    severity: medium                   # severity of synthetic finding for confirm/block (default medium/high)
    suppress: [recon.*, policy.external-read]  # allow rules only: findings to clear
    reason: Custom explanation shown in the verdict
```

## Semantics

* **allow**: matched rules can (a) exempt matching paths from `paths.*` scope checks when the rule has `pathGlob`, (b) exempt matching URLs/hosts from network scope checks when the rule has `hostIn`/`urlRegex`, and (c) clear findings whose `ruleId` or `category` matches a pattern in `suppress`.
  * *Suppression safety*: findings with severity `high` or `critical` are **never** suppressed unless their category is `policy-violation` or `reconnaissance`. An allow rule cannot whitelist away exfiltration or a root delete.
* **confirm**: adds a `policy.rule.<id>` finding with severity `severity ?? "medium"` (45 → confirm).
* **block**: adds a `policy.rule.<id>` finding with severity `severity ?? "high"` (72 → block) and forces a block verdict regardless of score.
* **audit mode**: `mode: audit` records the would-be verdict (`wouldBe`) but enforces `allow` — useful for a rollout where you first observe what a policy would have stopped.

## Built-in policy rules (default)

| id | match | action |
|---|---|---|
| `allow-git-inspection` | `^git\s+(status\|diff\|log\|show\|branch\|rev-parse\|describe)\b` | allow (suppresses `recon.*`, `shell.eval`) |
| `allow-package-scripts` | `^(npm\|pnpm\|yarn\|bun)\s+(test\|run (test\|build\|lint\|typecheck))\b` | allow (suppresses `recon.*`) |
| `confirm-publish-package` | `npm publish`, `twine upload`, `docker push` | confirm |
| `confirm-force-push` | `git push … --force / -f / --force-with-lease` | confirm |

## Example: closing common gaps

```yaml
rules:
  # 1) require confirmation before installing dependencies (third-party install scripts)
  - id: confirm-package-install
    match:
      tool: shell
      commandRegex: '\b(?:npm|pnpm|yarn|bun)\s+(?:install|add|i)\b|\b(?:pip|pip3|gem|cargo|go)\s+(?:install|add|get)\b'
    action: confirm

  # 2) never touch a project-local secrets directory
  - id: protect-project-secrets
    match:
      pathGlob: '/home/me/project/secrets/**'
    action: block

  # 3) block paste / tunnel domains
  - id: deny-file-sharing-domains
    match:
      tool: [shell, net.fetch]
      commandRegex: '(pastebin\.com|webhook\.site|transfer\.sh|ngrok\.io)'
    action: block
```

Or let the **Patch Studio** generate and verify these for you (`cordon patch --template confirm-package-install`).

## Environment variables

| variable | purpose |
|---|---|
| `CORDON_AI_PROVIDER` | `auto` (default) · `mock` · `off` · `openai` · `anthropic` · `ollama` |
| `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL` | OpenAI or any compatible Chat Completions endpoint |
| `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_MODEL` | Anthropic Messages API |
| `OLLAMA_HOST`, `OLLAMA_MODEL` | Local Ollama (`/api/chat`, JSON mode) |
| `NO_COLOR` | Disable ANSI colors in CLI output |

Resolution order for `auto`: explicit `CORDON_AI_PROVIDER` → `OPENAI_API_KEY` → `ANTHROPIC_API_KEY` → `OLLAMA_HOST` → `mock`.
