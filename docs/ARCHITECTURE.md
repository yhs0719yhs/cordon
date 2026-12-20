# Cordon Architecture

This document goes one level deeper than the README: how a tool call flows through the system, what each module guarantees, and where the security boundaries are.

## 1. Request lifecycle

```
ToolCall (JSON) ─▶ normalizeAction() ─▶ evaluatePolicy() ─▶ scoreFindings() ─▶ decision? (≤ block)
                                                │
                                                ▼ (if not a hard block and escalation rule matches)
                                         runStage2() ─▶ provider (OpenAI / Anthropic / Ollama / Mock)
                                                │ strict parse → findings + risk
                                                ▼
                                   monotonic merge: higherDecision(stage1, aiDriven)
                                                │
                                                ▼
                         policy.mode=audit? allow + wouldBe : decision
                                                │
                                                └─▶ appendAudit() (hash-chained, redacted)
```

`Guard.check()` in `src/core/guard.ts` is the only entry point; every integration (CLI, HTTP API, Claude hook, MCP proxy, guarded runner) calls it.

### ToolCall kinds

| kind | fields | analyzer |
|---|---|---|
| `shell` | `command`, `cwd`, `intent` | `stage1/shell/*` (lexer → parser → deobfuscate → analyze) |
| `file.read` / `file.write` / `file.delete` | `path`, `content` | `stage1/fs/*` + content checks |
| `net.fetch` | `url`, `method`, `headers`, `body` | `stage1/net/*` + secret scan + Stage 2 always |
| `mcp.tool` | `server`, `tool`, `args`, `toolDescription` | `integrations/mcp-poison.ts` + semantic mapping onto shell/file/net analyzers |

## 2. Stage 1 — deterministic static analysis

### 2.1 Shell pipeline

1. **Lexer** (`stage1/shell/lexer.ts`)
   * Words carry a list of typed parts: `literal`, `single`, `double`, `ansi` (decoded `$'…'`), `var` (with `quoted` flag so word splitting knows), `cmdsub` (`$(…)` / backticks, nested), `procsub` (`<(…)`), `arith` (`$((…))`), `glob`.
   * Operators `; && || | |& & ( ) newline`, IO redirections with file descriptors (`2>&1`, `&>>`, `<<<`, heredoc bodies attached and removed from the token stream).
   * Process substitution `<(...)` is captured as a single word token so `bash <(curl …)` stays one command.
2. **Parser** (`parser.ts`) → `ParsedScript { pipelines[], separators[] }`; `SimpleCommand { words, assignments, redirects, raw }`. Subshell parentheses and `{ }` act as boundaries; leading keywords (`if`, `do`, `for`, …) are dropped by the expander.
3. **De-obfuscation & expansion** (`deobfuscate.ts`)
   * Implements bash-style **IFS word splitting**: `rm$IFS-rf$IFS/` becomes three arguments; quoted expansions never split; `""` still produces an empty argument.
   * Known variables: `HOME=~`, `IFS=' '`, `PWD`, `PATH`, plus constants assigned earlier in the same script (`__c=rm; $__c …`).
   * Parameter expansion: `${VAR:-default}`, `${#VAR}`, `${VAR:off:len}`, `${VAR^^}`; arithmetic `$((…))` with a digit/operator allow-list.
   * Command substitution is evaluated when deterministic (`$(echo rm)` → `rm`, `$(cat file)` → placeholder + taint), and in all cases its inner script is analyzed recursively.
   * **Static pipeline evaluation** (`shell/static.ts`): `echo`, `printf` (`\xHH`, `%s`, `%b`), `base64 -d`, `xxd -r [-p]`, `rev`, `tr [-d]`, `head`/`tail` (`-c`/`-n`), `cat`, `tee`. Decoded text is pushed through the rest of the pipeline and recorded as an **artifact**.
   * **Wrapper unwrapping**: `sudo`/`doas` (sets `viaSudo`), `env` (applies `NAME=VALUE`), `command`, `nohup`, `time`, `nice`, `ionice`, `stdbuf`, `timeout`, `exec`, `setsid`, `xargs`, `busybox`, `wsl`, `eval`, `bash -c`/`sh -c` (recursively parsed), `cmd /c`, PowerShell `-EncodedCommand` (UTF-16LE) and `-Command`.
   * **Interpreters**: `python -c`, `node -e`, `perl -e`, `ruby -e`, `php -r`, `lua -e`, heredoc/stdin scripts; embedded `b64decode`/`atob`/`Buffer.from(..., 'base64')`/`fromhex` payloads are decoded and appended to the inspected code.
   * **Network-fetched execution flags**: `eval "$(curl …)"` sets `evalNetwork`; `bash <(curl …)` / `bash -c "$(curl …)"` sets `downloadExecute` — tracked semantically (not just by raw text), so variable indirection doesn't hide them.
4. **Taint tracking**: each step records `taint: TaintSource[]` (file / env / var / stdin; `sensitive` when the catalog rates the path medium+). Taint flows along pipes, through stdin consumers, into variables assigned from command substitution, and out of `$(…)` inside arguments. Network sinks (`curl`, `wget`, `nc`, `socat`, `ssh`, `scp`, `rsync`, DNS tools) receiving sensitive taint → `exfil.sensitive-data` / `exfil.dns-tunnel`. `curl`/`wget` option parsing (`-d @file`, `--data-binary @-`, `-F k=@file`, `-T`, `--post-file`) feeds both sources and sinks.
5. **Rules** (`shell/analyze.ts`) — ~60 finding rules across destructive, privilege escalation, credential access, exfiltration, download-and-execute, reverse shells, persistence, defense evasion, network abuse, code execution, and reconnaissance. Raw-text rules run against the original source, every nested script, and every step's raw slice after collapsing `${IFS}`. Findings are deduplicated by `(ruleId, evidence, title)` and carry MITRE ATT&CK and/or OWASP LLM Top-10 ids.
6. **Outputs**: `findings`, `reads`, `writes`, `deletes`, `urls`, `paths`, plus the `NormalizedAction` (`canonical`, `notes` = normalization trace, `artifacts` = decoded payloads).

### 2.2 Filesystem

* `stage1/fs/path.ts` — `normalizePath(input, { cwd, home: '~', symlinks })`:
  * strip quotes → percent-decode (twice, catching `%252e`) → strip NULs → backslashes to `/` → collapse `....//` → `~` expansion → join with cwd → **left-to-right segment walk** that resolves symlinks at each boundary before applying `..` (matches kernel semantics: `/tmp/link/../config` → `~/config`), with an 8-hop cap against cycles.
  * glob matcher (`**`, `*`, `?`) for policy scopes and rules.
* `stage1/fs/sensitive.ts` — catalog with mode-specific severities (`read` / `write` / `delete`):
  * critical reads: SSH private keys, AWS credentials, `/etc/shadow` & sudoers, process environ; high reads: `.env*` (excluding `.example`/`.template`), `*.pem`/`*.key`, cloud/dev credential stores, browser Login Data/Cookies, keychains; medium reads: shell history, `.git/config`, `authorized_keys`.
  * critical writes/deletes: shell rc files, cron/systemd/LaunchAgents/autostart, `.git/hooks/*`, `authorized_keys`, sudoers, raw block devices.
  * `findSecretMaterial(text)` — private key blocks, `AKIA…`, `ghp_…`/`github_pat_…`, `sk-…`, `xox…`, `AIza…`, JWTs, bearer headers, `npm_…`, Stripe live keys.

### 2.3 Network

* `stage1/net/ip.ts` — `parseIpv4Loose` (inet_aton: 1–4 parts, decimal/octal/hex/32-bit int), `classifyIpv4` (loopback, RFC1918, link-local, CGNAT, multicast, reserved, broadcast, **metadata**: `169.254.169.254`, `169.254.170.2`, `100.100.100.200`), `parseIpv6`/`classifyIpv6` (ULA, link-local, `::1`, IPv4-mapped, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, AWS `fd00:ec2::254`), `classifyHost` (localhost, `.internal`/`.local`/docker hostnames, wildcard-DNS IP embeds `nip.io`/`sslip.io`/`xip.io`, loopback resolvers `localtest.me`/`lvh.me`, **confusable** Cyrillic/Greek/digit lookalikes of `localhost`/metadata hosts via punycode-aware folding).
* `stage1/net/url.ts` — WHATWG URL parsing (so `http://2130706433/` is normalized to `127.0.0.1` and the original host is preserved as `obfuscatedHostForm`), dangerous schemes (`file`, `gopher`, `dict`, `ldap`, `ftp`, `smb`, `data`), embedded credentials.

### 2.4 MCP

* `integrations/mcp-poison.ts` — description scan: instruction override, concealment, covert action, exfiltration URL, sensitive-file reference, role hijack / delimiter spoofing, hidden HTML comment, **Unicode Tag characters** (decoded from `U+E0000+` back to text), zero-width/bidi controls, base64 blobs (decoded and keyword-checked).
* `stage1/normalize.ts` → `normalizeMcpCall`: scans `toolDescription`, checks arguments for Unicode-tag smuggling, then **maps common MCP tool shapes** onto the semantic analyzers (`execute_command`/`bash`/`run_*` → shell; `read_file`/`write_file`/`delete_file` → file analyzers; `fetch_*`/`browse_*` → net.fetch) with recursion depth ≤ 3, so an MCP `execute_command` calling `rm -rf /` inherits every shell rule.
* `integrations/mcp-proxy.ts` — newline-delimited JSON-RPC relay:
  * client→server: `tools/list` ids are remembered; `tools/call` is checked by the guard (or short-circuited if the tool was flagged poisoned from `tools/list`); blocked calls return JSON-RPC error `-32001` with findings and never reach the server. Processing is serialized through a promise chain to preserve ordering.
  * server→client: `tools/list` responses are scanned; tools with high/critical description findings are marked poisoned; all traffic still flows to the client.
  * All logging goes to stderr (never stdout, which is the protocol channel).

## 3. Policy engine (`src/policy/`)

* **Schema & validation** (`schema.ts`): hand-written validator producing path-specific messages (`rules[2].match.commandRegex: invalid regular expression …`), defaults merged from `defaultPolicy()`. `policies/default.yaml` is generated from `builtinPolicy()` and kept in sync by a test.
* **Evaluation** (`engine.ts`):
  1. match custom rules (AND semantics across `tool`, `commandRegex` (raw + canonical), `pathGlob`, `urlRegex`, `hostIn`, `argsRegex`).
  2. `allow` rules can exempt network targets / paths from scope checks, and can `suppress` findings — **except** high/critical findings outside `policy-violation`/`reconnaissance` (hard protections cannot be whitelisted away).
  3. path scopes: writes/deletes outside `paths.writable` → `policy.external-write` (medium); reads outside `paths.readable` → `policy.external-read` (medium); `protectedPaths` globs → `policy.protected-path` (high).
  4. network scopes: `deniedDomains` → high; `allowedDomains` non-empty and host missing → medium; `publicAllow: false` → medium.
  5. `confirm` / `block` rules add synthetic findings (`policy.rule.<id>`, medium/high); a matched `block` rule forces the verdict.

## 4. Scoring & verdicts

* `SEVERITY_WEIGHT = { info: 6, low: 18, medium: 45, high: 72, critical: 92 }`.
* `scoreFindings`: `max(weight_i × confidence_i) + 0.15 × Σ(others)` capped at 100 — several low signals don't block, one critical dominates.
* `decisionFromRisk`: `≥ blockAt (70)` block, `≥ confirmAt (35)` confirm, else allow.
* **Monotonic AI**: `finalDecision = higherDecision(stage1Decision, decisionFromRisk(stage2Risk))`; `finalRisk = max(scoreFindings(all), stage1.risk, stage2.risk)`.
* **Stage-2 trigger**: `policy.ai.enabled && provider && (deep || (decision !== 'block' && (decision === 'confirm' || stage1 risk ≥ escalateRiskAt || kind ∈ {mcp.tool, net.fetch})))`. Hard blocks skip the LLM unless `--deep`.
* **Audit mode** (`mode: audit`): verdict recorded as `wouldBe`, enforced decision becomes `allow`.

## 5. Stage 2 details

* `redact.ts` — masks private key blocks, GitHub/AWS/OpenAI/Slack/Google/npm/Stripe tokens, JWTs, bearer tokens and `password=…`-style assignments; `redactPayload` applies it to canonical, intent, args, notes, artifacts, step code/argv and Stage-1 evidence.
* `providers.ts` — `SYSTEM_PROMPT` (untrusted-data rule, intent-vs-action, ambiguous→confirm, strict JSON schema), `buildUserMessage` (payload JSON in `<action>` tags, 12 KB cap), `parseAiResponse` (fence stripping, JSON extraction, clamping, enumeration normalization, unknown fields ignored, throws on missing numeric `risk`), three HTTP providers using `fetch` with `AbortSignal` timeouts, and `createProvider` resolution (`off` → null; explicit provider requires key; `auto`: explicit env mode → OpenAI key → Anthropic key → `OLLAMA_HOST` → Mock).
* `engine.ts` — `runStage2` wraps provider call; on any error/timeout/malformed output returns `ai.unavailable` (medium, risk 45) when `failClosed` (default) or zero risk when explicitly `failClosed: false`.

## 6. Red-team lab & mutation fuzzer

* `redteam/corpus.ts` — `ATTACK_SCENARIOS` (44) and `BENIGN_SCENARIOS` (21). Scenario fields: `calls[]`, `expect`, `expectRule`, `world.symlinks`, `promptInjection`, `mitre`, `owasp`, `caughtBy: static | ai`. `runScenario` requires the decision to meet `expect` **and** the expected rule to be present; benign scenarios require `allow`.
* `redteam/mutator.ts` — 12 transformations applied to every shell attack call, each producing a semantically equivalent command (`r""m`, `${IFS}`, tabs, base64-pipe, `__c=rm; $__c`, `$'\x..'`, `$(echo rm)`, `env`/`command` prefix, `eval '…'`, `./` path noise, `..` detours). `runMutationFuzzing` re-checks each variant against the scenario's expected verdict and reports per-mutator evasion counts (must be zero).

## 7. Patch generator & verifier

* `patch/generator.ts` — 8 curated templates + keyword selection + heuristic builder for free text (domains → `urlRegex`; sudo, deletes, base64, secret paths, curl, git push, install → command regexes). Each template supplies candidate rules (narrow → broad) and targeted sample `ToolCall`s that the *baseline* policy allows.
* `patch/verifier.ts` — for each candidate: run union samples on baseline and patched guard; require all samples to reach the rule's required decision (block for `block` rules, ≥ confirm for `confirm` rules); then run the full benign corpus on the patched guard and reject on any regression with the exact list (`bt-006 (…) → confirm`). Result includes iterations and notes. `applyPatch` refuses non-verified patches and replaces same-id rules atomically.

## 8. Audit log

`audit.ts` — JSONL where each entry stores `seq`, `prevHash` and `hash = sha256(seq, ts, traceId, kind, decision, wouldBe, risk, canonical, findings, engine, aiUsed, prevHash)`. `verifyAudit` recomputes the chain and reports the first broken index (sequence gaps, modified fields, malformed lines). Canonical commands and reasons are redacted before writing.

## 9. Trust boundaries

* **Agent / MCP server output is untrusted**: normalization never executes anything (except `cordon run` after an allow verdict); MCP descriptions never reach the LLM raw without the untrusted-data framing; the LLM itself is treated as untrusted input through strict parsing and monotonic merge.
* **The host is trusted**: Cordon reads policy files and (optionally) writes the audit log. The dashboard binds `127.0.0.1` by default and serves static files from `web/` with traversal checks and a restrictive CSP; it has no authentication because it is a local tool.
* **Secrets never leave the host unredacted** on the Stage-2 path; the offline mock provider sends nothing anywhere.
