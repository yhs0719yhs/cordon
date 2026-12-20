# Devpost submission copy — ForgeHacks December 2026

> Ready-to-paste text for the Devpost project form. Replace the remaining `TODO` link after the video is uploaded.

## Project title

**Cordon — the execution guard for AI agents**

## Tagline (short description)

Two-stage runtime firewall, red-team lab, and verified policy patcher that stops dangerous AI-agent shell, file, network, and MCP tool calls before they run.

## Track

🔐 **AI + Cybersecurity**

## Inspiration / Problem statement and target users

AI coding agents (Claude Code, Cursor-style CLIs, custom LangChain/Deep-Agents loops) and MCP-connected assistants execute shell commands, edit files, fetch URLs, and call third-party tools directly on users' machines. Prompt injection arrives through web pages, repository files, and **MCP tool descriptions**, and a single manipulated turn can delete a disk, rewrite `~/.bashrc` or `.git/hooks`, read `~/.ssh/id_rsa` or `.env`, and POST it to an attacker.

**Target users:** student and professional developers running autonomous coding agents, people who publish or install MCP servers, and security-minded teams that want a policy gate they can actually test and audit.

Existing guardrails fail predictably:

* regex denylists miss trivial obfuscation (`r""m -rf /`, `rm$IFS-rf$IFS/`, `$'\x72\x6d'`, `echo cm0g… | base64 -d | sh`, `__c=rm; $__c -rf /`, `bash <(curl …)`, PowerShell `-EncodedCommand`);
* single-shot LLM checks are slow, non-deterministic, prompt-injectable, and can be talked out of a block;
* none of them test themselves, produce a forensic trail, or turn a discovered gap into an enforceable rule.

## Solution

**Cordon** is a pre-execution gate that takes every tool call — shell, file read/write/delete, network fetch, MCP `tools/call` — and returns **allow / confirm / block** with structured findings, a normalized view of what the action actually does, and an audit entry.

1. **Stage 1 — deterministic static engine (offline, ~1 ms).** A real POSIX-ish shell lexer/parser, bash-style IFS word splitting, de-obfuscation (`$IFS`, quotes, `$'…'` escapes, `$(echo …)`, variables, wrapper prefixes, `eval`, `bash -c`, PowerShell `-EncodedCommand`), deterministic pipeline evaluation (`echo | base64 -d | sh` is decoded and re-parsed), taint tracking from sensitive files/env through pipes into network sinks, left-to-right symlink-aware path normalization, a 20+ pattern sensitive-path catalog with read vs write/delete severities, SSRF checks (decimal/octal/hex IPs, IPv6-mapped, metadata endpoints, wildcard DNS, homoglyph/punycode), inline code analysis (Python/Node/…), and an MCP tool-description poisoning scanner (including invisible Unicode Tag characters and base64 payloads).
2. **Stage 2 — bounded semantic AI (only when needed).** Ambiguous or risky calls (and always `net.fetch` / `mcp.tool`) go to a semantic analyzer with a prompt-injection-resistant prompt, secret redaction before egress, strict JSON-schema validation, timeouts, and **fail-closed** behavior. The verdict is **monotonic**: AI can escalate `allow → confirm → block`, never downgrade a deterministic block. It works with OpenAI-compatible, Anthropic, Ollama, or a built-in deterministic offline mock engine that exercises the exact same contract — so the whole demo and test suite run without API keys.
3. **Red-team lab.** 44 attack scenarios across 10 threat categories (destructive, privilege escalation, credential access, exfiltration, download-and-execute, reverse shells, defense evasion, SSRF/network abuse, persistence, prompt injection / MCP poisoning) with MITRE ATT&CK / OWASP LLM mappings, 21 benign controls, and a mutation fuzzer with 12 obfuscation mutators (302 variants). Current result: **44/44 caught, 21/21 benign allowed (0 false positives), 0/302 mutations evade**. Three scenarios are deliberately AI-only: Stage 1 gives risk 0 and the semantic layer blocks on intent mismatch / social engineering / exfiltration phrasing.
4. **Patch Studio.** Turns a template, a red-team finding, or a plain-language requirement into a candidate policy rule, then runs a **deterministic verifier**: targeted samples must move from 0/N to N/N while the full benign corpus stays 21/21. Only verified rules can be applied. Broader rules that would break benign commands are rejected with the exact regression list.
5. **Integrations.** Claude Code `PreToolUse` hook (exit code 2 blocks before the tool runs), a transparent MCP stdio proxy that intercepts `tools/call` and neutralizes poisoned `tools/list` entries, a CLI (`check`, `run`, `eval`, `redteam`, `patch`, `hook`, `mcp-proxy`, `serve`, `policy`, `audit`), an HTTP API + dark dashboard (Checker, Red Team, Policy editor, Patch Studio), and a hash-chained tamper-evident audit log.

## How we used AI (not a wrapper)

AI is the *second* of two layers and is bounded on every side. Everything deterministic — parsing, de-obfuscation, taint analysis, path/IP math, policy evaluation, scoring, verification — runs without any model. The LLM only reviews what static rules cannot decide (intent vs. action, social engineering, hidden data flows). Its input is redacted and framed as untrusted data; its output must pass strict schema validation; errors and timeouts fail closed; and its verdict can only escalate. The offline `MockProvider` is a deterministic semantic rubric that flows through the same validator as the real providers, which is why all 165 tests and the AI-only scenarios are reproducible offline. OpenAI-compatible, Anthropic, and Ollama providers are implemented and covered by mocked-fetch tests (and used automatically when their keys/host env vars are set).

## Real-world impact

* Agent users get a fast, offline, testable safety net that works with the tools they already use (Claude Code, MCP servers, any CLI agent via `cordon run`).
* MCP server consumers get a defense against tool-description poisoning, a real and under-addressed supply-chain vector.
* Security learners get an open-source red-team corpus, a transparent detection pipeline, and a verified way to turn findings into policy — with an audit trail suitable for post-incident review.
* No accounts, no cloud dependency, no cost: `npm install` and one command.

## What was built during the hackathon

Everything in the repository was designed, written, tested, and documented during ForgeHacks December 2026 (starting December 20, 2026). It does not build on any previous project.

## Built with

TypeScript, Node.js, `yaml`, Vitest, tsx, vanilla HTML/CSS/JS dashboard, Node `http`/`child_process`/`crypto`, OpenAI-compatible / Anthropic / Ollama APIs (optional), Playwright (screenshots/UX verification during development).

## Try it

```bash
npm install
npx tsx src/cli.ts redteam          # 44/44 attacks, 21/21 benign, 0/302 mutations
npx tsx src/cli.ts serve            # dashboard at http://127.0.0.1:4319
npm test                            # 165 tests, 17 files
```

## Links

* GitHub repository: https://github.com/yhs0719yhs/cordon
* Demo video (≤ 3 min): `TODO (YouTube URL)`
* Architecture diagram: `docs/architecture.svg`
* Screenshots: `docs/screenshots/`
