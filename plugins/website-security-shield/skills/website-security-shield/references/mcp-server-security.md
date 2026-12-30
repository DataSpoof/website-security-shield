# Securing MCP Servers & AI Security Tooling

The Model Context Protocol (MCP) lets an AI agent call external tools. It's now everywhere — IDE assistants, chat apps, internal copilots — and it has become its own attack surface. This guide is **defensive**: how to run an MCP server (or any "AI can call this tool" bridge) without handing an attacker, or a confused agent, the keys. Use it when a site or team exposes an MCP server, builds an AI feature that calls tools, or runs AI-driven security tooling internally.

It pairs with `ai-llm-security.md` (prompt injection, agent/tool abuse) and `infrastructure-and-cloud.md` (egress, isolation).

## Why this matters: a real-world anti-pattern

Several popular open-source "AI red-team" MCP servers ship wrapping 100–250 security tools behind an agent. The common, instructive flaw: a generic "run any command" endpoint, reachable over HTTP with **no authentication by default**, and the only safety advice being "run it in an isolated VM." That is remote code execution waiting to happen — anyone who can reach the port owns the box, and the agent itself can be steered (by prompt injection in a scanned target) into running anything. Treat that design as exactly what **not** to build, and as a thing to **find and shut** if it's running on your network.

The same shape recurs in homegrown AI features: "let the model run this shell/SQL/HTTP call for the user." The model is not a trust boundary. Everything below assumes the model (and anything it reads) can be adversarial.

## Threats specific to MCP / tool-calling

- **Unauthenticated / over-exposed server.** An MCP server bound to `0.0.0.0` or published to the internet with no auth = open RCE or data access for whoever finds it. (MITRE ATT&CK T1190.)
- **Arbitrary-command / arbitrary-SQL / arbitrary-URL tools.** A single "exec" tool collapses every allow-list you have. The blast radius is the whole host and its credentials.
- **Prompt injection → tool abuse (confused deputy).** Untrusted content the agent reads (a web page, a file, a ticket, a scan result) contains instructions; the agent calls a tool with the attacker's parameters, using *your* permissions. (OWASP LLM01 Prompt Injection; MITRE ATLAS AML.T0051.)
- **Excessive agency / excessive permissions.** The tool runs with broad credentials (admin DB user, cloud role, write-everywhere token) instead of the least needed.
- **Token / secret theft.** MCP servers hold API keys and OAuth tokens for the systems they bridge; a compromised server leaks all of them. (CWE-522; ATT&CK T1552.)
- **SSRF via tool.** A "fetch this URL" tool with no egress controls reaches cloud metadata (169.254.169.254) and internal services. (CWE-918; see `exploitation-methodology.md` §SSRF.)
- **Supply-chain / rogue server.** Installing an untrusted MCP server, or a "tool description" that itself carries injection, pulls hostile capability into the agent. (ATT&CK T1195.)
- **Denial of wallet.** Unbounded tool/inference calls run up cost (OWASP API4; `defending-against-ai-attack-agents.md`).

## Hardening checklist (for any MCP server or AI tool bridge)

**Authentication & exposure**
- [ ] **Require authentication** on every transport. No anonymous access, ever. Bind to `127.0.0.1`/localhost or a private network unless there's a hard need, and never publish to the internet without an authenticated gateway.
- [ ] Put it behind a reverse proxy / gateway that enforces authN/authZ, TLS and rate limits. Treat it like any other sensitive internal API.

**Tool design (the core control)**
- [ ] **No arbitrary-execution tools.** No "run any shell command", "run any SQL", "fetch any URL", "read any file". Replace each with narrow, purpose-built tools that take typed parameters.
- [ ] **Allow-list tools and actions.** Expose the minimum set. If the client supports it (e.g. an `allowed_tools` filter), pin the exact tools a given agent may call.
- [ ] **Validate and constrain every parameter** server-side — path confinement, URL allow-list + private-IP/metadata block, SQL via parameterized queries, enum/range checks. The model's output is untrusted input.
- [ ] **Human confirmation on side effects.** Any tool that writes, sends, pays, deploys, deletes or changes config requires an explicit human approve step — not an auto-approve.

**Least privilege & secrets**
- [ ] Run each tool with the **least privilege** that works (scoped DB user, narrow cloud role, read-only where possible). Separate credentials per tool so one leak isn't total.
- [ ] Keep MCP server **secrets in a secret manager**, short-lived where possible; never in the repo or in tool descriptions. Rotate on any suspicion.

**Isolation & egress**
- [ ] Run the server **sandboxed** (container/VM) with a read-only filesystem where feasible and no host mounts beyond what a tool needs.
- [ ] **Egress filtering**: default-deny outbound, allow-list the destinations tools legitimately need, **enforce IMDSv2** so an SSRF-y tool can't reach cloud creds.

**Monitoring & limits**
- [ ] **Rate-limit and cap cost/concurrency** per client/token, including inference/token budgets for AI features.
- [ ] **Audit-log every tool call** — who/what, tool, parameters (redacted), result, timestamp. This is your detection and forensics trail; alert on anomalies (see below).
- [ ] Alert on: calls to high-risk tools, parameter values hitting blocked allow-lists, bursts, and any arbitrary-exec attempt.

**Supply chain**
- [ ] Only install MCP servers you've reviewed; pin versions. Treat third-party **tool descriptions as untrusted content** (they can carry injection). Review what each server can actually do before enabling it.

## Detection signals
- An MCP server listening on a non-loopback interface, or a dev tool like a 150-tool "AI red-team" server, found on an asset inventory or port scan → investigate immediately; it may be an attacker's foothold or a reckless internal deployment.
- Tool-call logs showing arbitrary-exec attempts, SSRF to metadata IPs, or parameter values that don't match any legitimate workflow.
- Outbound beaconing from the host running the MCP server (possible compromise; `defending-against-ai-attack-agents.md` §C2).

## If you run AI-driven security tooling yourself (authorized)
Running an AI pentest assistant against **your own** staging is legitimate defense-by-rehearsal — but it inherits every risk above, so: isolate it (dedicated VM/container, no prod creds), authenticate it, scope its tools, rate-limit it, keep it off production, and log everything. Stay inside a signed `assets/engagement-scope.template.md` and the `pentest-methodology.md` gate, exactly like any other active test. The tool's autonomy does not change the rules; it raises the stakes on getting the controls right.

**Two-plane network split.** The serious frameworks run on two networks — a *management plane* (orchestration, model routing, logging, the findings store) and a *sandbox/target plane* (the box that actually runs tools against targets), with tightly controlled egress between them and **default-deny outbound** from the target plane to everything except the in-scope targets and the log sink. Copy that even for a modest setup: don't let the host that fires payloads also hold your credentials, notes and evidence, and don't put either on your corporate LAN. A prompt-injected or compromised tool then can't reach your records or pivot inward, and an out-of-scope host can't be touched by accident. This mirrors the blast-radius control in `pentest-methodology.md` § Test-environment isolation.

## Quick fix if you find an exposed MCP server
1. Take it off any public/0.0.0.0 interface now; restrict to localhost/private + auth.
2. Remove or disable any arbitrary-exec tool.
3. Rotate every secret/token the server held (assume leaked).
4. Review the tool-call audit log for abuse; if there's none, assume you can't rule out compromise and check the host for persistence/beaconing (`incident-response.md`).
