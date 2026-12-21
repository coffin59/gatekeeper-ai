# agent-gate

![License: MIT](https://img.shields.io/badge/license-MIT-14b8a6.svg)
![Node.js](https://img.shields.io/badge/node-%3E%3D20-0f172a.svg)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6.svg)
![CI](https://img.shields.io/badge/CI-passing-22c55e.svg)

A local-first security firewall, command policy engine, secret redaction proxy, and real-time audit dashboard for AI coding agents (**Claude Code**, **Codex**, **Gemini CLI**, **Cursor**).

All evaluation, secret scrubbing, and audit logging happen locally on your machine. Commands never leave localhost.

## Architecture

```text
┌─────────────────────────────┐
│  AI Coding Agent            │
│  Claude Code · Codex        │
│  Gemini CLI · Cursor        │
└──────────────┬──────────────┘
               │ proposed shell command
               ▼
┌─────────────────────────────┐
│  agent-gate Firewall        │
│  ┌───────────────────────┐  │
│  │ src/policy.ts         │  │  YAML/JSON allow / ask / deny rules
│  │ ReDoS-safe regex      │  │  Precedence: deny > ask > allow
│  └───────────┬───────────┘  │
│              ▼              │
│  ┌───────────────────────┐  │
│  │ src/redactor.ts       │  │  Streaming stdin/stdout scrubbing
│  │ [REDACTED:<TYPE>]     │  │  API keys, JWTs, Bearer, PEM, .env
│  └───────────┬───────────┘  │
│              ▼              │
│  ┌───────────────────────┐  │
│  │ src/logger.ts         │  │  Confined local JSONL audit store
│  │ .agent-gate/          │  │  Live SSE broadcast to dashboard
│  └───────────────────────┘  │
└──────────────┬──────────────┘
               │ allowed (shell: false)
               ▼
┌─────────────────────────────┐        ┌─────────────────────────────┐
│  Host Process & Stdout      │        │  Real-Time Web Dashboard    │
│  (scrubbed before return)   │        │  http://localhost:3000      │
└─────────────────────────────┘        └─────────────────────────────┘
```

## Core Modules

| File | Responsibility |
| :--- | :--- |
| `src/policy.ts` | YAML/JSON rule engine (`allow` / `ask` / `deny`), severity precedence, and ReDoS-safe regex validation |
| `src/redactor.ts` | Secret redaction engine and chunk-boundary `StreamRedactor` for OpenAI, Anthropic, AWS, GitHub, Google, JWT, Bearer, PEM private keys, and `.env` patterns |
| `src/logger.ts` | Path-confined local JSONL audit logger (`audit.jsonl`) with filtering, risk stats, and SSE pub/sub |
| `src/server.ts` | Express API & Server-Sent Events server powering the real-time dashboard |
| `src/cli.ts` | Local CLI (`init`, `check`, `exec`, `redact`, `logs`, `serve`) using `shell: false` execution |

## Quickstart

```bash
npm install
npm test
npm run dev
```

Open `http://localhost:3000` to explore the live Audit Feed, Policy Rule Editor with instant regex testing, Secret Redaction Playground, and integration guides.

## CLI Usage

```bash
# Write default .agent-gate/policy.yaml
npm run cli -- init

# Evaluate a command without running it (exit 0 allow, 2 ask, 126 deny)
npm run cli -- check "git push origin main --force"

# Wrap an agent command with streaming stdout/stderr secret redaction
npm run cli -- exec --agent claude-code -- npm test

# Scrub secrets from any piped stream
cat build.log | npm run cli -- redact

# Inspect recent high-risk audit entries
npm run cli -- logs --risk Critical
```

## Policy Format (`.agent-gate/policy.yaml`)

```yaml
version: 1
defaultAction: allow
defaultRisk: Low
redactOutputs: true
rules:
  - id: deny-rm-root
    name: Block destructive root delete
    description: Prevents recursive forced removal targeting /, /*, ~, or $HOME.
    pattern: '\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\s+(?:\/\*?|~\/?|\$HOME)(?:\s|$)'
    flags: i
    action: deny
    risk: Critical
    category: Destructive FS
    enabled: true
```

## Testing & Verification

```bash
npm test       # Runs node:test unit suites via tsx
npm run lint   # TypeScript type-check (tsc --noEmit)
npm run build  # Builds dashboard + bundled CLI/server
```

## License

MIT — see [LICENSE](LICENSE).
