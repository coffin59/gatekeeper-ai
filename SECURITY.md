# Security Policy

## Reporting a Vulnerability

If you discover a bypass in `agent-gate`'s command policy engine, secret redaction patterns, path confinement, or local server routes, please do **not** open a public issue with exploit details.

Instead, report privately via GitHub Security Advisories or email the maintainers with:

- A minimal reproduction command or sample input (using synthetic secrets only)
- The expected decision/redaction vs. observed output
- Your Node.js version and OS

We aim to acknowledge reports within 48 hours and release fixes promptly.

## Design Safeguards

- **No shell interpolation in CLI exec**: `agent-gate exec` invokes `child_process.spawn` with `shell: false`.
- **ReDoS screening**: Custom regex rules are validated against nested quantifier backtracking patterns before compilation.
- **Path confinement**: Audit logs and policy files are strictly confined to `.agent-gate/` using resolved boundary checks.
- **Local-first storage**: No telemetry, remote logging, or outbound secret transmission is performed by `agent-gate`.
