# Contributing to agent-gate

Thank you for helping make AI coding agents safer to run locally.

## Development Workflow

1. Fork and clone the repository.
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run unit tests and type checking:
   ```bash
   npm test
   npm run lint
   ```
4. Start the local dashboard & API server:
   ```bash
   npm run dev
   ```

## Guidelines

- **Pure core modules**: Keep `src/policy.ts` and `src/redactor.ts` free of Node filesystem imports so they work identically in the CLI, server, and browser playground.
- **No real secrets**: Never commit real API keys or credentials. Use synthetic runtime-assembled values in tests (see `src/redactor.test.ts`).
- **Safe regexes**: New default firewall rules must pass `validateRegexPattern()` and avoid nested quantifiers.
- **Tests required**: Include `node:test` coverage for every new rule matcher, redaction detector, or logger behavior.

## Submitting Pull Requests

Ensure `npm test`, `npm run lint`, and `npm run build` pass locally before opening a PR.
