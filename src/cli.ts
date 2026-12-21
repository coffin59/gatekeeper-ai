#!/usr/bin/env node
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { AuditLogger, resolveConfinedPath } from './logger';
import {
  DEFAULT_POLICY_CONFIG,
  evaluateCommand,
  parsePolicyText,
  serializePolicy,
} from './policy';
import { redactSecrets, StreamRedactor } from './redactor';
import type { AgentClient, PolicyConfig } from './types';

const CONFIG_DIR = path.resolve(process.cwd(), '.agent-gate');
const POLICY_FILE = resolveConfinedPath(CONFIG_DIR, 'policy.yaml');

function loadPolicy(): PolicyConfig {
  if (!fs.existsSync(POLICY_FILE)) {
    return DEFAULT_POLICY_CONFIG;
  }
  const raw = fs.readFileSync(POLICY_FILE, 'utf8');
  const parsed = parsePolicyText(raw, 'yaml');
  if (!parsed.ok) {
    process.stderr.write(`[agent-gate] Invalid policy.yaml (${parsed.error}); falling back to defaults.\n`);
    return DEFAULT_POLICY_CONFIG;
  }
  return parsed.policy;
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

async function promptConfirm(command: string, reason: string): Promise<boolean> {
  if (!process.stdin.isTTY) {
    process.stderr.write(`[agent-gate] Non-interactive shell: denying "ask" command (${reason}).\n`);
    return false;
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  return new Promise((resolve) => {
    rl.question(
      `[agent-gate] Approval required (${reason})\n  Command: ${command}\n  Allow execution? [y/N]: `,
      (answer) => {
        rl.close();
        resolve(answer.trim().toLowerCase() === 'y' || answer.trim().toLowerCase() === 'yes');
      }
    );
  });
}

function printHelp(): void {
  process.stdout.write(`agent-gate — Local-first security firewall for AI coding agents

Usage:
  agent-gate init                         Write default .agent-gate/policy.yaml
  agent-gate check "<command>"            Evaluate a proposed command against policy
  agent-gate exec [--agent name] -- <cmd> [args...]
                                          Run a command with stdout/stderr secret redaction
  agent-gate redact                       Redact secrets read from stdin to stdout
  agent-gate logs [--risk Critical]       Display recent audit log entries
  agent-gate serve                        Launch the local dashboard & API server (port 3000)

Examples:
  agent-gate check "git push origin main --force"
  agent-gate exec --agent claude-code -- npm test
  cat build.log | agent-gate redact
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const subcommand = args[0];

  if (!subcommand || subcommand === '--help' || subcommand === '-h') {
    printHelp();
    process.exit(0);
  }

  if (subcommand === 'init') {
    fs.mkdirSync(CONFIG_DIR, { recursive: true });
    if (fs.existsSync(POLICY_FILE) && !args.includes('--force')) {
      process.stderr.write(`[agent-gate] ${POLICY_FILE} already exists. Pass --force to overwrite.\n`);
      process.exit(1);
    }
    fs.writeFileSync(POLICY_FILE, serializePolicy(DEFAULT_POLICY_CONFIG, 'yaml'), 'utf8');
    process.stdout.write(`[agent-gate] Created default policy at ${POLICY_FILE}\n`);
    return;
  }

  if (subcommand === 'check') {
    const wantsJson = args.includes('--json');
    const command = args
      .slice(1)
      .filter((arg) => arg !== '--json')
      .join(' ')
      .trim();
    if (!command) {
      process.stderr.write('[agent-gate] Usage: agent-gate check "<command>" [--json]\n');
      process.exit(2);
    }
    const policy = loadPolicy();
    const result = evaluateCommand(command, policy);
    if (wantsJson) {
      process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    } else {
      process.stdout.write(
        `${result.action.toUpperCase()} [${result.risk}] ${result.matchedRule ? `(${result.matchedRule.id}) ` : ''}${result.reason}\n`
      );
    }
    process.exit(result.action === 'deny' ? 126 : result.action === 'ask' ? 2 : 0);
  }

  if (subcommand === 'redact') {
    const redactor = new StreamRedactor();
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk: string) => {
      const cleaned = redactor.push(chunk);
      if (cleaned) process.stdout.write(cleaned);
    });
    process.stdin.on('end', () => {
      const tail = redactor.flush();
      if (tail) process.stdout.write(tail);
    });
    return;
  }

  if (subcommand === 'exec') {
    const dashIndex = args.indexOf('--');
    const cmdArgv = dashIndex >= 0 ? args.slice(dashIndex + 1) : args.slice(1);
    if (cmdArgv.length === 0) {
      process.stderr.write('[agent-gate] Usage: agent-gate exec [--agent name] -- <cmd> [args...]\n');
      process.exit(2);
    }

    const agent = (getFlagValue(args, '--agent') ?? 'cli-proxy') as AgentClient;
    const displayCmd = cmdArgv.join(' ');
    const policy = loadPolicy();
    const evaluation = evaluateCommand(displayCmd, policy);
    const logger = new AuditLogger(CONFIG_DIR);

    let permitted = evaluation.action === 'allow';
    if (evaluation.action === 'ask') {
      permitted = await promptConfirm(displayCmd, evaluation.reason);
    }

    if (!permitted) {
      logger.append({
        sessionId: process.env.AGENT_GATE_SESSION ?? 'sess_cli_local',
        agent,
        command: redactSecrets(displayCmd).redacted,
        action: evaluation.action,
        risk: evaluation.risk,
        ruleId: evaluation.matchedRule?.id ?? null,
        ruleName: evaluation.matchedRule?.name ?? null,
        category: evaluation.matchedRule?.category ?? 'Default',
        reason: evaluation.reason,
        redactedCount: 0,
        redactedTypes: [],
        redactedSnippet: 'Blocked before process execution.',
        workingDir: process.cwd(),
        durationMs: evaluation.latencyMs,
      });
      process.stderr.write(`[agent-gate] BLOCKED (${evaluation.risk}): ${evaluation.reason}\n`);
      process.exit(126);
    }

    const [bin, ...binArgs] = cmdArgv;
    const stdoutRedactor = new StreamRedactor();
    const stderrRedactor = new StreamRedactor();
    let snippet = '';

    // Never pass shell: true so untrusted arguments cannot inject shell syntax
    const child = spawn(bin, binArgs, { stdio: ['inherit', 'pipe', 'pipe'], shell: false });

    const capture = (text: string) => {
      if (snippet.length < 600) {
        snippet += text.slice(0, 600 - snippet.length);
      }
    };

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      const clean = policy.redactOutputs ? stdoutRedactor.push(chunk) : chunk;
      if (clean) {
        capture(clean);
        process.stdout.write(clean);
      }
    });

    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk: string) => {
      const clean = policy.redactOutputs ? stderrRedactor.push(chunk) : chunk;
      if (clean) {
        capture(clean);
        process.stderr.write(clean);
      }
    });

    child.on('close', (code) => {
      const tailOut = policy.redactOutputs ? stdoutRedactor.flush() : '';
      const tailErr = policy.redactOutputs ? stderrRedactor.flush() : '';
      if (tailOut) {
        capture(tailOut);
        process.stdout.write(tailOut);
      }
      if (tailErr) {
        capture(tailErr);
        process.stderr.write(tailErr);
      }

      const types = Array.from(new Set([...stdoutRedactor.seenTypes, ...stderrRedactor.seenTypes]));
      logger.append({
        sessionId: process.env.AGENT_GATE_SESSION ?? 'sess_cli_local',
        agent,
        command: redactSecrets(displayCmd).redacted,
        action: evaluation.action,
        risk: evaluation.risk,
        ruleId: evaluation.matchedRule?.id ?? null,
        ruleName: evaluation.matchedRule?.name ?? null,
        category: evaluation.matchedRule?.category ?? 'Default',
        reason: evaluation.reason,
        redactedCount: stdoutRedactor.totalRedacted + stderrRedactor.totalRedacted,
        redactedTypes: types,
        redactedSnippet: snippet.trim() || `Exited with status ${code ?? 0}.`,
        workingDir: process.cwd(),
        durationMs: evaluation.latencyMs,
      });

      process.exit(code ?? 0);
    });
    return;
  }

  if (subcommand === 'logs') {
    const logger = new AuditLogger(CONFIG_DIR);
    const risk = getFlagValue(args, '--risk') as 'Low' | 'Medium' | 'High' | 'Critical' | undefined;
    const entries = logger.query({ risk: risk ?? 'all', limit: 25 });
    for (const e of entries) {
      process.stdout.write(
        `${e.timestamp}  ${e.action.toUpperCase().padEnd(5)}  ${e.risk.padEnd(8)}  ${e.agent.padEnd(11)}  ${e.command}\n`
      );
    }
    return;
  }

  if (subcommand === 'serve') {
    await import('./server');
    return;
  }

  process.stderr.write(`[agent-gate] Unknown command "${subcommand}". Run "agent-gate --help".\n`);
  process.exit(2);
}

main().catch((err) => {
  process.stderr.write(`[agent-gate] Fatal: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
