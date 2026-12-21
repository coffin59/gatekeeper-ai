import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { AuditLogger, resolveConfinedPath } from './logger';
import {
  DEFAULT_POLICY_CONFIG,
  PolicyConfigSchema,
  PolicyRuleSchema,
  evaluateCommand,
  parsePolicyText,
  serializePolicy,
  validateRegexPattern,
} from './policy';
import { DEFAULT_REDACTION_PATTERNS, redactSecrets } from './redactor';
import { SEED_AUDIT_ENTRIES } from './seed';
import type { AgentClient, PolicyAction, PolicyConfig, RiskLevel, SecretType } from './types';

const PORT = Number(process.env.PORT ?? 3000);
const DATA_DIR = path.resolve(process.cwd(), '.agent-gate');
const POLICY_FILE = resolveConfinedPath(DATA_DIR, 'policy.yaml');

const logger = new AuditLogger(DATA_DIR, 'audit.jsonl');
logger.seedIfEmpty(SEED_AUDIT_ENTRIES);

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadPolicyFromDisk(): PolicyConfig {
  ensureDataDir();
  if (!fs.existsSync(POLICY_FILE)) {
    fs.writeFileSync(POLICY_FILE, serializePolicy(DEFAULT_POLICY_CONFIG, 'yaml'), 'utf8');
    return structuredClone(DEFAULT_POLICY_CONFIG);
  }
  const raw = fs.readFileSync(POLICY_FILE, 'utf8');
  const parsed = parsePolicyText(raw, 'yaml');
  if (!parsed.ok) {
    return structuredClone(DEFAULT_POLICY_CONFIG);
  }
  return parsed.policy;
}

function savePolicyToDisk(policy: PolicyConfig): void {
  ensureDataDir();
  fs.writeFileSync(POLICY_FILE, serializePolicy(policy, 'yaml'), 'utf8');
}

let activePolicy: PolicyConfig = loadPolicyFromDisk();

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '256kb' }));

// Security headers for local dashboard
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

const EvaluateBodySchema = z.object({
  command: z.string().min(1).max(2000),
  agent: z
    .enum(['claude-code', 'codex', 'gemini-cli', 'cursor', 'cli-proxy', 'custom'])
    .default('claude-code'),
  sessionId: z.string().min(1).max(80).optional(),
  workingDir: z.string().max(260).optional(),
  outputSnippet: z.string().max(8000).optional(),
  persist: z.boolean().optional().default(true),
});

const RedactBodySchema = z.object({
  text: z.string().max(50000),
  enabledTypes: z
    .array(
      z.enum([
        'OPENAI_KEY',
        'ANTHROPIC_KEY',
        'AWS_ACCESS_KEY',
        'AWS_SECRET_KEY',
        'GITHUB_TOKEN',
        'GOOGLE_API_KEY',
        'JWT',
        'BEARER_TOKEN',
        'PRIVATE_KEY',
        'ENV_SECRET',
      ])
    )
    .optional(),
});

const PolicyUpdateBodySchema = z.union([
  z.object({
    format: z.enum(['yaml', 'json']),
    raw: z.string().min(1).max(120000),
  }),
  z.object({
    policy: PolicyConfigSchema,
  }),
]);

// --- API Routes ---

app.get('/api/health', (_req: Request, res: Response) => {
  res.json({
    ok: true,
    service: 'agent-gate',
    logEntries: logger.getCount(),
    ruleCount: activePolicy.rules.length,
  });
});

app.get('/api/logs', (req: Request, res: Response) => {
  const risk = typeof req.query.risk === 'string' ? req.query.risk : 'all';
  const action = typeof req.query.action === 'string' ? req.query.action : 'all';
  const agent = typeof req.query.agent === 'string' ? req.query.agent : 'all';
  const search = typeof req.query.search === 'string' ? req.query.search : '';
  const limitRaw = Number(req.query.limit ?? 200);
  const limit = Number.isFinite(limitRaw) ? limitRaw : 200;

  const logs = logger.query({
    risk: risk as RiskLevel | 'all',
    action: action as PolicyAction | 'all',
    agent,
    search,
    limit,
  });

  res.json({
    logs,
    stats: logger.getStats(),
  });
});

app.get('/api/stats', (_req: Request, res: Response) => {
  res.json(logger.getStats());
});

app.get('/api/logs/export', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="agent-gate-audit.jsonl"');
  res.send(logger.exportJsonl());
});

app.delete('/api/logs', (req: Request, res: Response) => {
  logger.clear();
  if (req.query.seed === '1') {
    logger.seedIfEmpty(SEED_AUDIT_ENTRIES);
  }
  res.json({
    ok: true,
    logs: logger.query({ limit: 200 }),
    stats: logger.getStats(),
  });
});

app.post('/api/evaluate', (req: Request, res: Response) => {
  const parsed = EvaluateBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid request body.' });
    return;
  }

  const { command, agent, sessionId, workingDir, outputSnippet, persist } = parsed.data;
  const evaluation = evaluateCommand(command, activePolicy);

  const cmdRedaction = redactSecrets(command);
  const outRedaction = outputSnippet
    ? redactSecrets(outputSnippet)
    : { redacted: '', redactedCount: 0, summary: [] as { type: SecretType }[] };

  const combinedTypes = Array.from(
    new Set([
      ...cmdRedaction.summary.map((s) => s.type),
      ...outRedaction.summary.map((s) => s.type),
    ])
  );
  const totalRedacted = cmdRedaction.redactedCount + outRedaction.redactedCount;

  const snippet = outRedaction.redacted
    ? outRedaction.redacted.slice(0, 600)
    : evaluation.action === 'deny'
      ? `Blocked prior to execution by ${evaluation.matchedRule?.id ?? 'default policy'}.`
      : evaluation.action === 'ask'
        ? 'Awaiting operator approval before execution.'
        : 'Command cleared policy checks with no violations.';

  const entry = persist
    ? logger.append({
        sessionId: sessionId ?? `sess_${agent.replace(/[^a-z]/g, '')}_live`,
        agent: agent as AgentClient,
        command: cmdRedaction.redacted,
        action: evaluation.action,
        risk: evaluation.risk,
        ruleId: evaluation.matchedRule?.id ?? null,
        ruleName: evaluation.matchedRule?.name ?? null,
        category: evaluation.matchedRule?.category ?? 'Default',
        reason: evaluation.reason,
        redactedCount: totalRedacted,
        redactedTypes: combinedTypes,
        redactedSnippet: snippet,
        workingDir: workingDir?.trim() || '~/projects/workspace',
        durationMs: evaluation.latencyMs,
      })
    : null;

  res.status(200).json({
    evaluation,
    entry,
    stats: logger.getStats(),
  });
});

app.get('/api/policy', (_req: Request, res: Response) => {
  res.json({
    policy: activePolicy,
    yaml: serializePolicy(activePolicy, 'yaml'),
    json: serializePolicy(activePolicy, 'json'),
  });
});

app.put('/api/policy', (req: Request, res: Response) => {
  const parsed = PolicyUpdateBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid policy payload.' });
    return;
  }

  let nextPolicy: PolicyConfig;
  if ('raw' in parsed.data) {
    const result = parsePolicyText(parsed.data.raw, parsed.data.format);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    nextPolicy = result.policy;
  } else {
    const ids = new Set<string>();
    for (const rule of parsed.data.policy.rules) {
      if (ids.has(rule.id)) {
        res.status(400).json({ error: `Duplicate rule ID "${rule.id}".` });
        return;
      }
      ids.add(rule.id);
      const regexCheck = validateRegexPattern(rule.pattern, rule.flags);
      if (!regexCheck.valid) {
        res.status(400).json({ error: `Rule "${rule.id}": ${regexCheck.error}` });
        return;
      }
    }
    nextPolicy = parsed.data.policy;
  }

  activePolicy = nextPolicy;
  savePolicyToDisk(activePolicy);
  res.json({
    policy: activePolicy,
    yaml: serializePolicy(activePolicy, 'yaml'),
    json: serializePolicy(activePolicy, 'json'),
  });
});

app.post('/api/policy/rules', (req: Request, res: Response) => {
  const parsed = PolicyRuleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid rule.' });
    return;
  }
  const regexCheck = validateRegexPattern(parsed.data.pattern, parsed.data.flags);
  if (!regexCheck.valid) {
    res.status(400).json({ error: regexCheck.error });
    return;
  }

  const rule = parsed.data;
  const existingIdx = activePolicy.rules.findIndex((r) => r.id === rule.id);
  const rules = [...activePolicy.rules];
  if (existingIdx >= 0) {
    rules[existingIdx] = rule;
  } else {
    rules.unshift(rule);
  }

  activePolicy = { ...activePolicy, rules };
  savePolicyToDisk(activePolicy);
  res.status(existingIdx >= 0 ? 200 : 201).json({
    rule,
    policy: activePolicy,
    yaml: serializePolicy(activePolicy, 'yaml'),
    json: serializePolicy(activePolicy, 'json'),
  });
});

app.patch('/api/policy/rules/:id', (req: Request, res: Response) => {
  const ruleId = String(req.params.id);
  const existingIdx = activePolicy.rules.findIndex((r) => r.id === ruleId);
  if (existingIdx === -1) {
    res.status(404).json({ error: `Rule "${ruleId}" not found.` });
    return;
  }

  const merged = { ...activePolicy.rules[existingIdx], ...req.body, id: ruleId };
  const parsed = PolicyRuleSchema.safeParse(merged);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid rule update.' });
    return;
  }
  const regexCheck = validateRegexPattern(parsed.data.pattern, parsed.data.flags);
  if (!regexCheck.valid) {
    res.status(400).json({ error: regexCheck.error });
    return;
  }

  const rules = [...activePolicy.rules];
  rules[existingIdx] = parsed.data;
  activePolicy = { ...activePolicy, rules };
  savePolicyToDisk(activePolicy);
  res.json({
    rule: parsed.data,
    policy: activePolicy,
    yaml: serializePolicy(activePolicy, 'yaml'),
    json: serializePolicy(activePolicy, 'json'),
  });
});

app.delete('/api/policy/rules/:id', (req: Request, res: Response) => {
  const ruleId = String(req.params.id);
  const nextRules = activePolicy.rules.filter((r) => r.id !== ruleId);
  if (nextRules.length === activePolicy.rules.length) {
    res.status(404).json({ error: `Rule "${ruleId}" not found.` });
    return;
  }
  activePolicy = { ...activePolicy, rules: nextRules };
  savePolicyToDisk(activePolicy);
  res.json({
    ok: true,
    policy: activePolicy,
    yaml: serializePolicy(activePolicy, 'yaml'),
    json: serializePolicy(activePolicy, 'json'),
  });
});

app.post('/api/policy/reset', (_req: Request, res: Response) => {
  activePolicy = structuredClone(DEFAULT_POLICY_CONFIG);
  savePolicyToDisk(activePolicy);
  res.json({
    policy: activePolicy,
    yaml: serializePolicy(activePolicy, 'yaml'),
    json: serializePolicy(activePolicy, 'json'),
  });
});

app.get('/api/redact/patterns', (_req: Request, res: Response) => {
  res.json({ patterns: DEFAULT_REDACTION_PATTERNS });
});

app.post('/api/redact', (req: Request, res: Response) => {
  const parsed = RedactBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid input.' });
    return;
  }
  const result = redactSecrets(parsed.data.text, {
    enabledTypes: parsed.data.enabledTypes as SecretType[] | undefined,
  });
  res.json(result);
});

app.get('/api/stream', (req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  res.write(`event: ready\ndata: ${JSON.stringify({ stats: logger.getStats() })}\n\n`);

  const unsubscribe = logger.subscribe((entry) => {
    res.write(
      `event: log\ndata: ${JSON.stringify({ entry, stats: logger.getStats() })}\n\n`
    );
  });

  const keepAlive = setInterval(() => {
    res.write(': ping\n\n');
  }, 20000);

  req.on('close', () => {
    clearInterval(keepAlive);
    unsubscribe();
    res.end();
  });
});

// --- Frontend Serving (Vite Dev Middleware or Static Dist) ---

async function startServer(): Promise<void> {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.use((req: Request, res: Response, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    process.stdout.write(`agent-gate listening on http://localhost:${PORT}\n`);
  });
}

startServer().catch((err) => {
  process.stderr.write(`Failed to start server: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
