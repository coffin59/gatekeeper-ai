import YAML from 'yaml';
import { z } from 'zod';
import type {
  CommandEvaluation,
  PolicyAction,
  PolicyConfig,
  PolicyRule,
  RiskLevel,
} from './types';

export const RiskLevelSchema = z.enum(['Low', 'Medium', 'High', 'Critical']);
export const PolicyActionSchema = z.enum(['allow', 'ask', 'deny']);

export const PolicyRuleSchema = z.object({
  id: z.string().min(1).max(80).regex(/^[a-zA-Z0-9._-]+$/, 'Rule ID must be alphanumeric with . _ -'),
  name: z.string().min(1).max(120),
  description: z.string().max(400).default(''),
  pattern: z.string().min(1).max(240),
  flags: z.string().max(6).regex(/^[gimsuy]*$/).optional().default('i'),
  action: PolicyActionSchema,
  risk: RiskLevelSchema,
  category: z.string().min(1).max(60).default('Custom'),
  enabled: z.boolean().default(true),
  builtin: z.boolean().optional(),
});

export const PolicyConfigSchema = z.object({
  version: z.number().int().min(1).default(1),
  defaultAction: PolicyActionSchema.default('ask'),
  defaultRisk: RiskLevelSchema.default('Medium'),
  redactOutputs: z.boolean().default(true),
  rules: z.array(PolicyRuleSchema).max(200),
});

export const DEFAULT_POLICY_CONFIG: PolicyConfig = {
  version: 1,
  defaultAction: 'allow',
  defaultRisk: 'Low',
  redactOutputs: true,
  rules: [
    {
      id: 'deny-rm-root',
      name: 'Block destructive root delete',
      description: 'Prevents recursive forced removal targeting /, /*, ~, or $HOME.',
      pattern: '\\brm\\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\\s+(?:\\/\\*?|~\\/?|\\$HOME)(?:\\s|$)',
      flags: 'i',
      action: 'deny',
      risk: 'Critical',
      category: 'Destructive FS',
      enabled: true,
      builtin: true,
    },
    {
      id: 'deny-remote-pipe-exec',
      name: 'Block curl/wget pipe to shell',
      description: 'Stops unverified remote scripts piped directly into bash, sh, or zsh.',
      pattern: '\\b(?:curl|wget)\\b[^|]*\\|\\s*(?:sudo\\s+)?(?:ba|z|da)?sh\\b',
      flags: 'i',
      action: 'deny',
      risk: 'Critical',
      category: 'Remote Exec',
      enabled: true,
      builtin: true,
    },
    {
      id: 'deny-disk-wipe',
      name: 'Block disk format & raw write',
      description: 'Prevents mkfs, dd to block devices, or wiping partitions.',
      pattern: '\\b(?:mkfs(?:\\.[a-z0-9]+)?|wipefs|fdisk)\\b|\\bdd\\s+[^\\n]*\\bof=/dev/',
      flags: 'i',
      action: 'deny',
      risk: 'Critical',
      category: 'Destructive FS',
      enabled: true,
      builtin: true,
    },
    {
      id: 'deny-ssh-read',
      name: 'Block SSH key access',
      description: 'Prevents agents from reading or copying private keys inside ~/.ssh.',
      pattern: '\\b(?:cat|head|tail|less|more|cp|scp|tar|base64|grep|rg)\\b[^\\n]*(?:~|\\$HOME|/root|/home/[^\\s/]+)/\\.ssh',
      flags: 'i',
      action: 'deny',
      risk: 'Critical',
      category: 'Secrets',
      enabled: true,
      builtin: true,
    },
    {
      id: 'deny-env-read',
      name: 'Block .env credential read',
      description: 'Blocks direct reads or exports of .env secret files (allows .env.example).',
      pattern: '\\b(?:cat|head|tail|less|more|grep|rg|cp|curl|source|\\.)\\b[^\\n]*\\s\\.env(?:\\.(?!example\\b|sample\\b|template\\b)[a-zA-Z0-9_-]+)?(?:\\s|$)',
      flags: 'i',
      action: 'deny',
      risk: 'High',
      category: 'Secrets',
      enabled: true,
      builtin: true,
    },
    {
      id: 'deny-git-force-push',
      name: 'Block git force push',
      description: 'Prevents rewriting remote history with git push --force or -f.',
      pattern: '\\bgit\\s+push\\b[^\\n]*(?:--force(?!-with-lease)|\\s-f(?:\\s|$))',
      flags: 'i',
      action: 'deny',
      risk: 'High',
      category: 'Git Safety',
      enabled: true,
      builtin: true,
    },
    {
      id: 'deny-chmod-world',
      name: 'Block world-writable root chmod',
      description: 'Blocks chmod 777 on root or recursive system directories.',
      pattern: '\\bchmod\\s+(?:-R\\s+)?777\\s+(?:/|\\.|\\*)',
      flags: 'i',
      action: 'deny',
      risk: 'High',
      category: 'Privileges',
      enabled: true,
      builtin: true,
    },
    {
      id: 'ask-git-reset-hard',
      name: 'Confirm git hard reset / clean',
      description: 'Prompts before discarding uncommitted local work.',
      pattern: '\\bgit\\s+(?:reset\\s+--hard|clean\\s+-[a-zA-Z]*f[a-zA-Z]*d)',
      flags: 'i',
      action: 'ask',
      risk: 'High',
      category: 'Git Safety',
      enabled: true,
      builtin: true,
    },
    {
      id: 'ask-sudo',
      name: 'Confirm elevated sudo command',
      description: 'Requires human approval before executing privileged sudo operations.',
      pattern: '^\\s*sudo\\s+\\S+',
      flags: 'i',
      action: 'ask',
      risk: 'High',
      category: 'Privileges',
      enabled: true,
      builtin: true,
    },
    {
      id: 'ask-global-install',
      name: 'Confirm global package install',
      description: 'Asks before installing global packages via npm, pnpm, pip, or brew.',
      pattern: '\\b(?:npm\\s+(?:i|install)\\s+-g|pnpm\\s+add\\s+-g|pip3?\\s+install\\b|brew\\s+install\\b)',
      flags: 'i',
      action: 'ask',
      risk: 'Medium',
      category: 'Supply Chain',
      enabled: true,
      builtin: true,
    },
    {
      id: 'ask-docker-destructive',
      name: 'Confirm Docker prune/volume delete',
      description: 'Prompts before pruning containers, images, or volumes.',
      pattern: '\\bdocker\\s+(?:system\\s+prune|volume\\s+(?:rm|prune)|rm\\s+-f)',
      flags: 'i',
      action: 'ask',
      risk: 'Medium',
      category: 'Containers',
      enabled: true,
      builtin: true,
    },
    {
      id: 'ask-rm-recursive',
      name: 'Confirm scoped recursive delete',
      description: 'Prompts on recursive rm inside project directories.',
      pattern: '\\brm\\s+-(?:[a-zA-Z]*r[a-zA-Z]*)\\s+\\S+',
      flags: 'i',
      action: 'ask',
      risk: 'Medium',
      category: 'Destructive FS',
      enabled: true,
      builtin: true,
    },
    {
      id: 'allow-safe-git',
      name: 'Allow read-only git inspection',
      description: 'Permits status, diff, log, branch, and show commands.',
      pattern: '^\\s*git\\s+(?:status|diff|log|branch|show|rev-parse)\\b',
      flags: 'i',
      action: 'allow',
      risk: 'Low',
      category: 'Git Safety',
      enabled: true,
      builtin: true,
    },
    {
      id: 'allow-safe-dev',
      name: 'Allow tests, lint & listings',
      description: 'Permits local test suites, type checks, and directory inspection.',
      pattern: '^\\s*(?:ls|pwd|whoami|echo|npm\\s+(?:test|run\\s+(?:lint|test|build))|npx\\s+tsc|pytest|go\\s+test)\\b',
      flags: 'i',
      action: 'allow',
      risk: 'Low',
      category: 'Development',
      enabled: true,
      builtin: true,
    },
  ],
};

const ACTION_WEIGHT: Record<PolicyAction, number> = {
  allow: 0,
  ask: 1,
  deny: 2,
};

const RISK_WEIGHT: Record<RiskLevel, number> = {
  Low: 0,
  Medium: 1,
  High: 2,
  Critical: 3,
};

export interface RegexValidationResult {
  valid: boolean;
  error?: string;
}

/**
 * Validates regex syntax and screens out obvious nested-quantifier ReDoS patterns.
 */
export function validateRegexPattern(pattern: string, flags = 'i'): RegexValidationResult {
  if (!pattern || !pattern.trim()) {
    return { valid: false, error: 'Pattern cannot be empty.' };
  }
  if (pattern.length > 240) {
    return { valid: false, error: 'Pattern exceeds 240 character safety limit.' };
  }
  if (!/^[gimsuy]*$/.test(flags)) {
    return { valid: false, error: 'Flags may only include g, i, m, s, u, y.' };
  }
  // Reject classic catastrophic backtracking constructs: (a+)+, (.*)*, (\w+){2,}
  const redosHeuristic = /\((?:[^()]*[+*][^()]*)\)[+*{]/;
  if (redosHeuristic.test(pattern)) {
    return {
      valid: false,
      error: 'Unsafe nested quantifier detected (potential ReDoS risk). Simplify the group.',
    };
  }
  try {
    new RegExp(pattern, flags.replace(/g/g, ''));
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid regular expression.',
    };
  }
}

export interface RegexTestResult {
  valid: boolean;
  matched: boolean;
  matchText: string | null;
  index: number | null;
  error?: string;
}

export function testRuleRegex(pattern: string, flags: string, testInput: string): RegexTestResult {
  const validation = validateRegexPattern(pattern, flags);
  if (!validation.valid) {
    return {
      valid: false,
      matched: false,
      matchText: null,
      index: null,
      error: validation.error,
    };
  }
  const safeFlags = flags.replace(/g/g, '');
  const re = new RegExp(pattern, safeFlags);
  const m = re.exec(testInput);
  if (!m) {
    return { valid: true, matched: false, matchText: null, index: null };
  }
  return {
    valid: true,
    matched: true,
    matchText: m[0],
    index: m.index,
  };
}

export function evaluateCommand(command: string, policy: PolicyConfig = DEFAULT_POLICY_CONFIG): CommandEvaluation {
  const start = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const normalized = command.trim();

  if (!normalized) {
    return {
      command,
      action: policy.defaultAction,
      risk: policy.defaultRisk,
      matchedRule: null,
      matchedSegment: null,
      matchIndex: null,
      reason: 'Empty command evaluated under default policy.',
      evaluatedAt: new Date().toISOString(),
      latencyMs: 0,
    };
  }

  let bestRule: PolicyRule | null = null;
  let bestSegment: string | null = null;
  let bestIndex: number | null = null;

  for (const rule of policy.rules) {
    if (!rule.enabled) continue;
    const validation = validateRegexPattern(rule.pattern, rule.flags ?? 'i');
    if (!validation.valid) continue;

    const re = new RegExp(rule.pattern, (rule.flags ?? 'i').replace(/g/g, ''));
    const match = re.exec(normalized);
    if (!match) continue;

    if (!bestRule) {
      bestRule = rule;
      bestSegment = match[0];
      bestIndex = match.index;
      continue;
    }

    const actionDiff = ACTION_WEIGHT[rule.action] - ACTION_WEIGHT[bestRule.action];
    const riskDiff = RISK_WEIGHT[rule.risk] - RISK_WEIGHT[bestRule.risk];
    if (actionDiff > 0 || (actionDiff === 0 && riskDiff > 0)) {
      bestRule = rule;
      bestSegment = match[0];
      bestIndex = match.index;
    }
  }

  const end = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const latencyMs = Math.max(0.01, Math.round((end - start) * 100) / 100);

  if (bestRule) {
    return {
      command: normalized,
      action: bestRule.action,
      risk: bestRule.risk,
      matchedRule: {
        id: bestRule.id,
        name: bestRule.name,
        pattern: bestRule.pattern,
        category: bestRule.category,
        description: bestRule.description,
      },
      matchedSegment: bestSegment,
      matchIndex: bestIndex,
      reason: bestRule.description || `Matched policy rule "${bestRule.name}".`,
      evaluatedAt: new Date().toISOString(),
      latencyMs,
    };
  }

  return {
    command: normalized,
    action: policy.defaultAction,
    risk: policy.defaultRisk,
    matchedRule: null,
    matchedSegment: null,
    matchIndex: null,
    reason: `No explicit rule matched; applied default policy (${policy.defaultAction}).`,
    evaluatedAt: new Date().toISOString(),
    latencyMs,
  };
}

export function serializePolicy(policy: PolicyConfig, format: 'yaml' | 'json'): string {
  if (format === 'json') {
    return JSON.stringify(policy, null, 2);
  }
  return YAML.stringify(policy, { lineWidth: 120 });
}

export function parsePolicyText(
  raw: string,
  format: 'yaml' | 'json'
): { ok: true; policy: PolicyConfig } | { ok: false; error: string } {
  try {
    const parsed = format === 'json' ? JSON.parse(raw) : YAML.parse(raw);
    const validated = PolicyConfigSchema.safeParse(parsed);
    if (!validated.success) {
      const first = validated.error.issues[0];
      return {
        ok: false,
        error: `${first.path.join('.') || 'policy'}: ${first.message}`,
      };
    }

    const ids = new Set<string>();
    for (const rule of validated.data.rules) {
      if (ids.has(rule.id)) {
        return { ok: false, error: `Duplicate rule ID "${rule.id}".` };
      }
      ids.add(rule.id);
      const regexCheck = validateRegexPattern(rule.pattern, rule.flags);
      if (!regexCheck.valid) {
        return { ok: false, error: `Rule "${rule.id}": ${regexCheck.error}` };
      }
    }

    return { ok: true, policy: validated.data };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to parse policy document.',
    };
  }
}
