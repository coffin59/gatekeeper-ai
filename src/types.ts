export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type PolicyAction = 'allow' | 'ask' | 'deny';

export type AgentClient =
  | 'claude-code'
  | 'codex'
  | 'gemini-cli'
  | 'cursor'
  | 'cli-proxy'
  | 'custom';

export interface PolicyRule {
  id: string;
  name: string;
  description: string;
  pattern: string;
  flags?: string;
  action: PolicyAction;
  risk: RiskLevel;
  category: string;
  enabled: boolean;
  builtin?: boolean;
}

export interface PolicyConfig {
  version: number;
  defaultAction: PolicyAction;
  defaultRisk: RiskLevel;
  redactOutputs: boolean;
  rules: PolicyRule[];
}

export interface CommandEvaluation {
  command: string;
  action: PolicyAction;
  risk: RiskLevel;
  matchedRule: {
    id: string;
    name: string;
    pattern: string;
    category: string;
    description: string;
  } | null;
  matchedSegment: string | null;
  matchIndex: number | null;
  reason: string;
  evaluatedAt: string;
  latencyMs: number;
}

export type SecretType =
  | 'OPENAI_KEY'
  | 'ANTHROPIC_KEY'
  | 'AWS_ACCESS_KEY'
  | 'AWS_SECRET_KEY'
  | 'GITHUB_TOKEN'
  | 'GOOGLE_API_KEY'
  | 'JWT'
  | 'BEARER_TOKEN'
  | 'PRIVATE_KEY'
  | 'ENV_SECRET';

export interface RedactionPatternDef {
  type: SecretType;
  label: string;
  description: string;
  pattern: string;
  flags: string;
  enabled: boolean;
}

export interface RedactionMatch {
  type: SecretType;
  start: number;
  end: number;
  placeholder: string;
  preview: string;
}

export interface RedactionSummaryItem {
  type: SecretType;
  count: number;
  placeholder: string;
}

export interface RedactionResult {
  originalLength: number;
  redacted: string;
  redactedCount: number;
  matches: RedactionMatch[];
  summary: RedactionSummaryItem[];
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  sessionId: string;
  agent: AgentClient;
  command: string;
  action: PolicyAction;
  risk: RiskLevel;
  ruleId: string | null;
  ruleName: string | null;
  category: string;
  reason: string;
  redactedCount: number;
  redactedTypes: SecretType[];
  redactedSnippet: string;
  workingDir: string;
  durationMs: number;
}

export interface AuditStats {
  total: number;
  allowed: number;
  asked: number;
  denied: number;
  secretsRedacted: number;
  byRisk: Record<RiskLevel, number>;
  byAgent: Record<string, number>;
}
