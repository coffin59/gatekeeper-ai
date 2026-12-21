import type {
  RedactionMatch,
  RedactionPatternDef,
  RedactionResult,
  RedactionSummaryItem,
  SecretType,
} from './types';

export const DEFAULT_REDACTION_PATTERNS: RedactionPatternDef[] = [
  {
    type: 'PRIVATE_KEY',
    label: 'PEM Private Key',
    description: 'RSA, EC, DSA, OPENSSH, or PKCS8 private key blocks',
    pattern:
      '-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\\s\\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----',
    flags: 'g',
    enabled: true,
  },
  {
    type: 'ANTHROPIC_KEY',
    label: 'Anthropic API Key',
    description: 'Claude API keys prefixed with sk-ant-',
    pattern: 'sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{16,}',
    flags: 'g',
    enabled: true,
  },
  {
    type: 'OPENAI_KEY',
    label: 'OpenAI API Key',
    description: 'Project, service-account, and legacy sk- API keys',
    pattern: 'sk-(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{16,}|\\bsk-[A-Za-z0-9]{20,}',
    flags: 'g',
    enabled: true,
  },
  {
    type: 'GITHUB_TOKEN',
    label: 'GitHub Token',
    description: 'Classic and fine-grained GitHub personal/app tokens',
    pattern: '\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\\bgithub_pat_[A-Za-z0-9_]{22,}',
    flags: 'g',
    enabled: true,
  },
  {
    type: 'GOOGLE_API_KEY',
    label: 'Google API Key',
    description: 'Google Cloud, Gemini, and Maps keys prefixed with AIza',
    pattern: '\\bAIza[0-9A-Za-z_-]{20,}',
    flags: 'g',
    enabled: true,
  },
  {
    type: 'AWS_ACCESS_KEY',
    label: 'AWS Access Key ID',
    description: 'IAM and STS access key identifiers (AKIA/ASIA)',
    pattern: '\\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\\b',
    flags: 'g',
    enabled: true,
  },
  {
    type: 'AWS_SECRET_KEY',
    label: 'AWS Secret Access Key',
    description: 'Named aws_secret_access_key assignments',
    pattern:
      '(?<=aws_secret_access_key\\s*[:=]\\s*[\'"]?)[A-Za-z0-9/+=]{20,}(?=[\'"]?)',
    flags: 'gi',
    enabled: true,
  },
  {
    type: 'JWT',
    label: 'JSON Web Token',
    description: 'Three-segment base64url-encoded JWT tokens',
    pattern: '\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}',
    flags: 'g',
    enabled: true,
  },
  {
    type: 'BEARER_TOKEN',
    label: 'Bearer Auth Token',
    description: 'HTTP Authorization Bearer header values',
    pattern: '(?<=Bearer\\s+)[A-Za-z0-9._~+/=-]{16,}',
    flags: 'gi',
    enabled: true,
  },
  {
    type: 'ENV_SECRET',
    label: '.env Secret Assignment',
    description: 'Values assigned to *_KEY, *_SECRET, *_TOKEN, *_PASSWORD, or DATABASE_URL',
    pattern:
      '(?<=\\b(?:DATABASE_URL|REDIS_URL|STRIPE_SECRET_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|API_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|SESSION_SECRET|JWT_SECRET|DB_PASSWORD|POSTGRES_PASSWORD|SECRET_KEY|PRIVATE_KEY|WEBHOOK_SECRET|PASSWORD|SECRET|TOKEN)\\s*=\\s*[\'"]?)[^\\s\'"\\r\\n#]{8,}',
    flags: 'gi',
    enabled: true,
  },
];

export function maskSecretPreview(raw: string): string {
  if (raw.includes('BEGIN') && raw.includes('PRIVATE KEY')) {
    return '-----BEGIN...KEY-----';
  }
  const clean = raw.trim();
  if (clean.length <= 8) {
    return `${clean.slice(0, 2)}••••`;
  }
  return `${clean.slice(0, 4)}…${clean.slice(-4)}`;
}

function buildRegex(def: RedactionPatternDef): RegExp | null {
  const uniqueFlags = Array.from(new Set((def.flags || 'g').split('').concat('g'))).join('');
  try {
    return new RegExp(def.pattern, uniqueFlags);
  } catch {
    return null;
  }
}

function rangesOverlap(a: { start: number; end: number }, b: { start: number; end: number }): boolean {
  return a.start < b.end && b.start < a.end;
}

export interface RedactOptions {
  enabledTypes?: SecretType[];
  patterns?: RedactionPatternDef[];
}

export function redactSecrets(input: string, options: RedactOptions = {}): RedactionResult {
  if (!input) {
    return {
      originalLength: 0,
      redacted: '',
      redactedCount: 0,
      matches: [],
      summary: [],
    };
  }

  const patterns = options.patterns ?? DEFAULT_REDACTION_PATTERNS;
  const enabledSet = options.enabledTypes ? new Set(options.enabledTypes) : null;

  const candidates: (RedactionMatch & { priority: number })[] = [];

  patterns.forEach((def, priority) => {
    if (!def.enabled) return;
    if (enabledSet && !enabledSet.has(def.type)) return;

    const regex = buildRegex(def);
    if (!regex) return;

    let match: RegExpExecArray | null;
    while ((match = regex.exec(input)) !== null) {
      const text = match[0];
      if (!text) {
        regex.lastIndex += 1;
        continue;
      }
      // Avoid double-redacting already redacted placeholders
      if (text.startsWith('[REDACTED:') && text.endsWith(']')) {
        continue;
      }
      const start = match.index;
      const end = start + text.length;
      candidates.push({
        type: def.type,
        start,
        end,
        placeholder: `[REDACTED:${def.type}]`,
        preview: maskSecretPreview(text),
        priority,
      });
      if (match.index === regex.lastIndex) {
        regex.lastIndex += 1;
      }
    }
  });

  // Sort by specificity priority first (specific token formats beat generic ENV_SECRET),
  // then longer matches, then earlier offset.
  candidates.sort((a, b) => {
    if (a.priority !== b.priority) return a.priority - b.priority;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return a.start - b.start;
  });

  const accepted: RedactionMatch[] = [];
  for (const cand of candidates) {
    if (accepted.some((existing) => rangesOverlap(existing, cand))) {
      continue;
    }
    accepted.push({
      type: cand.type,
      start: cand.start,
      end: cand.end,
      placeholder: cand.placeholder,
      preview: cand.preview,
    });
  }

  accepted.sort((a, b) => a.start - b.start);

  let redacted = '';
  let cursor = 0;
  const counts = new Map<SecretType, number>();

  for (const m of accepted) {
    redacted += input.slice(cursor, m.start);
    redacted += m.placeholder;
    cursor = m.end;
    counts.set(m.type, (counts.get(m.type) ?? 0) + 1);
  }
  redacted += input.slice(cursor);

  const summary: RedactionSummaryItem[] = Array.from(counts.entries()).map(([type, count]) => ({
    type,
    count,
    placeholder: `[REDACTED:${type}]`,
  }));

  return {
    originalLength: input.length,
    redacted,
    redactedCount: accepted.length,
    matches: accepted,
    summary,
  };
}

/**
 * Stateful streaming redactor that holds a trailing overlap window across
 * chunk boundaries so split API keys or tokens are still detected and masked.
 */
export class StreamRedactor {
  private buffer = '';
  private readonly overlapBytes: number;
  private readonly options: RedactOptions;
  public totalRedacted = 0;
  public seenTypes = new Set<SecretType>();

  constructor(options: RedactOptions = {}, overlapBytes = 256) {
    this.options = options;
    this.overlapBytes = overlapBytes;
  }

  push(chunk: string): string {
    this.buffer += chunk;
    const lastNewline = this.buffer.lastIndexOf('\n');
    const inPrivateKey =
      this.buffer.includes('-----BEGIN') && !this.buffer.includes('-----END');

    if (inPrivateKey && this.buffer.length < 16384) {
      return '';
    }

    let emitBoundary = 0;
    if (lastNewline >= 0) {
      emitBoundary = lastNewline + 1;
    } else if (this.buffer.length > this.overlapBytes * 2) {
      emitBoundary = this.buffer.length - this.overlapBytes;
    } else {
      return '';
    }

    const slice = this.buffer.slice(0, emitBoundary);
    this.buffer = this.buffer.slice(emitBoundary);

    const res = redactSecrets(slice, this.options);
    this.totalRedacted += res.redactedCount;
    for (const s of res.summary) {
      this.seenTypes.add(s.type);
    }
    return res.redacted;
  }

  flush(): string {
    if (!this.buffer) return '';
    const remaining = this.buffer;
    this.buffer = '';
    const res = redactSecrets(remaining, this.options);
    this.totalRedacted += res.redactedCount;
    for (const s of res.summary) {
      this.seenTypes.add(s.type);
    }
    return res.redacted;
  }
}
