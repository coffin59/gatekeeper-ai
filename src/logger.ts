import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditLogEntry, AuditStats, PolicyAction, RiskLevel } from './types';

export interface LogQuery {
  risk?: RiskLevel | 'all';
  action?: PolicyAction | 'all';
  agent?: string | 'all';
  search?: string;
  limit?: number;
}

type LogSubscriber = (entry: AuditLogEntry) => void;

/**
 * Confinement helper that guarantees log file operations stay inside baseDir.
 */
export function resolveConfinedPath(baseDir: string, relativeFile: string): string {
  const root = path.resolve(baseDir);
  const target = path.resolve(root, relativeFile);
  if (target !== root && !target.startsWith(root + path.sep)) {
    throw new Error(`Path "${relativeFile}" escapes confined directory "${root}".`);
  }
  return target;
}

export class AuditLogger {
  private readonly filePath: string;
  private entries: AuditLogEntry[] = [];
  private readonly subscribers = new Set<LogSubscriber>();
  private readonly maxMemoryEntries: number;

  constructor(baseDir: string, filename = 'audit.jsonl', maxMemoryEntries = 1000) {
    this.filePath = resolveConfinedPath(baseDir, filename);
    this.maxMemoryEntries = maxMemoryEntries;
    this.ensureDir();
    this.loadFromDisk();
  }

  private ensureDir(): void {
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  private loadFromDisk(): void {
    if (!fs.existsSync(this.filePath)) {
      this.entries = [];
      return;
    }
    const content = fs.readFileSync(this.filePath, 'utf8');
    const lines = content.split('\n').filter((line) => line.trim().length > 0);
    const parsed: AuditLogEntry[] = [];
    for (const line of lines) {
      try {
        parsed.push(JSON.parse(line) as AuditLogEntry);
      } catch {
        // Skip malformed historical line without crashing startup
      }
    }
    // Keep newest first in memory
    this.entries = parsed.reverse().slice(0, this.maxMemoryEntries);
  }

  public getFilePath(): string {
    return this.filePath;
  }

  public getCount(): number {
    return this.entries.length;
  }

  public subscribe(listener: LogSubscriber): () => void {
    this.subscribers.add(listener);
    return () => {
      this.subscribers.delete(listener);
    };
  }

  public append(input: Omit<AuditLogEntry, 'id' | 'timestamp'> & { id?: string; timestamp?: string }): AuditLogEntry {
    const entry: AuditLogEntry = {
      id: input.id ?? `evt_${crypto.randomBytes(6).toString('hex')}`,
      timestamp: input.timestamp ?? new Date().toISOString(),
      sessionId: input.sessionId,
      agent: input.agent,
      command: input.command,
      action: input.action,
      risk: input.risk,
      ruleId: input.ruleId,
      ruleName: input.ruleName,
      category: input.category,
      reason: input.reason,
      redactedCount: input.redactedCount,
      redactedTypes: input.redactedTypes,
      redactedSnippet: input.redactedSnippet,
      workingDir: input.workingDir,
      durationMs: input.durationMs,
    };

    this.ensureDir();
    fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, 'utf8');

    this.entries.unshift(entry);
    if (this.entries.length > this.maxMemoryEntries) {
      this.entries.length = this.maxMemoryEntries;
    }

    for (const listener of this.subscribers) {
      try {
        listener(entry);
      } catch {
        // Isolate failing SSE listener
      }
    }

    return entry;
  }

  public seedIfEmpty(entries: AuditLogEntry[]): void {
    if (this.entries.length > 0) return;
    this.ensureDir();
    const chronological = [...entries].reverse();
    const payload = chronological.map((entry) => JSON.stringify(entry)).join('\n') + '\n';
    fs.writeFileSync(this.filePath, payload, 'utf8');
    this.entries = [...entries];
  }

  public query(filter: LogQuery = {}): AuditLogEntry[] {
    const search = filter.search?.trim().toLowerCase() ?? '';
    const limit = Math.min(Math.max(filter.limit ?? 200, 1), 500);

    return this.entries
      .filter((entry) => {
        if (filter.risk && filter.risk !== 'all' && entry.risk !== filter.risk) return false;
        if (filter.action && filter.action !== 'all' && entry.action !== filter.action) return false;
        if (filter.agent && filter.agent !== 'all' && entry.agent !== filter.agent) return false;
        if (search) {
          const hay = `${entry.command} ${entry.ruleName ?? ''} ${entry.category} ${entry.agent} ${entry.redactedSnippet}`.toLowerCase();
          if (!hay.includes(search)) return false;
        }
        return true;
      })
      .slice(0, limit);
  }

  public getStats(): AuditStats {
    const stats: AuditStats = {
      total: this.entries.length,
      allowed: 0,
      asked: 0,
      denied: 0,
      secretsRedacted: 0,
      byRisk: { Low: 0, Medium: 0, High: 0, Critical: 0 },
      byAgent: {},
    };

    for (const entry of this.entries) {
      if (entry.action === 'allow') stats.allowed += 1;
      else if (entry.action === 'ask') stats.asked += 1;
      else if (entry.action === 'deny') stats.denied += 1;

      stats.secretsRedacted += entry.redactedCount;
      stats.byRisk[entry.risk] = (stats.byRisk[entry.risk] ?? 0) + 1;
      stats.byAgent[entry.agent] = (stats.byAgent[entry.agent] ?? 0) + 1;
    }

    return stats;
  }

  public exportJsonl(): string {
    if (!fs.existsSync(this.filePath)) return '';
    return fs.readFileSync(this.filePath, 'utf8');
  }

  public clear(): void {
    this.ensureDir();
    fs.writeFileSync(this.filePath, '', 'utf8');
    this.entries = [];
  }
}
