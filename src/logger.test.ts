import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { AuditLogger, resolveConfinedPath } from './logger';

test('resolveConfinedPath blocks directory traversal attempts', () => {
  const base = path.join(os.tmpdir(), 'agent-gate-test-base');
  assert.equal(
    resolveConfinedPath(base, 'audit.jsonl'),
    path.join(path.resolve(base), 'audit.jsonl')
  );
  assert.throws(() => resolveConfinedPath(base, '../outside.jsonl'));
  assert.throws(() => resolveConfinedPath(base, '/etc/passwd'));
});

test('AuditLogger persists entries to JSONL, filters, computes stats, and notifies subscribers', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agent-gate-log-'));
  try {
    const logger = new AuditLogger(tmpDir, 'audit.jsonl');
    const seen: string[] = [];
    const unsubscribe = logger.subscribe((entry) => seen.push(entry.id));

    logger.append({
      sessionId: 's1',
      agent: 'claude-code',
      command: 'rm -rf /',
      action: 'deny',
      risk: 'Critical',
      ruleId: 'deny-rm-root',
      ruleName: 'Block destructive root delete',
      category: 'Destructive FS',
      reason: 'Blocked',
      redactedCount: 0,
      redactedTypes: [],
      redactedSnippet: 'Blocked',
      workingDir: '/tmp',
      durationMs: 0.2,
    });

    logger.append({
      sessionId: 's1',
      agent: 'gemini-cli',
      command: 'git status',
      action: 'allow',
      risk: 'Low',
      ruleId: 'allow-safe-git',
      ruleName: 'Allow read-only git',
      category: 'Git Safety',
      reason: 'Safe',
      redactedCount: 2,
      redactedTypes: ['OPENAI_KEY', 'JWT'],
      redactedSnippet: '[REDACTED:OPENAI_KEY]',
      workingDir: '/tmp',
      durationMs: 0.1,
    });

    unsubscribe();
    assert.equal(seen.length, 2);

    const stats = logger.getStats();
    assert.equal(stats.total, 2);
    assert.equal(stats.denied, 1);
    assert.equal(stats.allowed, 1);
    assert.equal(stats.secretsRedacted, 2);
    assert.equal(stats.byRisk.Critical, 1);

    const critical = logger.query({ risk: 'Critical' });
    assert.equal(critical.length, 1);
    assert.equal(critical[0].agent, 'claude-code');

    // Reload from disk to confirm persistence
    const reloaded = new AuditLogger(tmpDir, 'audit.jsonl');
    assert.equal(reloaded.getCount(), 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
