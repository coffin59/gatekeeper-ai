import { useCallback, useEffect, useState } from 'react';
import { Menu, Play } from 'lucide-react';
import { AuditFeedView } from './components/AuditFeedView';
import { CliSetupView } from './components/CliSetupView';
import { PolicyEditorView } from './components/PolicyEditorView';
import { RedactorPlaygroundView } from './components/RedactorPlaygroundView';
import { Sidebar, type NavTab } from './components/Sidebar';
import { TestCommandModal } from './components/TestCommandModal';
import { DEFAULT_POLICY_CONFIG, serializePolicy } from './policy';
import type { AgentClient, AuditLogEntry, AuditStats, PolicyConfig, PolicyRule } from './types';

const EMPTY_STATS: AuditStats = {
  total: 0,
  allowed: 0,
  asked: 0,
  denied: 0,
  secretsRedacted: 0,
  byRisk: { Low: 0, Medium: 0, High: 0, Critical: 0 },
  byAgent: {},
};

const PAGE_TITLES: Record<NavTab, { title: string; description: string }> = {
  feed: {
    title: 'Audit Feed',
    description: 'Real-time stream of intercepted shell commands, policy decisions, and scrubbed secret outputs.',
  },
  policy: {
    title: 'Policy Rules',
    description: 'Configure YAML/JSON allow, ask, and deny firewall rules with live regex testing.',
  },
  redactor: {
    title: 'Secret Redactor',
    description: 'Test API keys, JWTs, bearer tokens, private keys, and .env output redaction directly in the browser.',
  },
  cli: {
    title: 'CLI & Setup',
    description: 'Connect Claude Code, Codex, Gemini CLI, or Cursor to your local agent-gate firewall.',
  },
};

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('feed');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [testModalOpen, setTestModalOpen] = useState(false);

  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [stats, setStats] = useState<AuditStats>(EMPTY_STATS);
  const [policy, setPolicy] = useState<PolicyConfig>(DEFAULT_POLICY_CONFIG);
  const [yamlText, setYamlText] = useState(() => serializePolicy(DEFAULT_POLICY_CONFIG, 'yaml'));
  const [jsonText, setJsonText] = useState(() => serializePolicy(DEFAULT_POLICY_CONFIG, 'json'));
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [streamConnected, setStreamConnected] = useState(false);

  const loadInitialData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [logsRes, policyRes] = await Promise.all([
        fetch('/api/logs'),
        fetch('/api/policy'),
      ]);
      if (!logsRes.ok || !policyRes.ok) {
        throw new Error('Failed to load initial audit logs or policy configuration.');
      }
      const logsData = (await logsRes.json()) as { logs: AuditLogEntry[]; stats: AuditStats };
      const policyData = (await policyRes.json()) as {
        policy: PolicyConfig;
        yaml: string;
        json: string;
      };
      setLogs(logsData.logs);
      setStats(logsData.stats);
      setPolicy(policyData.policy);
      setYamlText(policyData.yaml);
      setJsonText(policyData.json);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach local agent-gate server.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadInitialData();
  }, [loadInitialData]);

  useEffect(() => {
    const es = new EventSource('/api/stream');

    es.addEventListener('ready', (event) => {
      setStreamConnected(true);
      try {
        const payload = JSON.parse((event as MessageEvent).data) as { stats?: AuditStats };
        if (payload.stats) setStats(payload.stats);
      } catch {
        // Ignore malformed frame
      }
    });

    es.addEventListener('log', (event) => {
      try {
        const payload = JSON.parse((event as MessageEvent).data) as {
          entry: AuditLogEntry;
          stats: AuditStats;
        };
        setLogs((prev) => {
          if (prev.some((e) => e.id === payload.entry.id)) return prev;
          return [payload.entry, ...prev].slice(0, 500);
        });
        setStats(payload.stats);
      } catch {
        // Ignore malformed frame
      }
    });

    es.onerror = () => {
      setStreamConnected(false);
    };

    return () => {
      es.close();
    };
  }, []);

  const syncPolicyResponse = (data: { policy: PolicyConfig; yaml: string; json: string }) => {
    setPolicy(data.policy);
    setYamlText(data.yaml);
    setJsonText(data.json);
  };

  const handleEvaluate = async (payload: {
    command: string;
    agent: AgentClient;
    workingDir: string;
    outputSnippet: string;
  }) => {
    const res = await fetch('/api/evaluate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, persist: true }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error ?? 'Evaluation failed.');
    }
    if (data.entry) {
      setLogs((prev) => {
        if (prev.some((e) => e.id === data.entry.id)) return prev;
        return [data.entry, ...prev].slice(0, 500);
      });
    }
    if (data.stats) setStats(data.stats);
    setActiveTab('feed');
  };

  const handleClearLogs = async (reseed: boolean) => {
    const res = await fetch(`/api/logs${reseed ? '?seed=1' : ''}`, { method: 'DELETE' });
    if (!res.ok) {
      setError('Failed to update audit log.');
      return;
    }
    const data = (await res.json()) as { logs: AuditLogEntry[]; stats: AuditStats };
    setLogs(data.logs);
    setStats(data.stats);
  };

  const handleSaveRule = async (rule: PolicyRule) => {
    const res = await fetch('/api/policy/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error ?? 'Failed to save rule.');
    syncPolicyResponse(data);
  };

  const handleToggleRule = async (ruleId: string, enabled: boolean) => {
    const res = await fetch(`/api/policy/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? 'Failed to toggle rule.');
      return;
    }
    syncPolicyResponse(data);
  };

  const handleDeleteRule = async (ruleId: string) => {
    const res = await fetch(`/api/policy/rules/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? 'Failed to delete rule.');
      return;
    }
    syncPolicyResponse(data);
  };

  const handleSaveRawPolicy = async (format: 'yaml' | 'json', raw: string) => {
    const res = await fetch('/api/policy', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ format, raw }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error ?? 'Failed to apply policy.');
    syncPolicyResponse(data);
  };

  const handleResetPolicy = async () => {
    const res = await fetch('/api/policy/reset', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
      setError(data.error ?? 'Failed to reset policy.');
      return;
    }
    syncPolicyResponse(data);
  };

  const meta = PAGE_TITLES[activeTab];

  return (
    <div className="min-h-screen flex bg-[#0B0F14] text-[#E6ECF2]">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        totalLogs={stats.total}
        deniedCount={stats.denied}
        ruleCount={policy.rules.length}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary action on right */}
        <header className="sticky top-0 z-30 h-14 flex items-center justify-between gap-4 px-4 sm:px-6 lg:px-8 bg-[#0B0F14]/95 backdrop-blur border-b border-[#1F2937]">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 -ml-1.5 text-[#94A3B8] hover:text-[#F1F5F9] rounded-md"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate whitespace-nowrap">
              <span className="text-[#6E7E91] hidden sm:inline">agent-gate</span>
              <span className="text-[#374151] hidden sm:inline" aria-hidden="true">/</span>
              <span className="font-medium text-[#F1F5F9]">{meta.title}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setTestModalOpen(true)}
            className="inline-flex items-center gap-1.5 h-8 px-3.5 rounded-md text-xs font-semibold text-[#06201D] bg-teal-400 hover:bg-teal-300 transition-colors whitespace-nowrap shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            Test Command
          </button>
        </header>

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-[1440px] w-full mx-auto space-y-6">
          <div>
            <h1 className="font-display text-2xl font-semibold tracking-tight text-[#F1F5F9]">
              {meta.title}
            </h1>
            <p className="mt-1 text-sm text-[#94A3B8]">{meta.description}</p>
          </div>

          {error && (
            <div
              role="alert"
              className="px-4 py-3 rounded-md border border-red-800/70 bg-red-950/40 text-xs text-red-300 flex items-center justify-between gap-4"
            >
              <span>{error}</span>
              <button
                type="button"
                onClick={loadInitialData}
                className="underline hover:text-red-200 whitespace-nowrap"
              >
                Retry
              </button>
            </div>
          )}

          {activeTab === 'feed' && (
            <AuditFeedView
              logs={logs}
              stats={stats}
              streamConnected={streamConnected}
              loading={loading}
              onClearLogs={handleClearLogs}
              onOpenSimulator={() => setTestModalOpen(true)}
            />
          )}

          {activeTab === 'policy' && (
            <PolicyEditorView
              policy={policy}
              yamlText={yamlText}
              jsonText={jsonText}
              onSaveRule={handleSaveRule}
              onToggleRule={handleToggleRule}
              onDeleteRule={handleDeleteRule}
              onSaveRawPolicy={handleSaveRawPolicy}
              onResetPolicy={handleResetPolicy}
            />
          )}

          {activeTab === 'redactor' && <RedactorPlaygroundView />}

          {activeTab === 'cli' && <CliSetupView />}
        </main>
      </div>

      <TestCommandModal
        open={testModalOpen}
        policy={policy}
        onClose={() => setTestModalOpen(false)}
        onEvaluated={handleEvaluate}
      />
    </div>
  );
}
