import { useMemo, useState } from 'react';
import { Download, RotateCcw, Search, Trash2, X } from 'lucide-react';
import type { AuditLogEntry, AuditStats, PolicyAction, RiskLevel } from '../types';
import {
  ACTION_LABEL,
  ACTION_TEXT_CLASS,
  AGENT_LABEL,
  RISK_BAR_CLASS,
  RISK_TEXT_CLASS,
  formatExactTime,
  formatRelativeTime,
  splitRedactedSegments,
} from './uiHelpers';

interface AuditFeedViewProps {
  logs: AuditLogEntry[];
  stats: AuditStats;
  streamConnected: boolean;
  loading: boolean;
  onClearLogs: (reseed: boolean) => Promise<void>;
  onOpenSimulator: () => void;
}

const RISK_OPTIONS: (RiskLevel | 'all')[] = ['all', 'Critical', 'High', 'Medium', 'Low'];

export function AuditFeedView({
  logs,
  stats,
  streamConnected,
  loading,
  onClearLogs,
  onOpenSimulator,
}: AuditFeedViewProps) {
  const [riskFilter, setRiskFilter] = useState<RiskLevel | 'all'>('all');
  const [actionFilter, setActionFilter] = useState<PolicyAction | 'all'>('all');
  const [agentFilter, setAgentFilter] = useState<string>('all');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const filteredLogs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((entry) => {
      if (riskFilter !== 'all' && entry.risk !== riskFilter) return false;
      if (actionFilter !== 'all' && entry.action !== actionFilter) return false;
      if (agentFilter !== 'all' && entry.agent !== agentFilter) return false;
      if (q) {
        const hay = `${entry.command} ${entry.ruleName ?? ''} ${entry.category} ${entry.agent} ${entry.redactedSnippet}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [logs, riskFilter, actionFilter, agentFilter, search]);

  const selectedEntry = useMemo(
    () => logs.find((entry) => entry.id === selectedId) ?? null,
    [logs, selectedId]
  );

  const riskDenominator = Math.max(stats.total, 1);

  return (
    <div className="space-y-6">
      {/* KPI Metric Strip — flat single-elevation hairline grid */}
      <section aria-label="Security summary" className="grid grid-cols-2 lg:grid-cols-4 border border-[#222C3A] rounded-lg bg-[#111720] divide-y lg:divide-y-0 lg:divide-x divide-[#222C3A]">
        <div className="px-5 py-4">
          <div className="text-xs text-[#94A3B8]">Total Evaluated</div>
          <div className="mt-1 font-display text-2xl font-semibold tabular-nums text-[#F1F5F9]">
            {stats.total}
          </div>
          <div className="mt-1 text-xs text-[#6E7E91] tabular-nums">
            {stats.allowed} allowed
          </div>
        </div>
        <div className="px-5 py-4 border-l border-[#222C3A] lg:border-l-0">
          <div className="text-xs text-[#94A3B8]">Commands Blocked</div>
          <div className="mt-1 font-display text-2xl font-semibold tabular-nums text-red-400">
            {stats.denied}
          </div>
          <div className="mt-1 text-xs text-[#6E7E91] tabular-nums">
            {stats.total ? Math.round((stats.denied / stats.total) * 100) : 0}% of total calls
          </div>
        </div>
        <div className="px-5 py-4">
          <div className="text-xs text-[#94A3B8]">Approval Required</div>
          <div className="mt-1 font-display text-2xl font-semibold tabular-nums text-amber-400">
            {stats.asked}
          </div>
          <div className="mt-1 text-xs text-[#6E7E91]">
            Held for confirmation
          </div>
        </div>
        <div className="px-5 py-4 border-l border-[#222C3A] lg:border-l-0">
          <div className="text-xs text-[#94A3B8]">Secrets Redacted</div>
          <div className="mt-1 font-display text-2xl font-semibold tabular-nums text-teal-400">
            {stats.secretsRedacted}
          </div>
          <div className="mt-1 text-xs text-[#6E7E91]">
            Before context
          </div>
        </div>
      </section>

      {/* Risk distribution hairline bar (interactive filter) */}
      <section aria-label="Risk distribution" className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <span className="text-[#94A3B8] font-medium">Risk Distribution</span>
          <div className="flex flex-wrap items-center gap-4 text-[#94A3B8]">
            {(['Critical', 'High', 'Medium', 'Low'] as RiskLevel[]).map((level) => {
              const count = stats.byRisk[level] ?? 0;
              const active = riskFilter === level;
              return (
                <button
                  key={level}
                  type="button"
                  onClick={() => setRiskFilter(active ? 'all' : level)}
                  className={`inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                    active ? 'text-[#F1F5F9] font-semibold' : 'hover:text-[#E6ECF2]'
                  }`}
                >
                  <span className={`h-2 w-2 rounded-xs ${RISK_BAR_CLASS[level]}`} aria-hidden="true" />
                  <span>{level}</span>
                  <span className="font-mono tabular-nums text-[#6E7E91]">{count}</span>
                </button>
              );
            })}
          </div>
        </div>
        <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-[#161E29]">
          {(['Critical', 'High', 'Medium', 'Low'] as RiskLevel[]).map((level) => {
            const pct = ((stats.byRisk[level] ?? 0) / riskDenominator) * 100;
            if (pct <= 0) return null;
            return (
              <div
                key={level}
                style={{ width: `${pct}%` }}
                className={`${RISK_BAR_CLASS[level]} transition-all duration-200`}
              />
            );
          })}
        </div>
      </section>

      {/* Filter Toolbar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[220px] sm:flex-none sm:w-64">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#6E7E91]"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search audit logs"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search commands or rules..."
              className="w-full h-9 pl-8 pr-3 rounded-md bg-[#111720] border border-[#222C3A] text-xs text-[#E6ECF2] placeholder:text-[#6E7E91] focus:outline-none focus:border-teal-500"
            />
          </div>

          <div
            role="group"
            aria-label="Filter by risk level"
            className="inline-flex items-center p-0.5 rounded-md bg-[#111720] border border-[#222C3A] overflow-x-auto max-w-full"
          >
            {RISK_OPTIONS.map((opt) => {
              const active = riskFilter === opt;
              return (
                <button
                  key={opt}
                  type="button"
                  onClick={() => setRiskFilter(opt)}
                  className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-[#1D2838] text-[#F1F5F9]'
                      : 'text-[#94A3B8] hover:text-[#E6ECF2]'
                  }`}
                >
                  {opt === 'all' ? 'All Risk' : opt}
                </button>
              );
            })}
          </div>

          <select
            aria-label="Filter by decision"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value as PolicyAction | 'all')}
            className="h-9 pl-3 pr-7 rounded-md bg-[#111720] border border-[#222C3A] text-xs text-[#E6ECF2] focus:outline-none focus:border-teal-500"
          >
            <option value="all">All Decisions</option>
            <option value="deny">Blocked</option>
            <option value="ask">Ask</option>
            <option value="allow">Allowed</option>
          </select>

          <select
            aria-label="Filter by agent"
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
            className="h-9 pl-3 pr-7 rounded-md bg-[#111720] border border-[#222C3A] text-xs text-[#E6ECF2] focus:outline-none focus:border-teal-500"
          >
            <option value="all">All Agents</option>
            <option value="claude-code">Claude Code</option>
            <option value="codex">Codex</option>
            <option value="gemini-cli">Gemini CLI</option>
            <option value="cursor">Cursor</option>
            <option value="cli-proxy">CLI Proxy</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] mr-1 whitespace-nowrap">
            <span
              className={`h-1.5 w-1.5 rounded-full ${streamConnected ? 'bg-emerald-400' : 'bg-amber-400'}`}
              aria-hidden="true"
            />
            {streamConnected ? 'Stream live' : 'Reconnecting'}
          </span>

          <a
            href="/api/logs/export"
            download="agent-gate-audit.jsonl"
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium text-[#CBD5E1] bg-[#111720] border border-[#222C3A] hover:bg-[#161E29] transition-colors whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export JSONL
          </a>

          {confirmClear ? (
            <div className="inline-flex items-center gap-1.5">
              <button
                type="button"
                onClick={async () => {
                  await onClearLogs(false);
                  setSelectedId(null);
                  setConfirmClear(false);
                }}
                className="h-8 px-2.5 rounded-md text-xs font-medium text-red-300 bg-red-950/60 border border-red-800/70 hover:bg-red-900/60 whitespace-nowrap"
              >
                Confirm clear
              </button>
              <button
                type="button"
                onClick={() => setConfirmClear(false)}
                className="h-8 px-2.5 rounded-md text-xs font-medium text-[#94A3B8] hover:text-[#E6ECF2] whitespace-nowrap"
              >
                Cancel
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              className="inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium text-[#94A3B8] bg-[#111720] border border-[#222C3A] hover:text-red-300 hover:bg-[#161E29] transition-colors whitespace-nowrap"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              Clear
            </button>
          )}
        </div>
      </div>

      {/* Audit Log Table (desktop) + compact list (mobile) */}
      <div className="rounded-lg border border-[#222C3A] bg-[#111720] overflow-hidden">
        {!loading && filteredLogs.length > 0 && (
          <div className="sm:hidden divide-y divide-[#1A222E]">
            {filteredLogs.map((entry) => (
              <button
                key={entry.id}
                type="button"
                onClick={() => setSelectedId(entry.id === selectedId ? null : entry.id)}
                className="w-full text-left px-4 py-3 space-y-1.5 hover:bg-[#151C27] transition-colors"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className={`font-semibold ${ACTION_TEXT_CLASS[entry.action]}`}>
                      {ACTION_LABEL[entry.action]}
                    </span>
                    <span className="text-[#4B5A6E]" aria-hidden="true">·</span>
                    <span className={RISK_TEXT_CLASS[entry.risk]}>{entry.risk}</span>
                    <span className="text-[#4B5A6E]" aria-hidden="true">·</span>
                    <span className="text-[#94A3B8] truncate">{AGENT_LABEL[entry.agent] ?? entry.agent}</span>
                  </div>
                  <span className="font-mono tabular-nums text-[#6E7E91] shrink-0">
                    {formatRelativeTime(entry.timestamp)}
                  </span>
                </div>
                <div className="font-mono text-xs text-[#F1F5F9] truncate">{entry.command}</div>
              </button>
            ))}
          </div>
        )}
        <div className={`${!loading && filteredLogs.length > 0 ? 'hidden sm:block' : ''} overflow-x-auto`}>
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#222C3A] text-xs font-medium text-[#6E7E91] bg-[#0E131B]">
                <th className="py-2.5 pl-4 pr-3 whitespace-nowrap">Time</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Decision</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Risk</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Agent</th>
                <th className="py-2.5 px-3 min-w-[260px]">Command</th>
                <th className="py-2.5 px-3 whitespace-nowrap hidden md:table-cell">Policy Rule</th>
                <th className="py-2.5 pl-3 pr-4 text-right whitespace-nowrap">Redacted</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1A222E] text-xs">
              {loading ? (
                Array.from({ length: 6 }).map((_, idx) => (
                  <tr key={idx}>
                    <td colSpan={7} className="py-3.5 px-4">
                      <div className="h-4 w-full rounded bg-[#161E29] animate-pulse" />
                    </td>
                  </tr>
                ))
              ) : filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-14 px-4 text-center">
                    <p className="text-sm font-medium text-[#CBD5E1]">
                      {logs.length === 0
                        ? 'No intercepted agent calls recorded yet'
                        : 'No audit events match your current filters'}
                    </p>
                    <p className="mt-1 text-xs text-[#6E7E91]">
                      {logs.length === 0
                        ? 'Simulate a command call or restore the sample session log to explore the dashboard.'
                        : 'Clear your search query or reset risk and decision filters.'}
                    </p>
                    <div className="mt-4 flex items-center justify-center gap-2">
                      {logs.length === 0 ? (
                        <>
                          <button
                            type="button"
                            onClick={onOpenSimulator}
                            className="px-3.5 py-2 text-xs font-semibold text-[#06201D] bg-teal-400 hover:bg-teal-300 rounded-md transition-colors"
                          >
                            Test Command
                          </button>
                          <button
                            type="button"
                            onClick={() => onClearLogs(true)}
                            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#CBD5E1] border border-[#263242] hover:bg-[#161E29] rounded-md transition-colors"
                          >
                            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                            Restore Demo Log
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setRiskFilter('all');
                            setActionFilter('all');
                            setAgentFilter('all');
                            setSearch('');
                          }}
                          className="px-3.5 py-2 text-xs font-medium text-[#CBD5E1] border border-[#263242] hover:bg-[#161E29] rounded-md transition-colors"
                        >
                          Reset Filters
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                filteredLogs.map((entry) => {
                  const selected = entry.id === selectedId;
                  return (
                    <tr
                      key={entry.id}
                      onClick={() => setSelectedId(selected ? null : entry.id)}
                      className={`cursor-pointer transition-colors ${
                        selected ? 'bg-[#17222F]' : 'hover:bg-[#151C27]'
                      }`}
                    >
                      <td className="py-3 pl-4 pr-3 font-mono tabular-nums text-[#94A3B8] whitespace-nowrap">
                        {formatRelativeTime(entry.timestamp)}
                      </td>
                      <td className={`py-3 px-3 font-semibold whitespace-nowrap ${ACTION_TEXT_CLASS[entry.action]}`}>
                        {ACTION_LABEL[entry.action]}
                      </td>
                      <td className={`py-3 px-3 font-medium whitespace-nowrap ${RISK_TEXT_CLASS[entry.risk]}`}>
                        {entry.risk}
                      </td>
                      <td className="py-3 px-3 text-[#CBD5E1] whitespace-nowrap">
                        {AGENT_LABEL[entry.agent] ?? entry.agent}
                      </td>
                      <td className="py-3 px-3 font-mono text-[#F1F5F9] max-w-[380px] truncate">
                        {entry.command}
                      </td>
                      <td className="py-3 px-3 text-[#94A3B8] whitespace-nowrap hidden md:table-cell">
                        {entry.ruleName ?? 'Default policy'}
                      </td>
                      <td className="py-3 pl-3 pr-4 text-right font-mono tabular-nums whitespace-nowrap">
                        {entry.redactedCount > 0 ? (
                          <span className="text-teal-400 font-medium">{entry.redactedCount}</span>
                        ) : (
                          <span className="text-[#4B5A6E]">0</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        {filteredLogs.length > 0 && (
          <div className="flex items-center justify-between px-4 py-2.5 border-t border-[#1F2937] text-xs text-[#6E7E91]">
            <span className="tabular-nums">
              Showing {filteredLogs.length} of {logs.length} events
            </span>
            <span>Select any row to inspect rule match & redacted output</span>
          </div>
        )}
      </div>

      {/* Inspector Slide-Over Drawer */}
      {selectedEntry && (
        <div className="fixed inset-0 z-40 flex justify-end">
          <button
            type="button"
            aria-label="Close inspector"
            onClick={() => setSelectedId(null)}
            className="fixed inset-0 bg-black/55"
          />
          <aside
            aria-label="Event details"
            className="relative z-10 w-full max-w-md h-full bg-[#111720] border-l border-[#222C3A] overflow-y-auto p-6 space-y-6"
          >
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 text-xs">
                  <span className={`font-semibold ${ACTION_TEXT_CLASS[selectedEntry.action]}`}>
                    {ACTION_LABEL[selectedEntry.action]}
                  </span>
                  <span className="text-[#4B5A6E]" aria-hidden="true">·</span>
                  <span className={RISK_TEXT_CLASS[selectedEntry.risk]}>
                    {selectedEntry.risk} risk
                  </span>
                  <span className="text-[#4B5A6E]" aria-hidden="true">·</span>
                  <span className="font-mono text-[#94A3B8]">
                    {formatExactTime(selectedEntry.timestamp)}
                  </span>
                </div>
                <h2 className="mt-1.5 text-lg font-semibold text-[#F1F5F9]">
                  {selectedEntry.ruleName ?? 'Default policy evaluation'}
                </h2>
              </div>
              <button
                type="button"
                aria-label="Close event details"
                onClick={() => setSelectedId(null)}
                className="p-1.5 text-[#94A3B8] hover:text-[#F1F5F9] rounded-md"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-[#94A3B8]">Intercepted Command</div>
              <pre className="p-3.5 rounded-md bg-[#0B0F14] border border-[#222C3A] font-mono text-xs text-[#F1F5F9] whitespace-pre-wrap break-all">
                {selectedEntry.command}
              </pre>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-medium text-[#94A3B8]">Policy Rationale</div>
              <p className="text-sm text-[#CBD5E1] leading-relaxed">{selectedEntry.reason}</p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-[#94A3B8]">Redacted Stream Snippet</span>
                {selectedEntry.redactedCount > 0 && (
                  <span className="font-mono text-teal-400">
                    {selectedEntry.redactedCount} secret{selectedEntry.redactedCount === 1 ? '' : 's'} masked
                  </span>
                )}
              </div>
              <pre className="p-3.5 rounded-md bg-[#0B0F14] border border-[#222C3A] font-mono text-xs text-[#CBD5E1] whitespace-pre-wrap break-all">
                {splitRedactedSegments(selectedEntry.redactedSnippet).map((seg, idx) =>
                  seg.highlighted ? (
                    <span key={idx} className="text-teal-300 font-semibold">
                      {seg.text}
                    </span>
                  ) : (
                    <span key={idx}>{seg.text}</span>
                  )
                )}
              </pre>
              {selectedEntry.redactedTypes.length > 0 && (
                <div className="text-xs text-[#6E7E91] font-mono">
                  Detectors triggered: {selectedEntry.redactedTypes.join(' · ')}
                </div>
              )}
            </div>

            <dl className="divide-y divide-[#1F2937] border-t border-b border-[#1F2937] text-xs">
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-[#6E7E91]">Event ID</dt>
                <dd className="font-mono text-[#CBD5E1]">{selectedEntry.id}</dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-[#6E7E91]">Agent</dt>
                <dd className="text-[#CBD5E1]">{AGENT_LABEL[selectedEntry.agent] ?? selectedEntry.agent}</dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-[#6E7E91]">Session</dt>
                <dd className="font-mono text-[#CBD5E1]">{selectedEntry.sessionId}</dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-[#6E7E91]">Rule ID</dt>
                <dd className="font-mono text-[#CBD5E1]">{selectedEntry.ruleId ?? '—'}</dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-[#6E7E91]">Category</dt>
                <dd className="text-[#CBD5E1]">{selectedEntry.category}</dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-[#6E7E91]">Working dir</dt>
                <dd className="font-mono text-[#CBD5E1] truncate max-w-[230px]">{selectedEntry.workingDir}</dd>
              </div>
              <div className="py-2.5 flex justify-between gap-4">
                <dt className="text-[#6E7E91]">Eval latency</dt>
                <dd className="font-mono tabular-nums text-[#CBD5E1]">{selectedEntry.durationMs} ms</dd>
              </div>
            </dl>
          </aside>
        </div>
      )}
    </div>
  );
}
