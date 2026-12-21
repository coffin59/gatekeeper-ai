import type { AgentClient, PolicyAction, RiskLevel } from '../types';

export const RISK_TEXT_CLASS: Record<RiskLevel, string> = {
  Critical: 'text-red-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-emerald-400',
};

export const RISK_BAR_CLASS: Record<RiskLevel, string> = {
  Critical: 'bg-red-500',
  High: 'bg-orange-500',
  Medium: 'bg-amber-500',
  Low: 'bg-emerald-500',
};

export const ACTION_LABEL: Record<PolicyAction, string> = {
  deny: 'Blocked',
  ask: 'Ask',
  allow: 'Allowed',
};

export const ACTION_TEXT_CLASS: Record<PolicyAction, string> = {
  deny: 'text-red-400',
  ask: 'text-amber-400',
  allow: 'text-emerald-400',
};

export const AGENT_LABEL: Record<AgentClient | string, string> = {
  'claude-code': 'Claude Code',
  codex: 'Codex',
  'gemini-cli': 'Gemini CLI',
  cursor: 'Cursor',
  'cli-proxy': 'CLI Proxy',
  custom: 'Custom',
};

export function formatRelativeTime(iso: string): string {
  const diffMs = Date.now() - new Date(iso).getTime();
  if (Number.isNaN(diffMs) || diffMs < 0) return 'just now';
  const sec = Math.floor(diffMs / 1000);
  if (sec < 10) return 'just now';
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function formatExactTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString(undefined, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

export interface TextSegment {
  text: string;
  highlighted: boolean;
}

/**
 * Safely splits text into highlighted and plain segments for React rendering
 * (never uses dangerouslySetInnerHTML).
 */
export function splitRedactedSegments(text: string): TextSegment[] {
  const re = /\[REDACTED:[A-Z0-9_]+\]/g;
  const parts: TextSegment[] = [];
  let cursor = 0;
  let match: RegExpExecArray | null;

  while ((match = re.exec(text)) !== null) {
    if (match.index > cursor) {
      parts.push({ text: text.slice(cursor, match.index), highlighted: false });
    }
    parts.push({ text: match[0], highlighted: true });
    cursor = match.index + match[0].length;
  }
  if (cursor < text.length) {
    parts.push({ text: text.slice(cursor), highlighted: false });
  }
  return parts;
}

export function splitMatchSegments(
  input: string,
  index: number | null,
  matchText: string | null
): TextSegment[] {
  if (index === null || !matchText) {
    return [{ text: input, highlighted: false }];
  }
  const end = index + matchText.length;
  const segments: TextSegment[] = [];
  if (index > 0) segments.push({ text: input.slice(0, index), highlighted: false });
  segments.push({ text: input.slice(index, end), highlighted: true });
  if (end < input.length) segments.push({ text: input.slice(end), highlighted: false });
  return segments;
}
