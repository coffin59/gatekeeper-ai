import { useMemo, useState } from 'react';
import { Check, Copy, Trash2 } from 'lucide-react';
import { DEFAULT_REDACTION_PATTERNS, redactSecrets } from '../redactor';
import { PLAYGROUND_PRESETS } from '../seed';
import type { SecretType } from '../types';
import { splitRedactedSegments } from './uiHelpers';

export function RedactorPlaygroundView() {
  const [inputText, setInputText] = useState<string>(() => PLAYGROUND_PRESETS[0].buildSample());
  const [enabledTypes, setEnabledTypes] = useState<SecretType[]>(() =>
    DEFAULT_REDACTION_PATTERNS.map((p) => p.type)
  );
  const [copied, setCopied] = useState(false);

  const result = useMemo(
    () => redactSecrets(inputText, { enabledTypes }),
    [inputText, enabledTypes]
  );

  const toggleType = (type: SecretType) => {
    setEnabledTypes((prev) =>
      prev.includes(type) ? prev.filter((t) => t !== type) : [...prev, type]
    );
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(result.redacted);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be blocked in sandboxed frames
    }
  };

  return (
    <div className="space-y-5">
      {/* Preset Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-[#6E7E91] mr-1">Samples:</span>
          {PLAYGROUND_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => setInputText(preset.buildSample())}
              title={preset.description}
              className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#111720] text-[#CBD5E1] border border-[#222C3A] hover:bg-[#161E29] hover:text-[#F1F5F9] transition-colors whitespace-nowrap"
            >
              {preset.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => setInputText('')}
          className="inline-flex items-center gap-1.5 h-8 px-3 rounded-md text-xs font-medium text-[#94A3B8] bg-[#111720] border border-[#222C3A] hover:text-[#F1F5F9] self-start whitespace-nowrap"
        >
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          Clear Input
        </button>
      </div>

      {/* Side-by-side playground */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-stretch">
        <div className="flex flex-col rounded-lg border border-[#222C3A] bg-[#111720] overflow-hidden">
          <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#222C3A] bg-[#0E131B] text-xs">
            <span className="font-medium text-[#E6ECF2]">Raw Command Output / Input</span>
            <span className="font-mono tabular-nums text-[#6E7E91]">
              {inputText.length} chars
            </span>
          </div>
          <textarea
            aria-label="Raw text to scan for secrets"
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            spellCheck={false}
            placeholder="Paste stdout, stderr, stack traces, or .env content here..."
            className="flex-1 min-h-[260px] p-4 bg-[#0B0F14] font-mono text-xs leading-relaxed text-[#E6ECF2] placeholder:text-[#4B5A6E] focus:outline-none resize-none"
          />
        </div>

        <div className="flex flex-col rounded-lg border border-[#222C3A] bg-[#111720] overflow-hidden">
          <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#222C3A] bg-[#0E131B] text-xs">
            <span className="font-medium text-[#E6ECF2]">Redacted Agent Stream</span>
            <div className="flex items-center gap-3">
              <span className="font-mono tabular-nums text-teal-400">
                {result.redactedCount} redacted
              </span>
              <button
                type="button"
                onClick={handleCopy}
                disabled={!result.redacted}
                className="inline-flex items-center gap-1 text-[#94A3B8] hover:text-[#F1F5F9] disabled:opacity-40 whitespace-nowrap"
              >
                {copied ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    Copy
                  </>
                )}
              </button>
            </div>
          </div>
          <pre className="flex-1 min-h-[260px] p-4 bg-[#0B0F14] font-mono text-xs leading-relaxed text-[#CBD5E1] whitespace-pre-wrap break-all overflow-y-auto">
            {result.redacted ? (
              splitRedactedSegments(result.redacted).map((seg, i) =>
                seg.highlighted ? (
                  <span
                    key={i}
                    className="text-teal-300 font-semibold bg-teal-500/15 rounded-xs"
                  >
                    {seg.text}
                  </span>
                ) : (
                  <span key={i}>{seg.text}</span>
                )
              )
            ) : (
              <span className="text-[#4B5A6E]">
                Redacted output will appear here in real time.
              </span>
            )}
          </pre>
        </div>
      </div>

      {/* Active Detectors Grid */}
      <section aria-label="Secret detectors" className="rounded-lg border border-[#222C3A] bg-[#111720] p-4 space-y-3">
        <div className="flex items-center justify-between text-xs">
          <h2 className="font-medium text-[#E6ECF2]">Active Detectors</h2>
          <span className="text-[#6E7E91] tabular-nums">
            {enabledTypes.length} of {DEFAULT_REDACTION_PATTERNS.length} enabled
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-x-4 gap-y-2.5 text-xs">
          {DEFAULT_REDACTION_PATTERNS.map((def) => {
            const active = enabledTypes.includes(def.type);
            return (
              <label
                key={def.type}
                className="flex items-center gap-2 cursor-pointer select-none text-[#CBD5E1] hover:text-[#F1F5F9]"
              >
                <input
                  type="checkbox"
                  checked={active}
                  onChange={() => toggleType(def.type)}
                  className="h-3.5 w-3.5 accent-teal-400 shrink-0"
                />
                <span className="truncate">{def.label}</span>
              </label>
            );
          })}
        </div>
      </section>

      {/* Detections Summary Table */}
      <section aria-label="Detection report" className="rounded-lg border border-[#222C3A] bg-[#111720] overflow-hidden">
        <div className="px-4 py-3 border-b border-[#222C3A] bg-[#0E131B] flex items-center justify-between">
          <h2 className="text-xs font-medium text-[#E6ECF2]">Detected Secrets</h2>
          <span className="text-xs text-[#6E7E91] tabular-nums">
            {result.matches.length} match{result.matches.length === 1 ? '' : 'es'}
          </span>
        </div>
        {result.matches.length === 0 ? (
          <div className="py-10 px-4 text-center text-xs text-[#6E7E91]">
            No secrets detected in the current input with the enabled rules.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#1F2937] text-[#6E7E91]">
                  <th className="py-2.5 pl-4 pr-3">Detector Type</th>
                  <th className="py-2.5 px-3">Replacement Token</th>
                  <th className="py-2.5 px-3">Masked Preview</th>
                  <th className="py-2.5 pl-3 pr-4 text-right">Offset</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A222E]">
                {result.matches.map((m, idx) => (
                  <tr key={`${m.type}-${m.start}-${idx}`}>
                    <td className="py-2.5 pl-4 pr-3 text-[#F1F5F9] font-medium whitespace-nowrap">
                      {m.type}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-teal-400 whitespace-nowrap">
                      {m.placeholder}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#94A3B8] whitespace-nowrap">
                      {m.preview}
                    </td>
                    <td className="py-2.5 pl-3 pr-4 text-right font-mono tabular-nums text-[#6E7E91] whitespace-nowrap">
                      {m.start}–{m.end}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
