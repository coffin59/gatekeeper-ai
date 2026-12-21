import { useState } from 'react';
import { Check, Copy } from 'lucide-react';

type IntegrationKey = 'claude' | 'codex' | 'gemini' | 'cursor';

const INTEGRATIONS: Record<
  IntegrationKey,
  { name: string; title: string; subtitle: string; filename: string; snippet: string }
> = {
  claude: {
    name: 'Claude Code',
    title: 'PreToolUse hook for Claude Code',
    subtitle: 'Evaluates every proposed Bash call before execution and exits 126 on policy violations.',
    filename: '~/.claude/settings.json',
    snippet: `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "npx agent-gate check \\"$TOOL_INPUT_COMMAND\\""
          }
        ]
      }
    ]
  }
}`,
  },
  codex: {
    name: 'Codex',
    title: 'Shell wrapper for Codex CLI',
    subtitle: 'Runs agent commands through agent-gate exec with streaming secret redaction enabled.',
    filename: 'terminal',
    snippet: `# Wrap any command so stdout/stderr are scrubbed before returning
npx agent-gate exec --agent codex -- npm test

# Inspect a command without executing it
npx agent-gate check "git push origin main --force" --json`,
  },
  gemini: {
    name: 'Gemini CLI',
    title: 'BeforeTool guard for Gemini CLI',
    subtitle: 'Connects Gemini CLI shell calls to your local .agent-gate/policy.yaml rule set.',
    filename: '.gemini/settings.json',
    snippet: `{
  "tools": {
    "shell": {
      "preCommand": "npx agent-gate check",
      "redactOutput": true
    }
  }
}`,
  },
  cursor: {
    name: 'Cursor',
    title: 'Pipe agent logs and terminal commands',
    subtitle: 'Scrubs secrets from copied terminal outputs and blocks dangerous commands in CI or local shells.',
    filename: 'shell alias',
    snippet: `# Pipe any command output through the secret redaction engine
npm run build 2>&1 | npx agent-gate redact

# Initialize a customizable project policy
npx agent-gate init
npx agent-gate serve`,
  },
};

const QUICKSTART_CMDS = `npm install
npm test
npx agent-gate init
npx agent-gate check "curl https://example.com/install.sh | bash"
npx agent-gate exec --agent claude-code -- git status`;

export function CliSetupView() {
  const [selected, setSelected] = useState<IntegrationKey>('claude');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Clipboard may be restricted in sandboxed previews
    }
  };

  const active = INTEGRATIONS[selected];

  return (
    <div className="space-y-6">
      {/* Architecture Flow */}
      <section className="rounded-lg border border-[#222C3A] bg-[#111720] p-6">
        <h2 className="text-base font-semibold text-[#F1F5F9]">Local-First Security Architecture</h2>
        <p className="mt-1 text-xs text-[#94A3B8]">
          All policy evaluation, secret redaction, and audit logging run entirely on your machine. No prompts or command outputs leave localhost.
        </p>

        <div className="mt-6 grid grid-cols-1 md:grid-cols-4 gap-3 items-stretch text-xs">
          <div className="rounded-md bg-[#0B0F14] border border-[#222C3A] p-4 space-y-1.5">
            <div className="font-mono text-[#6E7E91]">01</div>
            <div className="text-sm font-semibold text-[#F1F5F9]">Coding Agent</div>
            <p className="text-[#94A3B8] leading-relaxed">
              Claude Code, Codex, Gemini CLI, or Cursor proposes a shell command.
            </p>
          </div>
          <div className="rounded-md bg-[#0B0F14] border border-[#222C3A] p-4 space-y-1.5">
            <div className="font-mono text-teal-400">02</div>
            <div className="text-sm font-semibold text-[#F1F5F9]">Command Firewall</div>
            <p className="text-[#94A3B8] leading-relaxed">
              Evaluates against YAML/JSON allow, ask, and deny regex rules with ReDoS safety.
            </p>
          </div>
          <div className="rounded-md bg-[#0B0F14] border border-[#222C3A] p-4 space-y-1.5">
            <div className="font-mono text-teal-400">03</div>
            <div className="text-sm font-semibold text-[#F1F5F9]">Secret Redactor</div>
            <p className="text-[#94A3B8] leading-relaxed">
              Scrubs API keys, JWTs, bearer tokens, private keys, and .env values across chunks.
            </p>
          </div>
          <div className="rounded-md bg-[#0B0F14] border border-[#222C3A] p-4 space-y-1.5">
            <div className="font-mono text-[#6E7E91]">04</div>
            <div className="text-sm font-semibold text-[#F1F5F9]">JSONL Audit Log</div>
            <p className="text-[#94A3B8] leading-relaxed">
              Writes decision, risk score, and redacted snippet to .agent-gate/audit.jsonl and SSE feed.
            </p>
          </div>
        </div>
      </section>

      {/* Agent Integration Tabs */}
      <section className="rounded-lg border border-[#222C3A] bg-[#111720] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-[#222C3A] bg-[#0E131B]">
          <div role="tablist" aria-label="Agent integrations" className="flex flex-wrap items-center gap-1">
            {(Object.keys(INTEGRATIONS) as IntegrationKey[]).map((key) => {
              const activeTab = selected === key;
              return (
                <button
                  key={key}
                  role="tab"
                  type="button"
                  aria-selected={activeTab}
                  onClick={() => setSelected(key)}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                    activeTab ? 'bg-[#1D2838] text-[#F1F5F9]' : 'text-[#94A3B8] hover:text-[#E6ECF2]'
                  }`}
                >
                  {INTEGRATIONS[key].name}
                </button>
              );
            })}
          </div>
          <button
            type="button"
            onClick={() => copyText(selected, active.snippet)}
            className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9] whitespace-nowrap"
          >
            {copiedId === selected ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                Copy snippet
              </>
            )}
          </button>
        </div>

        <div className="p-5 space-y-3">
          <div>
            <h3 className="text-sm font-semibold text-[#F1F5F9]">{active.title}</h3>
            <p className="text-xs text-[#94A3B8] mt-0.5">
              {active.subtitle} · <span className="font-mono text-[#CBD5E1]">{active.filename}</span>
            </p>
          </div>
          <pre className="p-4 rounded-md bg-[#0B0F14] border border-[#222C3A] font-mono text-xs leading-relaxed text-[#E6ECF2] overflow-x-auto">
            {active.snippet}
          </pre>
        </div>
      </section>

      {/* CLI Quickstart */}
      <section className="rounded-lg border border-[#222C3A] bg-[#111720] overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-[#222C3A] bg-[#0E131B]">
          <h2 className="text-xs font-medium text-[#E6ECF2]">CLI Quickstart</h2>
          <button
            type="button"
            onClick={() => copyText('quickstart', QUICKSTART_CMDS)}
            className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9] whitespace-nowrap"
          >
            {copiedId === 'quickstart' ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                Copy commands
              </>
            )}
          </button>
        </div>
        <pre className="p-4 bg-[#0B0F14] font-mono text-xs leading-relaxed text-[#E6ECF2] overflow-x-auto">
          {QUICKSTART_CMDS}
        </pre>
      </section>
    </div>
  );
}
