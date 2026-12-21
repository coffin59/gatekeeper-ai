import {
  Activity,
  FileCode2,
  KeyRound,
  ShieldCheck,
  TerminalSquare,
  X,
} from 'lucide-react';

export type NavTab = 'feed' | 'policy' | 'redactor' | 'cli';

interface SidebarProps {
  activeTab: NavTab;
  onSelect: (tab: NavTab) => void;
  totalLogs: number;
  deniedCount: number;
  ruleCount: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: { id: NavTab; label: string; icon: typeof Activity }[] = [
  { id: 'feed', label: 'Audit Feed', icon: Activity },
  { id: 'policy', label: 'Policy Rules', icon: FileCode2 },
  { id: 'redactor', label: 'Secret Redactor', icon: KeyRound },
  { id: 'cli', label: 'CLI & Setup', icon: TerminalSquare },
];

export function Sidebar({
  activeTab,
  onSelect,
  totalLogs,
  deniedCount,
  ruleCount,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const navContent = (
    <div className="flex h-full flex-col bg-[#0E131B] border-r border-[#1F2937]">
      <div className="flex h-14 items-center justify-between px-5 border-b border-[#1F2937]">
        <button
          type="button"
          onClick={() => {
            onSelect('feed');
            onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 rounded"
        >
          <ShieldCheck className="h-5 w-5 text-teal-400 shrink-0" aria-hidden="true" />
          <span className="font-display text-[17px] font-semibold tracking-tight text-[#E6ECF2] whitespace-nowrap">
            agent-gate
          </span>
        </button>
        <button
          type="button"
          aria-label="Close navigation menu"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 text-[#94A3B8] hover:text-[#E6ECF2] rounded-md"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav aria-label="Primary navigation" className="flex-1 px-3 py-4 space-y-1">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onSelect(item.id);
                onCloseMobile();
              }}
              aria-current={active ? 'page' : undefined}
              className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap focus:outline-none focus-visible:ring-2 focus-visible:ring-teal-500 ${
                active
                  ? 'bg-[#16212C] text-[#F1F5F9]'
                  : 'text-[#94A3B8] hover:text-[#E6ECF2] hover:bg-[#131A24]'
              }`}
            >
              <span className="flex items-center gap-2.5">
                <Icon
                  className={`h-4 w-4 shrink-0 ${active ? 'text-teal-400' : 'text-[#6E7E91]'}`}
                  aria-hidden="true"
                />
                <span>{item.label}</span>
              </span>
              {item.id === 'feed' && deniedCount > 0 && (
                <span className="font-mono text-xs tabular-nums text-red-400">
                  {deniedCount}
                </span>
              )}
              {item.id === 'policy' && (
                <span className="font-mono text-xs tabular-nums text-[#6E7E91]">
                  {ruleCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="px-5 py-4 border-t border-[#1F2937] space-y-2 text-xs text-[#6E7E91]">
        <div className="flex items-center justify-between">
          <span>Log store</span>
          <span className="font-mono text-[#94A3B8]">audit.jsonl</span>
        </div>
        <div className="flex items-center justify-between">
          <span>Policy file</span>
          <span className="font-mono text-[#94A3B8]">policy.yaml</span>
        </div>
        <div className="flex items-center justify-between">
          <span>Events retained</span>
          <span className="font-mono tabular-nums text-[#94A3B8]">{totalLogs}</span>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-60 shrink-0 h-screen sticky top-0">
        {navContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <button
            type="button"
            aria-label="Close overlay"
            className="fixed inset-0 bg-black/70"
            onClick={onCloseMobile}
          />
          <aside className="relative z-10 w-64 max-w-[82vw] h-full">
            {navContent}
          </aside>
        </div>
      )}
    </>
  );
}
