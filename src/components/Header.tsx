import { Binary, BookOpen, FileCode2 } from 'lucide-react';

export type ActiveView = 'workbench' | 'codelab' | 'target';

interface HeaderProps {
  activeView: ActiveView;
  onSelectView: (view: ActiveView) => void;
  completedModules: number;
  totalModules: number;
}

export function Header({
  activeView,
  onSelectView,
  completedModules,
  totalModules,
}: HeaderProps) {
  const navItems: Array<{
    id: ActiveView;
    hash: string;
    label: string;
    mobileLabel: string;
    icon: typeof Binary;
    meta?: string;
  }> = [
    { id: 'workbench', hash: '#workbench', label: 'Wire inspector', mobileLabel: 'Inspector', icon: Binary },
    {
      id: 'codelab',
      hash: '#codelab',
      label: 'QNX 8.0 codelab',
      mobileLabel: 'Codelab',
      icon: BookOpen,
      meta: `${completedModules}/${totalModules}`,
    },
    { id: 'target', hash: '#target', label: 'C11 target port', mobileLabel: 'Target', icon: FileCode2, meta: '4 files' },
  ];

  return (
    <header className="sticky top-0 z-30 border-b border-[#E2DFD7] bg-[#F7F6F2]/95 backdrop-blur-xs">
      <div className="mx-auto flex min-h-14 max-w-[1440px] flex-wrap items-center justify-between gap-2 px-4 py-2 sm:flex-nowrap sm:gap-3 sm:px-6 sm:py-0">
        {/* Flat geometric brand mark + product wordmark */}
        <a
          href="#workbench"
          onClick={(e) => {
            e.preventDefault();
            onSelectView('workbench');
          }}
          className="flex min-w-0 items-center gap-2.5 text-[#18181B] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] rounded-md"
        >
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[#18181B]/15 bg-[#18181B] text-[#F7F6F2]">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <rect x="2" y="2" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.5" />
              <rect x="9" y="2" width="5" height="5" rx="1" fill="#60A5FA" />
              <rect x="2" y="9" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.5" />
              <rect x="9" y="9" width="5" height="5" rx="1" stroke="currentColor" strokeWidth="1.5" />
            </svg>
          </span>
          <div className="flex flex-col">
            <span className="text-[15px] font-semibold leading-tight tracking-tight text-[#18181B]">
              QnxCborPort
            </span>
            <span className="hidden text-[11px] text-[#71717A] md:inline font-mono">
              /dev/cbor_gate · RFC 8949 + COSE-MAC0
            </span>
          </div>
        </a>

        {/* Primary view navigation */}
        <nav aria-label="Primary views" className="flex items-center gap-1 rounded-lg border border-[#E2DFD7] bg-[#EFEDE7] p-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeView === item.id;
            return (
              <a
                key={item.id}
                href={item.hash}
                onClick={(e) => {
                  e.preventDefault();
                  onSelectView(item.id);
                }}
                aria-current={active ? 'page' : undefined}
                className={`flex items-center gap-1.5 rounded-md px-2 py-1.5 text-[12px] font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] sm:px-3 sm:text-[13px] ${
                  active
                    ? 'bg-[#FFFFFF] text-[#18181B] shadow-[0_1px_2px_rgba(24,24,27,0.06)]'
                    : 'text-[#52525B] hover:text-[#18181B]'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" strokeWidth={1.5} />
                <span className="whitespace-nowrap sm:hidden">{item.mobileLabel}</span>
                <span className="hidden whitespace-nowrap sm:inline">{item.label}</span>
                {item.meta && (
                  <span className="hidden rounded bg-[#EFEDE7] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-[#52525B] lg:inline">
                    {item.meta}
                  </span>
                )}
              </a>
            );
          })}
        </nav>

        {/* Quiet technical spec metadata */}
        <div className="hidden items-center gap-3 font-mono text-[12px] text-[#52525B] lg:flex">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-[#047857]" aria-hidden="true" />
            0 heap allocs
          </span>
          <span className="text-[#D0CCC0]">|</span>
          <span>MIT C11 · QNX 8.0</span>
        </div>
      </div>
    </header>
  );
}
