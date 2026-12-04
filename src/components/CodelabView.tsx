import { useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  Terminal,
} from 'lucide-react';
import { CODELAB_MODULES } from '../engine/codelabData';

interface CodelabViewProps {
  completedIds: Set<string>;
  onMarkComplete: (moduleId: string) => void;
  onOpenTargetFile: (filename: string) => void;
}

export function CodelabView({
  completedIds,
  onMarkComplete,
  onOpenTargetFile,
}: CodelabViewProps) {
  const [activeIdx, setActiveIdx] = useState(0);
  const [selectedChoice, setSelectedChoice] = useState<Record<string, number>>({});
  const [submitted, setSubmitted] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const mod = CODELAB_MODULES[activeIdx];
  const chosen = selectedChoice[mod.id];
  const isSubmitted = Boolean(submitted[mod.id]);
  const isCorrect = chosen === mod.check.correctIndex;

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleVerify = () => {
    if (chosen === undefined) return;
    setSubmitted((prev) => ({ ...prev, [mod.id]: true }));
    if (chosen === mod.check.correctIndex) {
      onMarkComplete(mod.id);
    }
  };

  return (
    <div className="mx-auto max-w-[1440px] px-4 py-6 sm:px-6" data-testid="codelab-view">
      {/* Compact top intro */}
      <div className="flex flex-col gap-3 border-b border-[#E2DFD7] pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-[22px] font-semibold tracking-tight text-[#18181B]">
            Porting zero-allocation CBOR and COSE-MAC0 to QNX Neutrino 8.0
          </h1>
          <p className="mt-1 max-w-3xl text-[14px] text-[#52525B]">
            Five hands-on modules taking a host C11 encoder from heap-free static arenas to a
            live /dev/cbor_gate iofunc resource manager cross-compiled with qcc.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="font-mono text-[13px] tabular-nums text-[#52525B]">
            Progress: <span className="font-semibold text-[#18181B]">{completedIds.size}/5</span>{' '}
            modules
          </div>
          <div className="h-2 w-28 overflow-hidden rounded-full bg-[#E2DFD7]">
            <div
              style={{ width: `${(completedIds.size / CODELAB_MODULES.length) * 100}%` }}
              className="h-full bg-[#047857]"
            />
          </div>
        </div>
      </div>

      {/* Main 2-column codelab layout */}
      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-[290px_1fr]">
        {/* Left Module Rail */}
        <aside aria-label="Codelab modules" className="space-y-2">
          {CODELAB_MODULES.map((item, idx) => {
            const active = idx === activeIdx;
            const done = completedIds.has(item.id);
            return (
              <button
                key={item.id}
                type="button"
                data-testid={`codelab-step-${item.stepNumber}`}
                onClick={() => setActiveIdx(idx)}
                className={`flex w-full items-start gap-3 rounded-xl border p-3.5 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                  active
                    ? 'border-[#18181B] bg-[#FFFFFF]'
                    : 'border-[#E2DFD7] bg-[#FAF9F6] hover:bg-[#FFFFFF]'
                }`}
              >
                <span
                  className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md font-mono text-[12px] font-medium tabular-nums ${
                    done
                      ? 'bg-[#ECFDF5] text-[#047857] border border-[#A7F3D0]'
                      : active
                        ? 'bg-[#18181B] text-[#FFFFFF]'
                        : 'bg-[#EFEDE7] text-[#52525B]'
                  }`}
                >
                  {done ? <Check className="h-3.5 w-3.5" strokeWidth={2} /> : item.stepNumber}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="text-[13px] font-medium leading-snug text-[#18181B]">
                    {item.title}
                  </div>
                  <div className="mt-1 flex items-center gap-2 font-mono text-[11px] tabular-nums text-[#71717A]">
                    <span>{item.durationMin} min</span>
                    <span>·</span>
                    <span className="truncate">{item.targetFile.replace('qnx_target/', '')}</span>
                  </div>
                </div>
              </button>
            );
          })}
        </aside>

        {/* Right Active Module Pane */}
        <article className="min-w-0 space-y-5 rounded-xl border border-[#E2DFD7] bg-[#FFFFFF] p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2DFD7] pb-4">
            <div>
              <div className="font-mono text-[12px] tabular-nums text-[#1D4ED8]">
                Module {mod.stepNumber} of {CODELAB_MODULES.length} · {mod.durationMin} min
              </div>
              <h2 className="mt-1 text-[20px] font-semibold tracking-tight text-[#18181B]">
                {mod.title}
              </h2>
            </div>

            <button
              type="button"
              onClick={() => onOpenTargetFile(mod.targetFile.replace('qnx_target/', ''))}
              className="rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-1.5 font-mono text-[12px] text-[#18181B] transition-colors hover:bg-[#EFEDE7]"
            >
              Inspect {mod.targetFile}
            </button>
          </div>

          <div className="space-y-3">
            <p className="text-[14px] font-medium text-[#18181B]">{mod.objective}</p>
            <p className="text-[14px] leading-relaxed text-[#52525B]">{mod.summary}</p>
            <ul className="space-y-1.5 pt-1">
              {mod.keyTakeaways.map((point) => (
                <li key={point} className="flex items-start gap-2.5 text-[13px] text-[#3F3F46]">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#1D4ED8]" />
                  <span>{point}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Code snippet sheet */}
          <div className="overflow-hidden rounded-lg border border-[#E2DFD7] bg-[#FAF9F6]">
            <div className="flex items-center justify-between border-b border-[#E2DFD7] bg-[#EFEDE7] px-3.5 py-2">
              <span className="font-mono text-[12px] text-[#3F3F46]">{mod.codeTitle}</span>
              <button
                type="button"
                onClick={() => handleCopy(`code-${mod.id}`, mod.codeSnippet)}
                className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-[#52525B] transition-colors hover:bg-[#FFFFFF] hover:text-[#18181B]"
              >
                {copiedKey === `code-${mod.id}` ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#047857]" strokeWidth={1.5} />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
                    Copy code
                  </>
                )}
              </button>
            </div>
            <pre className="overflow-x-auto p-4 font-mono text-[12px] leading-relaxed text-[#18181B]">
              <code>{mod.codeSnippet}</code>
            </pre>
          </div>

          {/* Copyable target command */}
          <div className="rounded-lg border border-[#E2DFD7] bg-[#18181B] p-3.5 text-[#F4F4F5]">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11px] text-[#A1A1AA]">
                <Terminal className="h-3.5 w-3.5" strokeWidth={1.5} />
                <span>Verification command</span>
              </div>
              <button
                type="button"
                onClick={() => handleCopy(`cmd-${mod.id}`, mod.shellCommand)}
                className="inline-flex items-center gap-1 rounded bg-[#27272A] px-2 py-1 text-[11px] text-[#E4E4E7] transition-colors hover:bg-[#3F3F46]"
              >
                {copiedKey === `cmd-${mod.id}` ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#34D399]" strokeWidth={1.5} />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />
                    Copy
                  </>
                )}
              </button>
            </div>
            <code className="mt-2 block overflow-x-auto font-mono text-[12px] text-[#E4E4E7]">
              $ {mod.shellCommand}
            </code>
          </div>

          {/* Interactive Verification Check */}
          <div className="rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] p-4">
            <div className="text-[13px] font-semibold text-[#18181B]">
              Engineering check · Module {mod.stepNumber}
            </div>
            <p className="mt-1 text-[13px] text-[#3F3F46]">{mod.check.prompt}</p>

            <div className="mt-3 space-y-2">
              {mod.check.options.map((opt, oIdx) => {
                const isSelected = chosen === oIdx;
                return (
                  <label
                    key={opt}
                    className={`flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2.5 text-[13px] transition-colors ${
                      isSelected
                        ? 'border-[#1D4ED8] bg-[#EFF6FF] text-[#18181B]'
                        : 'border-[#E2DFD7] bg-[#FFFFFF] text-[#3F3F46] hover:bg-[#F7F6F2]'
                    }`}
                  >
                    <input
                      type="radio"
                      name={`check-${mod.id}`}
                      checked={isSelected}
                      onChange={() => {
                        setSelectedChoice((prev) => ({ ...prev, [mod.id]: oIdx }));
                        setSubmitted((prev) => ({ ...prev, [mod.id]: false }));
                      }}
                      className="mt-0.5 accent-[#1D4ED8]"
                    />
                    <span>{opt}</span>
                  </label>
                );
              })}
            </div>

            {isSubmitted && (
              <div
                className={`mt-3 rounded-lg border p-3 text-[12px] leading-relaxed ${
                  isCorrect
                    ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46]'
                    : 'border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]'
                }`}
              >
                <div className="flex items-center gap-1.5 font-semibold">
                  {isCorrect && <CheckCircle2 className="h-4 w-4" strokeWidth={1.5} />}
                  {isCorrect ? 'Verified' : 'Not quite — review the rule and retry'}
                </div>
                <p className="mt-1">{mod.check.explanation}</p>
              </div>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                data-testid="btn-verify-check"
                disabled={chosen === undefined}
                onClick={handleVerify}
                className="rounded-lg bg-[#18181B] px-3.5 py-2 text-[12px] font-medium text-[#FFFFFF] transition-colors hover:bg-[#27272A] disabled:opacity-45 disabled:cursor-not-allowed"
              >
                Verify answer
              </button>

              {activeIdx < CODELAB_MODULES.length - 1 && (
                <button
                  type="button"
                  onClick={() => setActiveIdx(activeIdx + 1)}
                  className="inline-flex items-center gap-1 rounded-lg border border-[#E2DFD7] bg-[#FFFFFF] px-3 py-2 text-[12px] font-medium text-[#18181B] transition-colors hover:bg-[#F7F6F2]"
                >
                  Next module
                  <ChevronRight className="h-4 w-4" strokeWidth={1.5} />
                </button>
              )}
            </div>
          </div>
        </article>
      </div>
    </div>
  );
}
