import { useState } from 'react';
import { Check, Copy, ShieldCheck } from 'lucide-react';
import { TARGET_SOURCE_FILES, TargetSourceFile } from '../engine/targetFiles';

interface TargetSourceViewProps {
  initialFileId?: TargetSourceFile['id'];
}

export function TargetSourceView({ initialFileId }: TargetSourceViewProps) {
  const [activeId, setActiveId] = useState<TargetSourceFile['id']>(
    initialFileId ?? 'qnx_cbor.h'
  );
  const [copied, setCopied] = useState(false);

  const activeFile =
    TARGET_SOURCE_FILES.find((f) => f.id === activeId) ?? TARGET_SOURCE_FILES[0];
  const lines = activeFile.content.split('\n');

  const handleCopy = () => {
    navigator.clipboard?.writeText(activeFile.content).catch(() => {});
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="mx-auto max-w-[1440px] px-4 py-6 sm:px-6" data-testid="target-view">
      <div className="flex flex-col gap-3 border-b border-[#E2DFD7] pb-5 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-[22px] font-semibold tracking-tight text-[#18181B]">
            MIT C11 library and QNX Neutrino 8.0 /dev/cbor_gate source
          </h1>
          <p className="mt-1 max-w-3xl text-[14px] text-[#52525B]">
            Live verbatim files from qnx_target/ — zero dynamic heap calls, strict -Werror C11,
            and QNX SDP 8.0 qcc cross-compilation targets for aarch64le and x86_64.
          </p>
        </div>

        <span className="inline-flex items-center gap-1.5 self-start rounded-lg border border-[#A7F3D0] bg-[#ECFDF5] px-3 py-1.5 font-mono text-[12px] text-[#047857] sm:self-auto">
          <ShieldCheck className="h-4 w-4" strokeWidth={1.5} />
          0 malloc/free calls across qnx_target/
        </span>
      </div>

      {/* File tabs */}
      <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {TARGET_SOURCE_FILES.map((file) => {
            const selected = file.id === activeFile.id;
            return (
              <button
                key={file.id}
                type="button"
                data-testid={`target-tab-${file.id}`}
                onClick={() => setActiveId(file.id)}
                className={`rounded-lg border px-3 py-2 font-mono text-[12px] font-medium transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                  selected
                    ? 'border-[#18181B] bg-[#18181B] text-[#FFFFFF]'
                    : 'border-[#E2DFD7] bg-[#FFFFFF] text-[#52525B] hover:text-[#18181B]'
                }`}
              >
                {file.id}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2DFD7] bg-[#FFFFFF] px-3 py-2 text-[12px] font-medium text-[#18181B] transition-colors hover:bg-[#FAF9F6]"
        >
          {copied ? (
            <>
              <Check className="h-4 w-4 text-[#047857]" strokeWidth={1.5} />
              Copied {activeFile.id}
            </>
          ) : (
            <>
              <Copy className="h-4 w-4 text-[#52525B]" strokeWidth={1.5} />
              Copy {activeFile.id}
            </>
          )}
        </button>
      </div>

      {/* Metadata strip + code sheet */}
      <div className="mt-4 overflow-hidden rounded-xl border border-[#E2DFD7] bg-[#FFFFFF]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2DFD7] bg-[#FAF9F6] px-4 py-2.5 text-[12px]">
          <span className="font-medium text-[#18181B]">{activeFile.role}</span>
          <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums text-[#71717A]">
            <span>{activeFile.lineCount} lines</span>
            <span>·</span>
            <span>{activeFile.bytes.toLocaleString()} B</span>
            <span>·</span>
            <span className={activeFile.hasMalloc ? 'text-[#B91C1C]' : 'text-[#047857]'}>
              {activeFile.hasMalloc ? 'Heap calls detected' : '0 heap allocs'}
            </span>
          </div>
        </div>

        <div className="max-h-[600px] overflow-auto bg-[#FFFFFF]">
          <table className="w-full border-collapse font-mono text-[12px] leading-relaxed">
            <tbody>
              {lines.map((line, idx) => (
                <tr key={idx} className="hover:bg-[#FAF9F6]">
                  <td className="w-12 select-none border-r border-[#EFEDE7] bg-[#FAF9F6] px-3 py-0.5 text-right tabular-nums text-[#A1A1AA]">
                    {idx + 1}
                  </td>
                  <td className="whitespace-pre px-4 py-0.5 text-[#18181B]">{line}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
