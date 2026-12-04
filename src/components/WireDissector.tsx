import { AlertTriangle, CheckCircle2, RotateCcw, Shuffle, Zap } from 'lucide-react';
import {
  ByteAnnotation,
  MAJOR_TYPE_NAMES,
  toHexByte,
} from '../engine/cborCodec';
import { CoseVerifyResult } from '../engine/coseAuth';

interface WireDissectorProps {
  bytes: Uint8Array;
  result: CoseVerifyResult;
  selectedOffset: number;
  hoveredSpan: { start: number; end: number } | null;
  modifiedOffsets: Set<number>;
  onSelectOffset: (offset: number) => void;
  onHoverOffset: (offset: number | null) => void;
  onFlipByte: (offset: number, mask: number) => void;
  onInjectIndefinite: () => void;
  onResetFrame: () => void;
}

function getByteCellClasses(
  ann: ByteAnnotation,
  isSelected: boolean,
  isInHoveredSpan: boolean,
  isModified: boolean
): string {
  const base =
    'relative flex h-7 w-full items-center justify-center rounded font-mono text-[12px] tabular-nums transition-colors cursor-pointer select-none focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]';

  let palette = 'border border-[#E2DFD7] bg-[#FAF9F6] text-[#18181B] hover:bg-[#EFEDE7]';

  if (ann.role === 'error') {
    palette = 'border border-[#B91C1C] bg-[#FEE2E2] text-[#991B1B] font-semibold';
  } else if (ann.role === 'header') {
    palette = 'border border-[#BFDBFE] bg-[#EFF6FF] text-[#1E40AF] font-medium hover:bg-[#DBEAFE]';
  } else if (ann.role === 'arg') {
    palette = 'border border-[#FDE68A] bg-[#FFFBEB] text-[#92400E] hover:bg-[#FEF3C7]';
  } else if (ann.role === 'cose-tag') {
    palette = 'border border-[#A7F3D0] bg-[#ECFDF5] text-[#065F46] hover:bg-[#D1FAE5]';
  } else if (ann.role === 'trailing') {
    palette = 'border border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]';
  } else if (ann.role === 'unparsed') {
    palette = 'border border-[#E2DFD7] bg-[#F3F1EB] text-[#71717A]';
  }

  const ring = isSelected
    ? ' ring-2 ring-[#18181B] ring-offset-1 z-10'
    : isInHoveredSpan
      ? ' ring-1 ring-[#1D4ED8] z-10'
      : '';

  const modMark = isModified ? ' underline decoration-[#B91C1C] decoration-2 underline-offset-2' : '';

  return `${base} ${palette}${ring}${modMark}`;
}

export function WireDissector({
  bytes,
  result,
  selectedOffset,
  hoveredSpan,
  modifiedOffsets,
  onSelectOffset,
  onHoverOffset,
  onFlipByte,
  onInjectIndefinite,
  onResetFrame,
}: WireDissectorProps) {
  const safeSelected = Math.min(Math.max(0, selectedOffset), Math.max(0, bytes.length - 1));
  const selectedAnn = result.combinedAnnotations[safeSelected];
  const isModified = modifiedOffsets.size > 0;

  // Group bytes into rows of 16 on desktop, 8 on mobile via responsive CSS grid
  const rows: number[][] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const row: number[] = [];
    for (let j = i; j < Math.min(i + 16, bytes.length); j++) {
      row.push(j);
    }
    rows.push(row);
  }

  const mtBits = selectedAnn ? selectedAnn.binary.slice(0, 3) : '000';
  const aiBits = selectedAnn ? selectedAnn.binary.slice(3, 8) : '00000';

  return (
    <section
      aria-label="Interactive CBOR and COSE-MAC0 byte dissector"
      className="min-w-0 rounded-xl border border-[#E2DFD7] bg-[#FFFFFF] p-4 sm:p-5"
    >
      {/* Verdict banner */}
      <div
        className={`flex flex-col gap-3 rounded-lg border p-3.5 sm:flex-row sm:items-center sm:justify-between ${
          result.ok
            ? 'border-[#A7F3D0] bg-[#ECFDF5]'
            : 'border-[#FECACA] bg-[#FEF2F2]'
        }`}
      >
        <div className="flex items-start gap-2.5">
          {result.ok ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#047857]" strokeWidth={1.5} />
          ) : (
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#B91C1C]" strokeWidth={1.5} />
          )}
          <div className="min-w-0">
            <div
              data-testid="verdict-title"
              className={`text-[14px] font-semibold leading-snug ${
                result.ok ? 'text-[#065F46]' : 'text-[#991B1B]'
              }`}
            >
              {result.verdictTitle}
            </div>
            <p className="mt-0.5 text-[12px] leading-relaxed text-[#52525B]">
              {result.verdictDetail}
            </p>
          </div>
        </div>

        {result.errorOffset !== null && result.errorOffset < bytes.length && (
          <button
            type="button"
            onClick={() => onSelectOffset(result.errorOffset!)}
            className="shrink-0 self-start rounded-md border border-[#FECACA] bg-[#FFFFFF] px-2.5 py-1.5 font-mono text-[12px] font-medium tabular-nums text-[#B91C1C] transition-colors hover:bg-[#FEF2F2] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#B91C1C] sm:self-center"
          >
            Jump to 0x{toHexByte(result.errorOffset)}
          </button>
        )}
      </div>

      {/* Action toolbar */}
      <div className="mt-3.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="btn-flip-byte"
            onClick={() => onFlipByte(safeSelected, 0x01)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#18181B] px-2.5 py-1.5 text-[12px] font-medium text-[#FFFFFF] transition-colors hover:bg-[#27272A] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            <Zap className="h-4 w-4" strokeWidth={1.5} />
            Flip 0x{toHexByte(safeSelected)} (^0x01)
          </button>
          <button
            type="button"
            data-testid="btn-inject-indef"
            onClick={onInjectIndefinite}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2DFD7] bg-[#FFFFFF] px-2.5 py-1.5 text-[12px] font-medium text-[#18181B] transition-colors hover:bg-[#F7F6F2] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            <Shuffle className="h-4 w-4 text-[#52525B]" strokeWidth={1.5} />
            Inject 0xbf
          </button>
          <button
            type="button"
            data-testid="btn-reset-frame"
            onClick={onResetFrame}
            disabled={!isModified}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E2DFD7] bg-[#FFFFFF] px-2.5 py-1.5 text-[12px] font-medium text-[#52525B] transition-colors hover:bg-[#F7F6F2] hover:text-[#18181B] disabled:opacity-45 disabled:cursor-not-allowed focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
          >
            <RotateCcw className="h-4 w-4" strokeWidth={1.5} />
            Reset
          </button>
        </div>

        <div className="font-mono text-[12px] tabular-nums text-[#71717A]">
          {bytes.length} B{result.kid ? ` · kid "${result.kid}"` : ''}
        </div>
      </div>

      {/* Interactive Hex Byte Matrix (the core craft visual) */}
      <div className="mt-4 rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] p-3">
        {/* Column offset ruler (desktop 16-column alignment) */}
        <div className="mb-2 hidden items-center gap-2 border-b border-[#E2DFD7] pb-1.5 font-mono text-[11px] tabular-nums text-[#71717A] sm:grid sm:grid-cols-[48px_1fr]">
          <span>Offset</span>
          <div className="grid grid-cols-16 gap-1 text-center">
            {Array.from({ length: 16 }, (_, i) => (
              <span key={i}>{i.toString(16).padStart(2, '0')}</span>
            ))}
          </div>
        </div>

        <div className="space-y-1.5" data-testid="hex-matrix">
          {rows.map((rowOffsets) => {
            const rowStart = rowOffsets[0];
            return (
              <div
                key={rowStart}
                className="grid grid-cols-[44px_1fr] items-start gap-2 sm:grid-cols-[48px_1fr] sm:items-center"
              >
                <span className="pt-1 font-mono text-[11px] tabular-nums text-[#71717A] sm:pt-0">
                  0x{rowStart.toString(16).padStart(3, '0')}
                </span>
                <div className="grid grid-cols-8 gap-1 sm:grid-cols-16">
                  {rowOffsets.map((off) => {
                    const ann = result.combinedAnnotations[off];
                    const inHover =
                      hoveredSpan !== null && off >= hoveredSpan.start && off < hoveredSpan.end;
                    return (
                      <button
                        key={off}
                        type="button"
                        data-byte-offset={off}
                        onClick={() => onSelectOffset(off)}
                        onMouseEnter={() => onHoverOffset(off)}
                        onMouseLeave={() => onHoverOffset(null)}
                        title={`Offset 0x${toHexByte(off)} (${ann.hex}): ${ann.label} — ${ann.rfcNote}`}
                        className={getByteCellClasses(
                          ann,
                          off === safeSelected,
                          inHover,
                          modifiedOffsets.has(off)
                        )}
                      >
                        {ann.hex}
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>

        {/* Quiet color role legend */}
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-[#E2DFD7] pt-2.5 text-[11px] text-[#52525B]">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs border border-[#BFDBFE] bg-[#EFF6FF]" />
            Major type header
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs border border-[#FDE68A] bg-[#FFFBEB]" />
            Length / argument
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs border border-[#E2DFD7] bg-[#FFFFFF]" />
            UTF-8 / byte payload
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs border border-[#A7F3D0] bg-[#ECFDF5]" />
            COSE-MAC0 tag (32 B)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-xs border border-[#B91C1C] bg-[#FEE2E2]" />
            Rejected / tampered byte
          </span>
        </div>
      </div>

      {/* Selected Byte Anatomy Panel */}
      {selectedAnn && (
        <div
          data-testid="byte-anatomy"
          className="mt-4 rounded-lg border border-[#E2DFD7] bg-[#FFFFFF] p-3.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded bg-[#18181B] px-2 py-0.5 font-mono text-[12px] font-medium tabular-nums text-[#FFFFFF]">
                Offset 0x{toHexByte(selectedAnn.offset)} ({selectedAnn.offset})
              </span>
              <span className="font-mono text-[13px] font-semibold text-[#18181B]">
                0x{selectedAnn.hex}
              </span>
              <span className="font-mono text-[12px] text-[#52525B]">{selectedAnn.path}</span>
              {modifiedOffsets.has(selectedAnn.offset) && (
                <span className="rounded border border-[#FECACA] bg-[#FEF2F2] px-1.5 py-0.5 font-mono text-[11px] text-[#B91C1C]">
                  Modified
                </span>
              )}
            </div>

            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => onFlipByte(selectedAnn.offset, 0x01)}
                className="rounded-md border border-[#E2DFD7] bg-[#FAF9F6] px-2 py-1 font-mono text-[11px] font-medium text-[#18181B] transition-colors hover:bg-[#EFEDE7]"
              >
                ^0x01
              </button>
              <button
                type="button"
                onClick={() => onFlipByte(selectedAnn.offset, 0x08)}
                className="rounded-md border border-[#E2DFD7] bg-[#FAF9F6] px-2 py-1 font-mono text-[11px] font-medium text-[#18181B] transition-colors hover:bg-[#EFEDE7]"
              >
                ^0x08
              </button>
              <button
                type="button"
                onClick={() => onFlipByte(selectedAnn.offset, 0x20)}
                className="rounded-md border border-[#E2DFD7] bg-[#FAF9F6] px-2 py-1 font-mono text-[11px] font-medium text-[#18181B] transition-colors hover:bg-[#EFEDE7]"
              >
                ^0x20
              </button>
            </div>
          </div>

          {/* 8-bit binary split (3-bit Major Type + 5-bit Additional Info) */}
          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-md border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-2">
              <div className="text-[11px] text-[#71717A]">Bit layout (MT 3b · AI 5b)</div>
              <div className="mt-1 flex items-center gap-1 font-mono text-[13px] tabular-nums">
                <span className="rounded bg-[#DBEAFE] px-1.5 py-0.5 font-semibold text-[#1E40AF]">
                  {mtBits}
                </span>
                <span className="text-[#A1A1AA]">|</span>
                <span className="rounded bg-[#FEF3C7] px-1.5 py-0.5 font-semibold text-[#92400E]">
                  {aiBits}
                </span>
              </div>
            </div>

            <div className="rounded-md border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-2">
              <div className="text-[11px] text-[#71717A]">RFC 8949 major type</div>
              <div className="mt-1 font-mono text-[12px] font-medium text-[#18181B]">
                {selectedAnn.majorType !== null
                  ? MAJOR_TYPE_NAMES[selectedAnn.majorType]
                  : selectedAnn.label}
              </div>
            </div>

            <div className="rounded-md border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-2">
              <div className="text-[11px] text-[#71717A]">Token role</div>
              <div className="mt-1 font-mono text-[12px] font-medium text-[#18181B]">
                {selectedAnn.label}
              </div>
            </div>
          </div>

          <p className="mt-2.5 text-[12px] leading-relaxed text-[#52525B]">
            {selectedAnn.rfcNote}
          </p>
        </div>
      )}
    </section>
  );
}
