import { useState } from 'react';
import { ArrowRightLeft, Braces, ListTree, Play } from 'lucide-react';
import {
  CborAstNode,
  CborValue,
  MAJOR_TYPE_SHORT,
  encodeCanonicalCbor,
  toHexByte,
} from '../engine/cborCodec';
import { CoseVerifyResult } from '../engine/coseAuth';

interface RoundTripStudioProps {
  result: CoseVerifyResult;
  jsonDraft: string;
  onChangeJsonDraft: (next: string) => void;
  onEncodeAndSignJson: (parsed: CborValue) => void;
  onHoverSpan: (span: { start: number; end: number } | null) => void;
  onSelectOffset: (offset: number) => void;
}

function AstNodeRow({
  node,
  labelPrefix,
  onHoverSpan,
  onSelectOffset,
}: {
  node: CborAstNode;
  labelPrefix?: string;
  onHoverSpan: (span: { start: number; end: number } | null) => void;
  onSelectOffset: (offset: number) => void;
}) {
  const indentPx = Math.min(node.depth, 6) * 14;
  return (
    <div>
      <button
        type="button"
        onMouseEnter={() => onHoverSpan({ start: node.headerStart, end: node.end })}
        onMouseLeave={() => onHoverSpan(null)}
        onClick={() => onSelectOffset(node.headerStart)}
        style={{ paddingLeft: `${8 + indentPx}px` }}
        className="flex w-full items-center justify-between gap-2 rounded-md py-1.5 pr-2 text-left transition-colors hover:bg-[#F7F6F2] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
      >
        <div className="flex min-w-0 items-center gap-2">
          <span className="shrink-0 rounded border border-[#E2DFD7] bg-[#FAF9F6] px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#1D4ED8]">
            {MAJOR_TYPE_SHORT[node.majorType]}
          </span>
          {labelPrefix && (
            <span className="shrink-0 font-mono text-[12px] font-medium text-[#52525B]">
              {labelPrefix}:
            </span>
          )}
          <span className="truncate font-mono text-[12px] text-[#18181B]">{node.summary}</span>
        </div>
        <span className="shrink-0 font-mono text-[11px] tabular-nums text-[#71717A]">
          0x{toHexByte(node.headerStart)}..0x{toHexByte(Math.max(node.headerStart, node.end - 1))}
        </span>
      </button>

      {node.entries && (
        <div className="border-l border-[#ECEAE3] ml-3">
          {node.entries.map((entry, idx) => (
            <AstNodeRow
              key={`${entry.key.id}-${idx}`}
              node={entry.value}
              labelPrefix={
                typeof entry.key.value === 'string'
                  ? entry.key.value
                  : entry.key.summary
              }
              onHoverSpan={onHoverSpan}
              onSelectOffset={onSelectOffset}
            />
          ))}
        </div>
      )}

      {node.children && (
        <div className="border-l border-[#ECEAE3] ml-3">
          {node.children.map((child, idx) => (
            <AstNodeRow
              key={child.id}
              node={child}
              labelPrefix={node.majorType === 4 ? `[${idx}]` : undefined}
              onHoverSpan={onHoverSpan}
              onSelectOffset={onSelectOffset}
            />
          ))}
        </div>
      )}
    </div>
  );
}

export function RoundTripStudio({
  result,
  jsonDraft,
  onChangeJsonDraft,
  onEncodeAndSignJson,
  onHoverSpan,
  onSelectOffset,
}: RoundTripStudioProps) {
  const [tab, setTab] = useState<'ast' | 'json'>('ast');
  const [jsonError, setJsonError] = useState<string | null>(null);

  const jsonByteLen = new TextEncoder().encode(jsonDraft).length;
  const payloadByteLen = result.payloadDecode?.totalBytes ?? 0;

  const handleEncode = () => {
    try {
      const parsed = JSON.parse(jsonDraft) as CborValue;
      // Validate canonical encodability first
      encodeCanonicalCbor(parsed);
      setJsonError(null);
      onEncodeAndSignJson(parsed);
    } catch (err) {
      setJsonError(err instanceof Error ? err.message : 'Invalid JSON payload');
    }
  };

  return (
    <section
      aria-label="Decoded AST tree and JSON to canonical CBOR round-trip studio"
      className="rounded-xl border border-[#E2DFD7] bg-[#FFFFFF] p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center gap-1 rounded-lg border border-[#E2DFD7] bg-[#EFEDE7] p-1">
          <button
            type="button"
            data-testid="tab-ast"
            onClick={() => setTab('ast')}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors ${
              tab === 'ast'
                ? 'bg-[#FFFFFF] text-[#18181B] shadow-[0_1px_2px_rgba(24,24,27,0.06)]'
                : 'text-[#52525B] hover:text-[#18181B]'
            }`}
          >
            <ListTree className="h-4 w-4" strokeWidth={1.5} />
            Decoded AST spans
          </button>
          <button
            type="button"
            data-testid="tab-json"
            onClick={() => setTab('json')}
            className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors ${
              tab === 'json'
                ? 'bg-[#FFFFFF] text-[#18181B] shadow-[0_1px_2px_rgba(24,24,27,0.06)]'
                : 'text-[#52525B] hover:text-[#18181B]'
            }`}
          >
            <Braces className="h-4 w-4" strokeWidth={1.5} />
            JSON round-trip
          </button>
        </div>

        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] tabular-nums text-[#71717A]">
          <ArrowRightLeft className="h-3.5 w-3.5" strokeWidth={1.5} />
          {payloadByteLen > 0
            ? `Payload ${payloadByteLen} B vs JSON ${jsonByteLen} B`
            : 'Hover row to highlight wire bytes'}
        </span>
      </div>

      {tab === 'ast' ? (
        <div className="mt-3 max-h-[380px] overflow-y-auto pr-1">
          {result.payloadDecode?.ok && result.payloadDecode.ast ? (
            <div>
              <div className="mb-1.5 flex items-center justify-between text-[11px] text-[#71717A]">
                <span>Inner canonical CBOR payload (keys sorted per RFC 8949 §4.2.1)</span>
                <span className="font-mono tabular-nums">
                  {result.payloadDecode.itemCount} items
                </span>
              </div>
              <AstNodeRow
                node={result.payloadDecode.ast}
                onHoverSpan={onHoverSpan}
                onSelectOffset={onSelectOffset}
              />
            </div>
          ) : result.envelopeDecode.ok && result.envelopeDecode.ast ? (
            <div>
              <div className="mb-2 rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-[12px] text-[#991B1B]">
                Inner payload rejected before AST construction ({result.errorCode} at offset 0x
                {toHexByte(result.errorOffset ?? 0)}). Outer COSE envelope structure shown below.
              </div>
              <AstNodeRow
                node={result.envelopeDecode.ast}
                onHoverSpan={onHoverSpan}
                onSelectOffset={onSelectOffset}
              />
            </div>
          ) : (
            <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3.5 text-[12px] text-[#991B1B]">
              Outer wire frame rejected at offset 0x{toHexByte(result.errorOffset ?? 0)} (
              {result.errorCode}). Inspect the highlighted crimson byte in the hex matrix or reset
              the frame.
            </div>
          )}
        </div>
      ) : (
        <div className="mt-3 space-y-3">
          <div className="text-[12px] text-[#52525B]">
            Edit any telemetry field below. Encoding re-sorts map keys in RFC 8949 bytewise
            lexicographic order and signs a fresh Tag 17 COSE-MAC0 envelope.
          </div>
          <textarea
            data-testid="json-editor"
            value={jsonDraft}
            onChange={(e) => onChangeJsonDraft(e.target.value)}
            rows={10}
            spellCheck={false}
            aria-label="Telemetry JSON payload editor"
            className="w-full rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] p-3 font-mono text-[12px] leading-relaxed text-[#18181B] focus:border-[#1D4ED8] focus:bg-[#FFFFFF] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20"
          />
          {jsonError && (
            <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2] px-3 py-2 text-[12px] text-[#B91C1C]">
              {jsonError}
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[11px] tabular-nums text-[#71717A]">
              Deterministic encoder · shortest ints · sorted keys
            </span>
            <button
              type="button"
              data-testid="btn-encode-json"
              onClick={handleEncode}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#1D4ED8] px-3.5 py-2 text-[12px] font-medium text-[#FFFFFF] transition-colors hover:bg-[#1E40AF] focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8]"
            >
              <Play className="h-4 w-4" strokeWidth={1.5} />
              Encode canonical and sign COSE-MAC0
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
