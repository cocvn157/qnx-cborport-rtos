import { Cpu, ShieldAlert, ShieldCheck } from 'lucide-react';
import { CoseVerifyResult } from '../engine/coseAuth';

interface ArenaGaugeCardProps {
  result: CoseVerifyResult;
}

export function ArenaGaugeCard({ result }: ArenaGaugeCardProps) {
  const { footprint } = result;
  const wirePct = (footprint.wireBytes / footprint.arenaCapacityBytes) * 100;
  const astPct = (footprint.astTableBytes / footprint.arenaCapacityBytes) * 100;
  const hmacPct = (footprint.hmacScratchBytes / footprint.arenaCapacityBytes) * 100;

  return (
    <section
      aria-label="Static arena memory and QNX 8.0 latency footprint"
      className="rounded-xl border border-[#E2DFD7] bg-[#FFFFFF] p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Cpu className="h-4 w-4 text-[#52525B]" strokeWidth={1.5} />
          <h2 className="text-[14px] font-semibold text-[#18181B]">
            Static stack arena and QNX 8.0 timing
          </h2>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[12px] tabular-nums ${
            result.ok
              ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#047857]'
              : 'border-[#FECACA] bg-[#FEF2F2] text-[#B91C1C]'
          }`}
        >
          {result.ok ? (
            <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.5} />
          ) : (
            <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.5} />
          )}
          errno {footprint.qnxErrno}
        </span>
      </div>

      {/* 4 aligned tabular figures */}
      <div className="mt-3.5 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <div className="rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-2.5">
          <div className="text-[12px] text-[#71717A]">Heap allocs</div>
          <div className="mt-1 whitespace-nowrap font-mono text-[17px] font-semibold tabular-nums text-[#047857]">
            {footprint.heapAllocs} B
          </div>
        </div>
        <div className="rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-2.5">
          <div className="text-[12px] text-[#71717A]">Arena used</div>
          <div className="mt-1 whitespace-nowrap font-mono text-[17px] font-semibold tabular-nums text-[#18181B]">
            {footprint.totalUsedBytes.toLocaleString()} B
          </div>
        </div>
        <div className="rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-2.5">
          <div className="text-[12px] text-[#71717A]">Nesting depth</div>
          <div
            className={`mt-1 whitespace-nowrap font-mono text-[17px] font-semibold tabular-nums ${
              footprint.maxDepthObserved > footprint.maxDepthLimit
                ? 'text-[#B91C1C]'
                : 'text-[#18181B]'
            }`}
          >
            {footprint.maxDepthObserved}
            <span className="text-[12px] font-normal text-[#71717A]"> / {footprint.maxDepthLimit}</span>
          </div>
        </div>
        <div className="rounded-lg border border-[#E2DFD7] bg-[#FAF9F6] px-3 py-2.5">
          <div className="text-[12px] text-[#71717A]">Est. A72 latency</div>
          <div className="mt-1 whitespace-nowrap font-mono text-[17px] font-semibold tabular-nums text-[#1D4ED8]">
            {footprint.estimatedLatencyUsA72.toFixed(2)}
            <span className="text-[12px] font-normal text-[#71717A]"> us</span>
          </div>
        </div>
      </div>

      {/* Segmented static arena bar */}
      <div className="mt-3.5">
        <div className="flex flex-wrap items-center justify-between gap-1 text-[12px] text-[#52525B]">
          <span>Fixed 2,048 B static arena ({footprint.utilizationPct}% used)</span>
          <span className="font-mono tabular-nums text-[#71717A]">
            {footprint.headroomBytes.toLocaleString()} B free
          </span>
        </div>
        <div className="mt-1.5 flex h-2.5 w-full overflow-hidden rounded-full bg-[#EFEDE7]">
          <div
            style={{ width: `${Math.max(wirePct, 1)}%` }}
            className="bg-[#1D4ED8]"
            title={`Wire frame: ${footprint.wireBytes} B`}
          />
          <div
            style={{ width: `${Math.max(astPct, 1)}%` }}
            className="bg-[#B45309]"
            title={`Cursor stack: ${footprint.astTableBytes} B`}
          />
          <div
            style={{ width: `${Math.max(hmacPct, 1)}%` }}
            className="bg-[#047857]"
            title={`HMAC scratch: ${footprint.hmacScratchBytes} B`}
          />
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-[#52525B] tabular-nums">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-xs bg-[#1D4ED8]" />
            Wire {footprint.wireBytes} B
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-xs bg-[#B45309]" />
            Stack cursors {footprint.astTableBytes} B
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-xs bg-[#047857]" />
            HMAC scratch {footprint.hmacScratchBytes} B
          </span>
          <span className="ml-auto text-[#71717A]">
            ClockCycles: {footprint.estimatedClockCyclesA72.toLocaleString()} (A72) ·{' '}
            {footprint.estimatedClockCyclesX86.toLocaleString()} (x86_64)
          </span>
        </div>
      </div>

      {/* Constant-time COSE tag comparison strip on MAC mismatch */}
      {result.stage === 'COSE_MAC_MISMATCH' && result.receivedTagHex && result.expectedTagHex && (
        <div className="mt-4 rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] font-medium text-[#B91C1C]">
            <span>Constant-time qcbor_ct_memeq() tag comparison failed</span>
            <span className="font-mono tabular-nums">
              {result.tagComparison?.diffByteCount ?? 32}/32 bytes differ
            </span>
          </div>
          <div className="mt-2 space-y-1 font-mono text-[11px] leading-relaxed">
            <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-2">
              <span className="w-20 shrink-0 text-[#71717A]">Wire tag:</span>
              <span className="break-all text-[#B91C1C]">{result.receivedTagHex}</span>
            </div>
            <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-2">
              <span className="w-20 shrink-0 text-[#71717A]">Expected:</span>
              <span className="break-all text-[#047857]">{result.expectedTagHex}</span>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
