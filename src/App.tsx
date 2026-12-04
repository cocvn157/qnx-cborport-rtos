import { useEffect, useMemo, useState } from 'react';
import { ActiveView, Header } from './components/Header';
import { WireDissector } from './components/WireDissector';
import { ArenaGaugeCard } from './components/ArenaGaugeCard';
import { RoundTripStudio } from './components/RoundTripStudio';
import { CodelabView } from './components/CodelabView';
import { TargetSourceView } from './components/TargetSourceView';
import { CborValue } from './engine/cborCodec';
import {
  DEMO_GATE_KEY_TEXT,
  signCoseMac0,
  utf8Bytes,
  verifyCoseMac0Envelope,
} from './engine/coseAuth';
import { QNX_SCENARIOS, ScenarioId, getScenarioById } from './engine/scenarios';
import { CODELAB_MODULES } from './engine/codelabData';
import { TargetSourceFile } from './engine/targetFiles';

const GATE_KEY = utf8Bytes(DEMO_GATE_KEY_TEXT);

function parseHashToView(hash: string): ActiveView {
  const clean = hash.replace(/^#/, '').toLowerCase();
  if (clean === 'codelab') return 'codelab';
  if (clean === 'target') return 'target';
  return 'workbench';
}

export default function App() {
  const [activeView, setActiveView] = useState<ActiveView>(() =>
    parseHashToView(window.location.hash)
  );
  const [targetInitialFile, setTargetInitialFile] =
    useState<TargetSourceFile['id']>('qnx_cbor.h');
  const [completedModules, setCompletedModules] = useState<Set<string>>(() => new Set());

  // Workbench state
  const [scenarioId, setScenarioId] = useState<ScenarioId>('adas-telemetry');
  const scenario = useMemo(() => getScenarioById(scenarioId), [scenarioId]);
  const [wireBytes, setWireBytes] = useState<Uint8Array>(
    () => new Uint8Array(scenario.envelopeBytes)
  );
  const [modifiedOffsets, setModifiedOffsets] = useState<Set<number>>(() => new Set());
  const [selectedOffset, setSelectedOffset] = useState<number>(0);
  const [hoveredSpan, setHoveredSpan] = useState<{ start: number; end: number } | null>(null);
  const [jsonDraft, setJsonDraft] = useState<string>(() =>
    JSON.stringify(scenario.sampleJsonPayload, null, 2)
  );

  // Sync URL hash <-> activeView
  useEffect(() => {
    const onHashChange = () => {
      setActiveView(parseHashToView(window.location.hash));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const handleSelectView = (next: ActiveView) => {
    setActiveView(next);
    const targetHash = `#${next}`;
    if (window.location.hash !== targetHash) {
      window.history.replaceState(null, '', targetHash);
    }
  };

  // Run bit-exact RFC 8949 + COSE-MAC0 verification synchronously on every wire update
  const verifyResult = useMemo(
    () => verifyCoseMac0Envelope(wireBytes, GATE_KEY),
    [wireBytes]
  );

  const handleSelectScenario = (nextId: ScenarioId) => {
    const nextScenario = getScenarioById(nextId);
    setScenarioId(nextId);
    const freshBytes = new Uint8Array(nextScenario.envelopeBytes);
    setWireBytes(freshBytes);
    setModifiedOffsets(new Set());
    setHoveredSpan(null);
    setJsonDraft(JSON.stringify(nextScenario.sampleJsonPayload, null, 2));

    // Focus the most informative byte offset immediately
    const previewRes = verifyCoseMac0Envelope(freshBytes, GATE_KEY);
    if (nextScenario.tamperedByteOffset !== undefined) {
      setSelectedOffset(nextScenario.tamperedByteOffset);
    } else if (previewRes.errorOffset !== null) {
      setSelectedOffset(previewRes.errorOffset);
    } else if (previewRes.payloadStartOffset !== null) {
      setSelectedOffset(previewRes.payloadStartOffset);
    } else {
      setSelectedOffset(0);
    }
  };

  const handleFlipByte = (offset: number, mask: number) => {
    if (offset < 0 || offset >= wireBytes.length) return;
    const next = new Uint8Array(wireBytes);
    next[offset] ^= mask;
    setWireBytes(next);
    setSelectedOffset(offset);
    setModifiedOffsets((prev) => {
      const copy = new Set(prev);
      if (offset < scenario.envelopeBytes.length && next[offset] === scenario.envelopeBytes[offset]) {
        copy.delete(offset);
      } else {
        copy.add(offset);
      }
      return copy;
    });
  };

  const handleInjectIndefinite = () => {
    const targetOff = verifyResult.payloadStartOffset ?? 0;
    const next = new Uint8Array(wireBytes);
    next[targetOff] = 0xbf;
    setWireBytes(next);
    setSelectedOffset(targetOff);
    setModifiedOffsets((prev) => new Set(prev).add(targetOff));
  };

  const handleResetFrame = () => {
    setWireBytes(new Uint8Array(scenario.envelopeBytes));
    setModifiedOffsets(new Set());
    setJsonDraft(JSON.stringify(scenario.sampleJsonPayload, null, 2));
    setSelectedOffset(scenario.tamperedByteOffset ?? 0);
  };

  const handleEncodeAndSignJson = (parsed: CborValue) => {
    const signed = signCoseMac0(parsed, GATE_KEY, { kid: scenario.kid });
    setWireBytes(new Uint8Array(signed.envelopeBytes));
    setModifiedOffsets(new Set());
    setSelectedOffset(0);
  };

  const handleHoverOffset = (offset: number | null) => {
    if (offset === null) {
      setHoveredSpan(null);
      return;
    }
    const ann = verifyResult.combinedAnnotations[offset];
    if (!ann || !ann.nodeId) {
      setHoveredSpan({ start: offset, end: offset + 1 });
      return;
    }
    // Look up owning AST node across payload first, then envelope
    const allNodes = [
      ...(verifyResult.payloadDecode?.nodes ?? []),
      ...verifyResult.envelopeDecode.nodes,
    ];
    const owner = allNodes.find(
      (n) => n.id === ann.nodeId && offset >= n.headerStart && offset < n.end
    );
    if (owner) {
      setHoveredSpan({ start: owner.headerStart, end: owner.end });
    } else {
      setHoveredSpan({ start: offset, end: offset + 1 });
    }
  };

  return (
    <div className="min-h-screen bg-[#F7F6F2] text-[#18181B]">
      <Header
        activeView={activeView}
        onSelectView={handleSelectView}
        completedModules={completedModules.size}
        totalModules={CODELAB_MODULES.length}
      />

      {activeView === 'workbench' && (
        <main className="mx-auto max-w-[1440px] px-4 py-4 sm:px-6" data-testid="workbench-view">
          {/* Scenario selector strip */}
          <div className="flex flex-col gap-2 lg:flex-row lg:items-end lg:justify-between">
            <div className="min-w-0">
              <h1 className="text-[20px] font-semibold tracking-tight text-[#18181B]">
                Zero-allocation RFC 8949 CBOR and COSE-MAC0 wire gate
              </h1>
              <p className="mt-0.5 text-[13px] text-[#52525B]">
                Inspect every CBOR byte, flip any bit to test canonical and constant-time HMAC
                enforcement, and verify static QNX Neutrino 8.0 /dev/cbor_gate bounds.
              </p>
            </div>
            <div className="shrink-0 break-all font-mono text-[11px] text-[#71717A] lg:break-normal lg:whitespace-nowrap">
              {scenario.ipcRoute}
            </div>
          </div>

          <div
            role="tablist"
            aria-label="QNX Neutrino 8.0 IPC frame scenarios"
            className="mt-3.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4"
          >
            {QNX_SCENARIOS.map((item) => {
              const active = item.id === scenarioId;
              const isValidPreset = item.expectedStatus === 'valid';
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  data-testid={`scenario-${item.id}`}
                  onClick={() => handleSelectScenario(item.id)}
                  className={`flex min-w-0 flex-col rounded-xl border p-3 text-left transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1D4ED8] ${
                    active
                      ? 'border-[#18181B] bg-[#FFFFFF]'
                      : 'border-[#E2DFD7] bg-[#FAF9F6] hover:bg-[#FFFFFF]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[13px] font-semibold text-[#18181B]">
                      {item.shortTitle}
                    </span>
                    <span className="inline-flex shrink-0 items-center gap-1.5 font-mono text-[11px] text-[#52525B]">
                      <span
                        className={`h-2 w-2 rounded-full ${
                          isValidPreset ? 'bg-[#047857]' : 'bg-[#B91C1C]'
                        }`}
                      />
                      {item.expectedStatus === 'valid'
                        ? 'EOK'
                        : item.expectedStatus === 'rejected-cbor'
                          ? 'EINVAL'
                          : 'EACCES'}
                    </span>
                  </div>
                  <span className="mt-1 truncate text-[12px] text-[#71717A]">{item.subsystem}</span>
                </button>
              );
            })}
          </div>

          {/* Primary asymmetric 2-column workbench split */}
          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-[1.22fr_0.98fr] lg:items-start">
            <WireDissector
              bytes={wireBytes}
              result={verifyResult}
              selectedOffset={selectedOffset}
              hoveredSpan={hoveredSpan}
              modifiedOffsets={modifiedOffsets}
              onSelectOffset={setSelectedOffset}
              onHoverOffset={handleHoverOffset}
              onFlipByte={handleFlipByte}
              onInjectIndefinite={handleInjectIndefinite}
              onResetFrame={handleResetFrame}
            />

            <div className="min-w-0 space-y-4">
              <ArenaGaugeCard result={verifyResult} />
              <RoundTripStudio
                result={verifyResult}
                jsonDraft={jsonDraft}
                onChangeJsonDraft={setJsonDraft}
                onEncodeAndSignJson={handleEncodeAndSignJson}
                onHoverSpan={setHoveredSpan}
                onSelectOffset={setSelectedOffset}
              />
            </div>
          </div>

          {/* Quiet scenario engineering note */}
          {scenario.attackNote && (
            <div className="mt-5 rounded-xl border border-[#E2DFD7] bg-[#FFFFFF] px-4 py-3 text-[12px] text-[#52525B]">
              <span className="font-semibold text-[#18181B]">Security rationale: </span>
              {scenario.attackNote}
            </div>
          )}
        </main>
      )}

      {activeView === 'codelab' && (
        <CodelabView
          completedIds={completedModules}
          onMarkComplete={(id) =>
            setCompletedModules((prev) => {
              const next = new Set(prev);
              next.add(id);
              return next;
            })
          }
          onOpenTargetFile={(filename) => {
            setTargetInitialFile(filename as TargetSourceFile['id']);
            handleSelectView('target');
          }}
        />
      )}

      {activeView === 'target' && <TargetSourceView initialFileId={targetInitialFile} />}

      <footer className="mt-10 border-t border-[#E2DFD7] bg-[#F7F6F2] py-4">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-2 px-4 text-[12px] text-[#71717A] sm:px-6">
          <span>QnxCborPort · MIT License · Zero-allocation C11 port for QNX Neutrino 8.0</span>
          <span className="font-mono tabular-nums">
            QCBOR_MAX_DEPTH=8 · QCBOR_ARENA_BYTES=2048 · RFC 8949 · RFC 9052
          </span>
        </div>
      </footer>
    </div>
  );
}
