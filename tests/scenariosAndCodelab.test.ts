import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEMO_GATE_KEY_TEXT, utf8Bytes, verifyCoseMac0Envelope } from '../src/engine/coseAuth';
import { QNX_SCENARIOS, getScenarioById } from '../src/engine/scenarios';
import { CODELAB_MODULES } from '../src/engine/codelabData';

const KEY = utf8Bytes(DEMO_GATE_KEY_TEXT);

describe('QNX Neutrino 8.0 IPC Frame Scenarios', () => {
  it('provides exactly 4 distinct embedded IPC presets', () => {
    expect(QNX_SCENARIOS).toHaveLength(4);
    const ids = new Set(QNX_SCENARIOS.map((s) => s.id));
    expect(ids.size).toBe(4);
  });

  it('verifies ADAS CAN-to-HMI telemetry preset with 0 heap allocs', () => {
    const s = getScenarioById('adas-telemetry');
    const res = verifyCoseMac0Envelope(s.envelopeBytes, KEY);
    expect(res.ok).toBe(true);
    expect(res.kid).toBe('adas-ecu-01');
    expect(res.footprint.heapAllocs).toBe(0);
    expect(res.footprint.qnxErrno).toBe('EOK (0)');
  });

  it('verifies Surgical Actuator Dose preset within strict depth and arena bounds', () => {
    const s = getScenarioById('surgical-dose');
    const res = verifyCoseMac0Envelope(s.envelopeBytes, KEY);
    expect(res.ok).toBe(true);
    expect(res.kid).toBe('med-ctrl-02');
    expect(res.footprint.maxDepthObserved).toBeLessThanOrEqual(8);
    expect(res.footprint.totalUsedBytes).toBeLessThan(2048);
  });

  it('rejects Malformed Indefinite-Length Attack preset at exact inner byte offset', () => {
    const s = getScenarioById('malformed-attack');
    const res = verifyCoseMac0Envelope(s.envelopeBytes, KEY);
    expect(res.ok).toBe(false);
    expect(res.stage).toBe('CBOR_PAYLOAD_REJECTED');
    expect(res.errorCode).toBe('ERR_INDEFINITE_FORBIDDEN');
    expect(res.errorOffset).toBe(res.payloadStartOffset);
    expect(res.footprint.qnxErrno).toBe('EINVAL (22)');
  });

  it('rejects Tampered COSE-MAC0 preset via constant-time HMAC check (EACCES)', () => {
    const s = getScenarioById('tampered-cose');
    expect(s.tamperedByteOffset).toBeDefined();
    const res = verifyCoseMac0Envelope(s.envelopeBytes, KEY);
    expect(res.ok).toBe(false);
    expect(res.stage).toBe('COSE_MAC_MISMATCH');
    expect(res.errorCode).toBe('ERR_COSE_MAC_MISMATCH');
    expect(res.footprint.qnxErrno).toBe('EACCES (13)');
    expect(res.payloadDecode?.ok).toBe(true);
  });
});

describe('5-Module Interactive QNX 8.0 Codelab (#codelab)', () => {
  it('defines 5 sequential modules with unique IDs and valid verification checks', () => {
    expect(CODELAB_MODULES).toHaveLength(5);
    CODELAB_MODULES.forEach((mod, idx) => {
      expect(mod.stepNumber).toBe(idx + 1);
      expect(mod.title.length).toBeGreaterThan(10);
      expect(mod.codeSnippet.length).toBeGreaterThan(20);
      expect(mod.shellCommand.length).toBeGreaterThan(5);
      expect(mod.check.options.length).toBe(3);
      expect(mod.check.correctIndex).toBeGreaterThanOrEqual(0);
      expect(mod.check.correctIndex).toBeLessThan(mod.check.options.length);
      expect(mod.check.explanation.length).toBeGreaterThan(20);
    });
  });

  it('references existing files inside qnx_target/', () => {
    const root = resolve(process.cwd());
    for (const mod of CODELAB_MODULES) {
      const text = readFileSync(resolve(root, mod.targetFile), 'utf-8');
      expect(text.length).toBeGreaterThan(100);
    }
  });
});

describe('Authentic C11 QNX Neutrino 8.0 Target Port Audit (qnx_target/)', () => {
  const root = resolve(process.cwd(), 'qnx_target');
  const hSrc = readFileSync(resolve(root, 'qnx_cbor.h'), 'utf-8');
  const cSrc = readFileSync(resolve(root, 'qnx_cbor.c'), 'utf-8');
  const resmgrSrc = readFileSync(resolve(root, 'qnx_cbor_resmgr.c'), 'utf-8');
  const makefileSrc = readFileSync(resolve(root, 'Makefile'), 'utf-8');

  it('contains zero malloc/calloc/realloc/free calls across all C11 target sources', () => {
    for (const src of [hSrc, cSrc, resmgrSrc]) {
      const withoutComments = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
      expect(/\b(malloc|calloc|realloc|free)\s*\(/.test(withoutComments)).toBe(false);
    }
  });

  it('defines mandatory RFC 8949 safety bounds and constant-time COSE primitives in qnx_cbor.h/.c', () => {
    expect(hSrc).toContain('#define QCBOR_MAX_DEPTH         (8U)');
    expect(hSrc).toContain('#define QCBOR_ARENA_BYTES       (2048U)');
    expect(cSrc).toContain('QCBOR_ERR_INDEFINITE_FORBIDDEN');
    expect(cSrc).toContain('QCBOR_ERR_NON_CANONICAL_INT');
    expect(cSrc).toContain('QCBOR_ERR_BUFFER_OVERFLOW');
    expect(cSrc).toContain('qcbor_ct_memeq');
    expect(cSrc).toContain('qcbor_hmac_sha256');
  });

  it('implements QNX Neutrino 8.0 /dev/cbor_gate iofunc resource manager with ClockCycles()', () => {
    expect(resmgrSrc).toContain('/dev/cbor_gate');
    expect(resmgrSrc).toContain('dispatch_create()');
    expect(resmgrSrc).toContain('iofunc_attr_init');
    expect(resmgrSrc).toContain('resmgr_attach');
    expect(resmgrSrc).toContain('ClockCycles()');
    expect(resmgrSrc).toContain('DCMD_CBOR_GET_STATS');
  });

  it('provides QNX qcc cross-compilation targets for aarch64le and x86_64', () => {
    expect(makefileSrc).toContain('ARCH       ?= aarch64le');
    expect(makefileSrc).toContain('qcc');
    expect(makefileSrc).toContain('libqnxcbor.a');
    expect(makefileSrc).toContain('qnx_cbor_resmgr');
  });
});
