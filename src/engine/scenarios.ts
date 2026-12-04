/**
 * Four QNX Neutrino 8.0 Embedded IPC Frame Presets for /dev/cbor_gate.
 */

import { CborValue, encodeCanonicalCbor } from './cborCodec';
import { DEMO_GATE_KEY_TEXT, signCoseMac0, utf8Bytes } from './coseAuth';

export type ScenarioId =
  | 'adas-telemetry'
  | 'surgical-dose'
  | 'malformed-attack'
  | 'tampered-cose';

export interface QnxFrameScenario {
  id: ScenarioId;
  shortTitle: string;
  title: string;
  subsystem: string;
  kid: string;
  expectedStatus: 'valid' | 'rejected-cbor' | 'rejected-mac';
  summary: string;
  ipcRoute: string;
  sampleJsonPayload: Record<string, CborValue>;
  envelopeBytes: Uint8Array;
  tamperedByteOffset?: number;
  attackNote?: string;
}

const DEMO_KEY_BYTES = utf8Bytes(DEMO_GATE_KEY_TEXT);

function buildAdasScenario(): QnxFrameScenario {
  const payload: Record<string, CborValue> = {
    veh_id: 'QNX-ADAS-04',
    speed_kph: 84,
    steer_mdeg: -1450,
    brake_kpa: 410,
    aeb_armed: true,
    ts_us: 1733284910420,
    radar_targets: [
      { id: 1, dist_cm: 2480, rel_cms: -310 },
      { id: 2, dist_cm: 4920, rel_cms: 45 },
    ],
  };

  const signed = signCoseMac0(payload, DEMO_KEY_BYTES, { kid: 'adas-ecu-01' });

  return {
    id: 'adas-telemetry',
    shortTitle: 'ADAS CAN-to-HMI',
    title: 'ADAS CAN-to-HMI vehicle telemetry frame',
    subsystem: 'Automotive · QNX OS for Safety 8.0',
    kid: 'adas-ecu-01',
    expectedStatus: 'valid',
    summary:
      'Deterministic RFC 8949 vehicle kinematics and radar track packet sent from CAN gateway to HMI cluster over MsgSend -> /dev/cbor_gate.',
    ipcRoute: 'can_gw_proc -> MsgSend() -> /dev/cbor_gate -> hmi_cluster',
    sampleJsonPayload: payload,
    envelopeBytes: signed.envelopeBytes,
  };
}

function buildSurgicalScenario(): QnxFrameScenario {
  const payload: Record<string, CborValue> = {
    actuator: 'infusion-pump-b2',
    cmd: 'bolus_step',
    dose_ul: 250,
    flow_ul_s: 15,
    pressure_cap_kpa: 120,
    interlock: true,
    seq: 4097,
    fault: null,
  };

  const signed = signCoseMac0(payload, DEMO_KEY_BYTES, { kid: 'med-ctrl-02' });

  return {
    id: 'surgical-dose',
    shortTitle: 'Surgical actuator',
    title: 'Surgical actuator dose command',
    subsystem: 'Medical IEC 62304 · QNX 8.0',
    kid: 'med-ctrl-02',
    expectedStatus: 'valid',
    summary:
      'Fixed-point microliter dosing command with bounded nesting depth (2/8), canonical bytewise key sorting, and constant-time COSE-MAC0 verification.',
    ipcRoute: 'clinician_ui -> MsgSend() -> /dev/cbor_gate -> pump_servo',
    sampleJsonPayload: payload,
    envelopeBytes: signed.envelopeBytes,
  };
}

function buildMalformedAttackScenario(): QnxFrameScenario {
  // Craft a hostile inner payload that starts with indefinite-length map marker 0xBF
  // followed by a non-canonical 2-byte integer 0x18 0x07 (value 7 over-encoded) and break 0xFF.
  // Wrap it inside a syntactically valid COSE_Mac0 outer envelope so the dissector shows
  // /dev/cbor_gate rejecting the exact hostile byte inside the payload before MAC execution.
  const hostilePayload = new Uint8Array([
    0xbf, // Indefinite-length map (AI=31) -> ERR_INDEFINITE_FORBIDDEN
    0x63, 0x63, 0x6d, 0x64, // "cmd"
    0x18, 0x07, // Non-canonical uint 7 (should be 0x07)
    0x63, 0x73, 0x65, 0x71, // "seq"
    0x19, 0x00, 0x20, // Non-canonical uint 32 (should be 0x18 0x20)
    0xff, // Break stop code
  ]);

  const signed = signCoseMac0(hostilePayload, DEMO_KEY_BYTES, { kid: 'fuzz-node-99' });

  return {
    id: 'malformed-attack',
    shortTitle: 'Malformed attack',
    title: 'Malformed indefinite-length and non-canonical attack frame',
    subsystem: 'Parser hardening · RFC 8949 §4.2',
    kid: 'fuzz-node-99',
    expectedStatus: 'rejected-cbor',
    summary:
      'Hostile wire payload injects indefinite-length map marker 0xbf and over-encoded integer 0x18 0x07. Zero-alloc parser halts at the exact offending offset with EINVAL.',
    ipcRoute: 'untrusted_can_peer -> /dev/cbor_gate -> REJECTED (EINVAL)',
    sampleJsonPayload: {
      note: 'Raw hostile bytes: bf 63 636d64 18 07 63 736571 19 00 20 ff',
      cmd: 7,
      seq: 32,
    },
    envelopeBytes: signed.envelopeBytes,
    attackNote:
      'Even with a validly computed outer COSE tag, /dev/cbor_gate rejects non-canonical inner CBOR before trusting payload fields, blocking parser-differential malleability attacks.',
  };
}

function buildTamperedCoseScenario(): QnxFrameScenario {
  const payload: Record<string, CborValue> = {
    actuator: 'brake-modulator-fl',
    cmd: 'apply_hold',
    brake_kpa: 420,
    channel: 2,
    interlock: true,
    seq: 8821,
  };

  const canonicalPayload = encodeCanonicalCbor(payload);
  const signed = signCoseMac0(canonicalPayload, DEMO_KEY_BYTES, { kid: 'chassis-ecu-03' });

  // Locate the encoded uint 420 (0x19 0x01 0xa4) inside the signed envelope and tamper 0x01 -> 0x09 (+2048 kPa)
  const tampered = new Uint8Array(signed.envelopeBytes);
  let flipOffset = -1;
  for (let i = 0; i < tampered.length - 2; i++) {
    if (tampered[i] === 0x19 && tampered[i + 1] === 0x01 && tampered[i + 2] === 0xa4) {
      flipOffset = i + 1;
      tampered[flipOffset] ^= 0x08; // Mutates 420 kPa (0x01a4) into 2468 kPa (0x09a4) while remaining 100% valid CBOR!
      break;
    }
  }

  return {
    id: 'tampered-cose',
    shortTitle: 'Tampered COSE-MAC0',
    title: 'Tampered COSE-MAC0 payload in transit',
    subsystem: 'IPC integrity · RFC 9052 §6.3',
    kid: 'chassis-ecu-03',
    expectedStatus: 'rejected-mac',
    summary:
      'Single-bit flip mutates brake_kpa from 420 to 2468 while preserving valid canonical CBOR syntax. Constant-time HMAC-SHA256 catches the forgery and returns EACCES.',
    ipcRoute: 'compromised_bus -> /dev/cbor_gate -> REJECTED (EACCES)',
    sampleJsonPayload: payload,
    envelopeBytes: tampered,
    tamperedByteOffset: flipOffset >= 0 ? flipOffset : undefined,
    attackNote:
      'Byte offset 0x' +
      (flipOffset >= 0 ? flipOffset.toString(16).padStart(2, '0') : '00') +
      ' was XORed with 0x08 in transit, silently altering brake_kpa from 420 to 2468. Constant-time qcbor_ct_memeq() rejects the envelope without timing leakage.',
  };
}

export const QNX_SCENARIOS: QnxFrameScenario[] = [
  buildAdasScenario(),
  buildSurgicalScenario(),
  buildMalformedAttackScenario(),
  buildTamperedCoseScenario(),
];

export function getScenarioById(id: ScenarioId): QnxFrameScenario {
  return QNX_SCENARIOS.find((s) => s.id === id) ?? QNX_SCENARIOS[0];
}
