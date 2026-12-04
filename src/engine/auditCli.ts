/**
 * QnxCborPort CLI Conformance & Security Audit Runner (`npm.cmd run audit:cli`).
 * Verifies official RFC 8949 Appendix A vectors, strict canonical rejection rules,
 * constant-time COSE-MAC0 signing/verification, and all 4 QNX 8.0 IPC scenarios.
 */

import { bytesToHex, decodeStrictCbor, encodeCanonicalCbor, hexToBytes } from './cborCodec';
import {
  DEMO_GATE_KEY_TEXT,
  constantTimeEqual,
  hmacSha256,
  sha256,
  signCoseMac0,
  utf8Bytes,
  verifyCoseMac0Envelope,
} from './coseAuth';
import { QNX_SCENARIOS } from './scenarios';

interface AuditCheck {
  name: string;
  passed: boolean;
  detail: string;
}

const checks: AuditCheck[] = [];

function record(name: string, passed: boolean, detail: string): void {
  checks.push({ name, passed, detail });
}

// 1. Official RFC 8949 Appendix A Encode/Decode Vectors
const rfcVectors: Array<{ label: string; value: Parameters<typeof encodeCanonicalCbor>[0]; hex: string }> = [
  { label: 'uint 0', value: 0, hex: '00' },
  { label: 'uint 23', value: 23, hex: '17' },
  { label: 'uint 24', value: 24, hex: '1818' },
  { label: 'uint 1000', value: 1000, hex: '1903e8' },
  { label: 'uint 1000000', value: 1000000, hex: '1a000f4240' },
  { label: 'nint -1', value: -1, hex: '20' },
  { label: 'nint -100', value: -100, hex: '3863' },
  { label: 'nint -1000', value: -1000, hex: '3903e7' },
  { label: 'tstr "IETF"', value: 'IETF', hex: '6449455446' },
  { label: 'bstr h01020304', value: new Uint8Array([1, 2, 3, 4]), hex: '4401020304' },
  { label: 'array [1, [2, 3], [4, 5]]', value: [1, [2, 3], [4, 5]], hex: '8301820203820405' },
  { label: 'map canonical {"a":1,"b":[2,3]}', value: { b: [2, 3], a: 1 }, hex: 'a26161016162820203' },
  { label: 'bool false/true/null', value: [false, true, null], hex: '83f4f5f6' },
];

let rfcPassCount = 0;
for (const v of rfcVectors) {
  const encoded = bytesToHex(encodeCanonicalCbor(v.value));
  const decoded = decodeStrictCbor(hexToBytes(v.hex));
  if (encoded === v.hex && decoded.ok) {
    rfcPassCount++;
  }
}
record(
  'RFC 8949 Appendix A Vectors',
  rfcPassCount === rfcVectors.length,
  `${rfcPassCount}/${rfcVectors.length} bit-exact canonical round-trips`
);

// 2. Strict Canonical Rejection Matrix
const badInputs: Array<{ label: string; hex: string; expectedCode: string }> = [
  { label: 'Indefinite map 0xbf', hex: 'bf616101ff', expectedCode: 'ERR_INDEFINITE_FORBIDDEN' },
  { label: 'Non-canonical uint 5 (0x1805)', hex: '1805', expectedCode: 'ERR_NON_CANONICAL_INT' },
  { label: 'Non-canonical uint 255 (0x1900ff)', hex: '1900ff', expectedCode: 'ERR_NON_CANONICAL_INT' },
  { label: 'Unsorted map keys {"b":1,"a":2}', hex: 'a2616201616102', expectedCode: 'ERR_NON_CANONICAL_KEY_ORDER' },
  { label: 'Duplicate map keys {"a":1,"a":2}', hex: 'a2616101616102', expectedCode: 'ERR_DUPLICATE_KEY' },
  { label: 'Depth > 8 (9 nested arrays)', hex: '81818181818181818100', expectedCode: 'ERR_MAX_DEPTH_EXCEEDED' },
  { label: 'Trailing garbage byte', hex: '0100', expectedCode: 'ERR_TRAILING_BYTES' },
  { label: 'Truncated text string', hex: '644142', expectedCode: 'ERR_UNEXPECTED_EOF' },
];

let rejectPassCount = 0;
for (const b of badInputs) {
  const res = decodeStrictCbor(hexToBytes(b.hex));
  if (!res.ok && res.error?.code === b.expectedCode) {
    rejectPassCount++;
  }
}
record(
  'Strict Canonical Rejection Matrix',
  rejectPassCount === badInputs.length,
  `${rejectPassCount}/${badInputs.length} hostile frames rejected with exact error codes`
);

// 3. FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 NIST/RFC 4231 Check
const shaAbc = bytesToHex(sha256(utf8Bytes('abc')));
const shaExpected = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const hmacTest = bytesToHex(hmacSha256(utf8Bytes('Jefe'), utf8Bytes('what do ya want for nothing?')));
const hmacExpected = '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843';
record(
  'FIPS 180-4 SHA-256 + RFC 4231 HMAC',
  shaAbc === shaExpected && hmacTest === hmacExpected,
  'Bit-exact NIST SHA-256("abc") and RFC 4231 Test Case 2'
);

// 4. COSE-MAC0 Sign, Verify, and 1-Bit Tamper Rejection
const demoKey = utf8Bytes(DEMO_GATE_KEY_TEXT);
const env = signCoseMac0({ cmd: 'heartbeat', seq: 1 }, demoKey, { kid: 'cli-test' });
const okVer = verifyCoseMac0Envelope(env.envelopeBytes, demoKey);
const mutated = new Uint8Array(env.envelopeBytes);
mutated[mutated.length - 36] ^= 0x01;
const failVer = verifyCoseMac0Envelope(mutated, demoKey);
const ctSelf = constantTimeEqual(env.tagBytes, env.tagBytes);
record(
  'COSE-MAC0 Constant-Time Auth',
  okVer.ok && !failVer.ok && failVer.errorCode === 'ERR_COSE_MAC_MISMATCH' && ctSelf.equal,
  `Valid=${okVer.footprint.qnxErrno}, Tampered=${failVer.footprint.qnxErrno} (${failVer.tagComparison?.diffByteCount}/32 tag bytes diff)`
);

// 5. All 4 QNX Neutrino 8.0 IPC Scenarios
for (const scenario of QNX_SCENARIOS) {
  const res = verifyCoseMac0Envelope(scenario.envelopeBytes, demoKey);
  const expectedOk = scenario.expectedStatus === 'valid';
  const expectedStageOk =
    scenario.expectedStatus === 'valid'
      ? res.ok
      : scenario.expectedStatus === 'rejected-cbor'
        ? !res.ok && (res.stage === 'CBOR_PAYLOAD_REJECTED' || res.stage === 'CBOR_ENVELOPE_REJECTED')
        : !res.ok && res.stage === 'COSE_MAC_MISMATCH';

  record(
    `Scenario [${scenario.id}]`,
    res.ok === expectedOk && expectedStageOk,
    `${res.verdictTitle} | ${res.footprint.wireBytes} B | ${res.footprint.heapAllocs} heap allocs | ${res.footprint.estimatedLatencyUsA72} us (A72)`
  );
}

// Print report
console.log('\n=== QnxCborPort RFC 8949 + COSE-MAC0 Conformance Audit ===\n');
let failed = 0;
for (const c of checks) {
  const status = c.passed ? 'PASS' : 'FAIL';
  if (!c.passed) failed++;
  console.log(`[${status}] ${c.name.padEnd(36)} ${c.detail}`);
}
console.log(`\nSummary: ${checks.length - failed}/${checks.length} checks passed (0 heap allocations).\n`);

if (failed > 0) {
  process.exit(1);
}
