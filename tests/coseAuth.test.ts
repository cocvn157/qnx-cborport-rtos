import { describe, expect, it } from 'vitest';
import { bytesToHex, encodeCanonicalCbor, hexToBytes } from '../src/engine/cborCodec';
import {
  COSE_ALG_HMAC_256_256,
  COSE_TAG_BYTES,
  DEMO_GATE_KEY_TEXT,
  buildMacStructure,
  constantTimeEqual,
  hmacSha256,
  sha256,
  signCoseMac0,
  utf8Bytes,
  verifyCoseMac0Envelope,
} from '../src/engine/coseAuth';

describe('FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256 primitives', () => {
  it('matches NIST FIPS 180-4 vector for empty input', () => {
    expect(bytesToHex(sha256(new Uint8Array(0)))).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
  });

  it('matches NIST FIPS 180-4 vector for "abc"', () => {
    expect(bytesToHex(sha256(utf8Bytes('abc')))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
  });

  it('matches NIST multi-block SHA-256 vector', () => {
    const msg = utf8Bytes('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq');
    expect(bytesToHex(sha256(msg))).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'
    );
  });

  it('matches RFC 4231 HMAC-SHA256 Test Case 1', () => {
    const key = hexToBytes('0b'.repeat(20));
    const data = utf8Bytes('Hi There');
    expect(bytesToHex(hmacSha256(key, data))).toBe(
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'
    );
  });

  it('matches RFC 4231 HMAC-SHA256 Test Case 2 (Jefe)', () => {
    expect(
      bytesToHex(hmacSha256(utf8Bytes('Jefe'), utf8Bytes('what do ya want for nothing?')))
    ).toBe('5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');
  });

  it('matches RFC 4231 HMAC-SHA256 Test Case 6 (>64-byte key)', () => {
    const key = hexToBytes('aa'.repeat(131));
    const data = utf8Bytes('Test Using Larger Than Block-Size Key - Hash Key First');
    expect(bytesToHex(hmacSha256(key, data))).toBe(
      '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'
    );
  });

  it('compares byte arrays in constant time with accurate diff counts', () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 9, 3, 8]);
    expect(constantTimeEqual(a, b)).toEqual({ equal: true, diffByteCount: 0, firstDiffIndex: -1 });
    expect(constantTimeEqual(a, c)).toEqual({ equal: false, diffByteCount: 2, firstDiffIndex: 1 });
    expect(constantTimeEqual(a, new Uint8Array([1, 2])).equal).toBe(false);
  });
});

describe('RFC 9052 COSE-MAC0 Signer, Verifier & QNX 8.0 Footprint', () => {
  const key = utf8Bytes(DEMO_GATE_KEY_TEXT);

  it('signs and verifies a Tag-17 COSE-MAC0 envelope with kid and alg=5', () => {
    const signed = signCoseMac0({ brake_kpa: 410, speed_kph: 84 }, key, { kid: 'adas-01' });
    expect(signed.envelopeBytes[0]).toBe(0xd1); // CBOR Tag 17
    expect(signed.tagBytes.length).toBe(COSE_TAG_BYTES);

    const verified = verifyCoseMac0Envelope(signed.envelopeBytes, key);
    expect(verified.ok).toBe(true);
    expect(verified.stage).toBe('OK');
    expect(verified.kid).toBe('adas-01');
    expect(verified.algId).toBe(COSE_ALG_HMAC_256_256);
    expect(verified.footprint.heapAllocs).toBe(0);
    expect(verified.footprint.qnxErrno).toBe('EOK (0)');
    expect(verified.footprint.totalUsedBytes).toBeLessThanOrEqual(2048);
    expect(verified.footprint.estimatedLatencyUsA72).toBeGreaterThan(0);
  });

  it('catches a single-bit payload tamper via constant-time HMAC-SHA256 verification', () => {
    const signed = signCoseMac0({ dose_ul: 250, seq: 11 }, key, { kid: 'pump-01' });
    const verifiedOrig = verifyCoseMac0Envelope(signed.envelopeBytes, key);
    const payloadStart = verifiedOrig.payloadStartOffset!;

    const tampered = new Uint8Array(signed.envelopeBytes);
    // Flip a value byte inside payload (last byte of payload is uint 11 -> 10, still valid CBOR)
    tampered[verifiedOrig.payloadEndOffset! - 1] ^= 0x01;
    expect(payloadStart).toBeGreaterThan(0);

    const res = verifyCoseMac0Envelope(tampered, key);
    expect(res.ok).toBe(false);
    expect(res.stage).toBe('COSE_MAC_MISMATCH');
    expect(res.errorCode).toBe('ERR_COSE_MAC_MISMATCH');
    expect(res.footprint.qnxErrno).toBe('EACCES (13)');
    expect(res.tagComparison?.equal).toBe(false);
    expect(res.tagComparison!.diffByteCount).toBeGreaterThan(0);
  });

  it('catches a single-bit tag tamper', () => {
    const signed = signCoseMac0({ ok: true }, key);
    const tampered = new Uint8Array(signed.envelopeBytes);
    tampered[tampered.length - 1] ^= 0x80;

    const res = verifyCoseMac0Envelope(tampered, key);
    expect(res.ok).toBe(false);
    expect(res.stage).toBe('COSE_MAC_MISMATCH');
    expect(res.tagComparison?.diffByteCount).toBe(1);
    expect(res.tagComparison?.firstDiffIndex).toBe(31);
  });

  it('rejects envelope verified with a mismatched key', () => {
    const signed = signCoseMac0({ seq: 99 }, key);
    const res = verifyCoseMac0Envelope(signed.envelopeBytes, utf8Bytes('wrong_demo_key_material'));
    expect(res.ok).toBe(false);
    expect(res.stage).toBe('COSE_MAC_MISMATCH');
  });

  it('binds external AAD cryptographically into MAC_structure', () => {
    const aad = utf8Bytes('qnx-channel-7');
    const signed = signCoseMac0({ seq: 5 }, key, { externalAad: aad });
    expect(verifyCoseMac0Envelope(signed.envelopeBytes, key, aad).ok).toBe(true);
    expect(verifyCoseMac0Envelope(signed.envelopeBytes, key, utf8Bytes('qnx-channel-8')).ok).toBe(
      false
    );
    const ms = buildMacStructure(signed.protectedBytes, signed.payloadBytes, aad);
    expect(ms.length).toBeGreaterThan(signed.payloadBytes.length);
  });

  it('rejects malformed outer CBOR before COSE processing', () => {
    const res = verifyCoseMac0Envelope(hexToBytes('bf616101ff'), key);
    expect(res.ok).toBe(false);
    expect(res.stage).toBe('CBOR_ENVELOPE_REJECTED');
    expect(res.errorCode).toBe('ERR_INDEFINITE_FORBIDDEN');
    expect(res.footprint.qnxErrno).toBe('EINVAL (22)');
  });

  it('rejects non-Tag-17 or wrong-arity COSE_Mac0 envelope structures', () => {
    const badTag = encodeCanonicalCbor({ __cborTag: 18, value: [1, 2, 3, 4] });
    expect(verifyCoseMac0Envelope(badTag, key).stage).toBe('COSE_STRUCTURE_REJECTED');

    const badArity = encodeCanonicalCbor({ __cborTag: 17, value: [new Uint8Array(0), {}] });
    expect(verifyCoseMac0Envelope(badArity, key).stage).toBe('COSE_STRUCTURE_REJECTED');
  });

  it('rejects non-canonical inner CBOR payload even when outer envelope is signed', () => {
    const badInner = hexToBytes('a2616201616102'); // Unsorted keys {"b":1,"a":2}
    const signed = signCoseMac0(badInner, key, { kid: 'bad-inner' });
    const res = verifyCoseMac0Envelope(signed.envelopeBytes, key);
    expect(res.ok).toBe(false);
    expect(res.stage).toBe('CBOR_PAYLOAD_REJECTED');
    expect(res.errorCode).toBe('ERR_NON_CANONICAL_KEY_ORDER');
    expect(res.footprint.qnxErrno).toBe('EINVAL (22)');
  });
});
