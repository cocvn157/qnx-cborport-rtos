import { describe, expect, it } from 'vitest';
import {
  QCBOR_ARENA_BYTES,
  QCBOR_MAX_DEPTH,
  bytesToHex,
  cborTag,
  cborValueToJsonDisplay,
  compareBytesLexicographic,
  decodeFloat16,
  decodeStrictCbor,
  encodeCanonicalCbor,
  hexToBytes,
} from '../src/engine/cborCodec';

describe('RFC 8949 Appendix A canonical encoding & decoding vectors', () => {
  const vectors: Array<[string, Parameters<typeof encodeCanonicalCbor>[0], string]> = [
    ['uint 0', 0, '00'],
    ['uint 1', 1, '01'],
    ['uint 10', 10, '0a'],
    ['uint 23', 23, '17'],
    ['uint 24', 24, '1818'],
    ['uint 25', 25, '1819'],
    ['uint 100', 100, '1864'],
    ['uint 1000', 1000, '1903e8'],
    ['uint 1000000', 1000000, '1a000f4240'],
    ['uint 1000000000000', 1000000000000, '1b000000e8d4a51000'],
    ['uint64 max', 18446744073709551615n, '1bffffffffffffffff'],
    ['nint -1', -1, '20'],
    ['nint -10', -10, '29'],
    ['nint -100', -100, '3863'],
    ['nint -1000', -1000, '3903e7'],
    ['nint -1000000000000', -1000000000000n, '3b000000e8d4a50fff'],
    ['simple false', false, 'f4'],
    ['simple true', true, 'f5'],
    ['simple null', null, 'f6'],
    ['simple undefined', undefined, 'f7'],
    ['empty bstr', new Uint8Array([]), '40'],
    ['bstr 01020304', new Uint8Array([1, 2, 3, 4]), '4401020304'],
    ['empty tstr', '', '60'],
    ['tstr "a"', 'a', '6161'],
    ['tstr "IETF"', 'IETF', '6449455446'],
    ['tstr UTF-8 u-umlaut', '\u00fc', '62c3bc'],
    ['tstr UTF-8 CJK water', '\u6c34', '63e6b0b4'],
    ['empty array', [], '80'],
    ['array [1, 2, 3]', [1, 2, 3], '83010203'],
    ['nested array [1, [2, 3], [4, 5]]', [1, [2, 3], [4, 5]], '8301820203820405'],
    ['empty map', {}, 'a0'],
    ['map {"a": 1, "b": [2, 3]}', { a: 1, b: [2, 3] }, 'a26161016162820203'],
    ['tag 17 COSE_Mac0 marker', cborTag(17, [1]), 'd18101'],
  ];

  for (const [label, value, expectedHex] of vectors) {
    it(`encodes and strictly decodes ${label} -> ${expectedHex}`, () => {
      const encoded = encodeCanonicalCbor(value);
      expect(bytesToHex(encoded)).toBe(expectedHex);

      const decoded = decodeStrictCbor(hexToBytes(expectedHex));
      expect(decoded.ok).toBe(true);
      expect(decoded.bytesConsumed).toBe(encoded.length);
      expect(decoded.annotations.length).toBe(encoded.length);
    });
  }

  it('encodes and decodes IEEE-754 float16, float32, and float64 canonical shortest forms', () => {
    expect(bytesToHex(encodeCanonicalCbor(1.5))).toBe('f93e00');
    expect(bytesToHex(encodeCanonicalCbor(-0))).toBe('f98000');
    expect(bytesToHex(encodeCanonicalCbor(1.1))).toBe('fb3ff199999999999a');
    expect(bytesToHex(encodeCanonicalCbor(Infinity))).toBe('f97c00');
    expect(decodeFloat16(0x3e00)).toBe(1.5);
    expect(decodeFloat16(0xfc00)).toBe(-Infinity);
    expect(Number.isNaN(decodeFloat16(0x7e00))).toBe(true);

    const f16 = decodeStrictCbor(hexToBytes('f93e00'), { enforceCanonicalFloat: true });
    expect(f16.ok).toBe(true);
    expect(f16.value).toBe(1.5);
  });

  it('sorts map keys in RFC 8949 Section 4.2.1 bytewise lexicographic order', () => {
    // Key "a" -> 61 61, "b" -> 61 62, "aa" -> 62 61 61
    // Bytewise order: 61 61 < 61 62 < 62 61 61
    const encoded = encodeCanonicalCbor({ aa: 1, b: 2, a: 3 });
    expect(bytesToHex(encoded)).toBe('a361610361620262616101');
    const decoded = decodeStrictCbor(encoded);
    expect(decoded.ok).toBe(true);
  });

  it('supports Map with integer keys (COSE header maps {1: 5})', () => {
    const m = new Map<number, number>([
      [4, 2],
      [1, 5],
    ]);
    const encoded = encodeCanonicalCbor(m);
    expect(bytesToHex(encoded)).toBe('a201050402');
    const decoded = decodeStrictCbor(encoded);
    expect(decoded.ok).toBe(true);
    expect(decoded.value instanceof Map).toBe(true);
    expect((decoded.value as Map<number, number>).get(1)).toBe(5);
  });
});

describe('Strict RFC 8949 canonical rejection rules', () => {
  it('rejects indefinite-length map (0xbf) with ERR_INDEFINITE_FORBIDDEN', () => {
    const res = decodeStrictCbor(hexToBytes('bf616101ff'));
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_INDEFINITE_FORBIDDEN');
    expect(res.error?.offset).toBe(0);
    expect(res.annotations[0].role).toBe('error');
  });

  it('rejects indefinite-length array (0x9f), bstr (0x5f), and tstr (0x7f)', () => {
    expect(decodeStrictCbor(hexToBytes('9f01ff')).error?.code).toBe('ERR_INDEFINITE_FORBIDDEN');
    expect(decodeStrictCbor(hexToBytes('5f4101ff')).error?.code).toBe('ERR_INDEFINITE_FORBIDDEN');
    expect(decodeStrictCbor(hexToBytes('7f6161ff')).error?.code).toBe('ERR_INDEFINITE_FORBIDDEN');
  });

  it('rejects reserved additional info values 28, 29, 30', () => {
    expect(decodeStrictCbor(hexToBytes('1c')).error?.code).toBe('ERR_RESERVED_AI');
    expect(decodeStrictCbor(hexToBytes('1d')).error?.code).toBe('ERR_RESERVED_AI');
    expect(decodeStrictCbor(hexToBytes('1e')).error?.code).toBe('ERR_RESERVED_AI');
  });

  it('rejects non-canonical integer encodings across 1, 2, 4, and 8 byte forms', () => {
    expect(decodeStrictCbor(hexToBytes('1805')).error?.code).toBe('ERR_NON_CANONICAL_INT');
    expect(decodeStrictCbor(hexToBytes('1817')).error?.code).toBe('ERR_NON_CANONICAL_INT');
    expect(decodeStrictCbor(hexToBytes('1900ff')).error?.code).toBe('ERR_NON_CANONICAL_INT');
    expect(decodeStrictCbor(hexToBytes('1a0000ffff')).error?.code).toBe('ERR_NON_CANONICAL_INT');
    expect(decodeStrictCbor(hexToBytes('1b00000000ffffffff')).error?.code).toBe(
      'ERR_NON_CANONICAL_INT'
    );
    expect(decodeStrictCbor(hexToBytes('f814')).error?.code).toBe('ERR_NON_CANONICAL_INT');
  });

  it('rejects out-of-order map keys at the exact offending key offset', () => {
    // {"b": 1, "a": 2} -> a2 61 62 01 61 61 02
    const res = decodeStrictCbor(hexToBytes('a2616201616102'));
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_NON_CANONICAL_KEY_ORDER');
    expect(res.error?.offset).toBe(4);
  });

  it('rejects duplicate map keys', () => {
    const res = decodeStrictCbor(hexToBytes('a2616101616102'));
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_DUPLICATE_KEY');
    expect(res.error?.offset).toBe(4);
  });

  it('enforces QCBOR_MAX_DEPTH = 8 (allows depth 8, rejects depth 9)', () => {
    // Depth 8: 8 nested 1-element arrays wrapping uint 0 (root is depth 0, leaf uint 0 is depth 8)
    const depth8 = hexToBytes('81'.repeat(QCBOR_MAX_DEPTH) + '00');
    const okRes = decodeStrictCbor(depth8);
    expect(okRes.ok).toBe(true);
    expect(okRes.maxDepthReached).toBe(QCBOR_MAX_DEPTH);

    // Depth 9: 9 nested arrays wrapping uint 0 -> leaf is at depth 9 > 8
    const depth9 = hexToBytes('81'.repeat(QCBOR_MAX_DEPTH + 1) + '00');
    const failRes = decodeStrictCbor(depth9);
    expect(failRes.ok).toBe(false);
    expect(failRes.error?.code).toBe('ERR_MAX_DEPTH_EXCEEDED');
    expect(failRes.error?.offset).toBe(QCBOR_MAX_DEPTH + 1);
  });

  it('enforces QCBOR_ARENA_BYTES = 2048 overflow guard', () => {
    const oversized = new Uint8Array(QCBOR_ARENA_BYTES + 1);
    const res = decodeStrictCbor(oversized);
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_BUFFER_OVERFLOW');
  });

  it('rejects empty buffers and truncated payloads', () => {
    expect(decodeStrictCbor(new Uint8Array(0)).error?.code).toBe('ERR_UNEXPECTED_EOF');
    expect(decodeStrictCbor(hexToBytes('18')).error?.code).toBe('ERR_UNEXPECTED_EOF');
    expect(decodeStrictCbor(hexToBytes('1901')).error?.code).toBe('ERR_UNEXPECTED_EOF');
    expect(decodeStrictCbor(hexToBytes('644142')).error?.code).toBe('ERR_UNEXPECTED_EOF');
    expect(decodeStrictCbor(hexToBytes('440102')).error?.code).toBe('ERR_UNEXPECTED_EOF');
    expect(decodeStrictCbor(hexToBytes('8201')).error?.code).toBe('ERR_UNEXPECTED_EOF');
  });

  it('rejects trailing garbage bytes after root CBOR item', () => {
    const res = decodeStrictCbor(hexToBytes('01dead'));
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_TRAILING_BYTES');
    expect(res.error?.offset).toBe(1);
    expect(res.annotations[1].role).toBe('error');
    expect(res.annotations[2].role).toBe('trailing');
  });

  it('rejects invalid UTF-8 sequences in Major 3 text strings', () => {
    const res = decodeStrictCbor(hexToBytes('62c328'));
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_INVALID_UTF8');
  });

  it('rejects non-canonical float32 when value fits in float16 if strict float enabled', () => {
    // 1.5 encoded as float32 (fa 3f c0 00 00) instead of float16 (f9 3e 00)
    const res = decodeStrictCbor(hexToBytes('fa3fc00000'), { enforceCanonicalFloat: true });
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_NON_CANONICAL_FLOAT');
  });

  it('rejects unsupported Major 7 simple values (e.g. AI=5)', () => {
    const res = decodeStrictCbor(hexToBytes('e5'));
    expect(res.ok).toBe(false);
    expect(res.error?.code).toBe('ERR_UNSUPPORTED_SIMPLE');
  });

  it('annotates every byte offset accurately and supports JSON display conversion', () => {
    const buf = encodeCanonicalCbor({ k: 42, raw: new Uint8Array([0xab, 0xcd]) });
    const res = decodeStrictCbor(buf);
    expect(res.ok).toBe(true);
    expect(res.annotations.every((a, i) => a.offset === i && a.binary.length === 8)).toBe(true);
    expect(compareBytesLexicographic(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBeLessThan(0);
    const jsonView = cborValueToJsonDisplay(res.value!) as Record<string, unknown>;
    expect(jsonView.k).toBe(42);
    expect(jsonView.raw).toBe("h'abcd'");
  });
});
