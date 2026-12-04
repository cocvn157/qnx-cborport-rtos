/**
 * Pure TypeScript Bit-Exact RFC 8949 Deterministic CBOR Encoder & Strict Decoder.
 * Mirrors qnx_target/qnx_cbor.c (QCBOR_MAX_DEPTH = 8, QCBOR_ARENA_BYTES = 2048).
 */

export const QCBOR_MAX_DEPTH = 8;
export const QCBOR_ARENA_BYTES = 2048;

export type CborMajorType = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7;

export const MAJOR_TYPE_NAMES: Record<CborMajorType, string> = {
  0: 'uint (Major 0)',
  1: 'nint (Major 1)',
  2: 'bstr (Major 2)',
  3: 'tstr (Major 3)',
  4: 'array (Major 4)',
  5: 'map (Major 5)',
  6: 'tag (Major 6)',
  7: 'simple/float (Major 7)',
};

export const MAJOR_TYPE_SHORT: Record<CborMajorType, string> = {
  0: 'UINT',
  1: 'NINT',
  2: 'BSTR',
  3: 'TSTR',
  4: 'ARRAY',
  5: 'MAP',
  6: 'TAG',
  7: 'SIMPLE',
};

export type CborErrorCode =
  | 'ERR_BUFFER_OVERFLOW'
  | 'ERR_UNEXPECTED_EOF'
  | 'ERR_INDEFINITE_FORBIDDEN'
  | 'ERR_RESERVED_AI'
  | 'ERR_NON_CANONICAL_INT'
  | 'ERR_MAX_DEPTH_EXCEEDED'
  | 'ERR_NON_CANONICAL_KEY_ORDER'
  | 'ERR_DUPLICATE_KEY'
  | 'ERR_TRAILING_BYTES'
  | 'ERR_INVALID_UTF8'
  | 'ERR_UNSUPPORTED_SIMPLE'
  | 'ERR_NON_CANONICAL_FLOAT'
  | 'ERR_INVALID_ARG';

export interface CborTaggedValue {
  readonly __cborTag: number;
  readonly value: CborValue;
}

export type CborMapEntries = Map<CborValue, CborValue>;

export type CborValue =
  | number
  | bigint
  | string
  | boolean
  | null
  | undefined
  | Uint8Array
  | CborValue[]
  | CborTaggedValue
  | CborMapEntries
  | { [key: string]: CborValue };

export function cborTag(tag: number, value: CborValue): CborTaggedValue {
  return { __cborTag: tag, value };
}

export function isCborTagged(v: unknown): v is CborTaggedValue {
  return (
    typeof v === 'object' &&
    v !== null &&
    '__cborTag' in v &&
    typeof (v as CborTaggedValue).__cborTag === 'number' &&
    'value' in v
  );
}

export type ByteRole = 'header' | 'arg' | 'payload' | 'cose-tag' | 'error' | 'trailing' | 'unparsed';

export interface ByteAnnotation {
  offset: number;
  byte: number;
  hex: string;
  binary: string;
  role: ByteRole;
  majorType: CborMajorType | null;
  additionalInfo: number | null;
  nodeId: string | null;
  path: string;
  label: string;
  rfcNote: string;
}

export interface CborAstNode {
  id: string;
  path: string;
  depth: number;
  majorType: CborMajorType;
  additionalInfo: number;
  headerStart: number;
  argStart: number;
  argEnd: number;
  payloadStart: number;
  end: number;
  rawArg: string;
  summary: string;
  rfcNote: string;
  value: CborValue;
  children?: CborAstNode[];
  entries?: Array<{ key: CborAstNode; value: CborAstNode }>;
}

export interface CborDecodeError {
  code: CborErrorCode;
  message: string;
  offset: number;
  expected?: string;
  actual?: string;
}

export interface CborDecodeOptions {
  maxDepth?: number;
  maxArenaBytes?: number;
  enforceCanonicalKeys?: boolean;
  enforceCanonicalFloat?: boolean;
  allowTrailing?: boolean;
  baseOffset?: number;
  rootPath?: string;
}

export interface CborDecodeResult {
  ok: boolean;
  value?: CborValue;
  ast?: CborAstNode;
  annotations: ByteAnnotation[];
  nodes: CborAstNode[];
  totalBytes: number;
  bytesConsumed: number;
  maxDepthReached: number;
  itemCount: number;
  error?: CborDecodeError;
}

const utf8Encoder = new TextEncoder();
const utf8DecoderStrict = new TextDecoder('utf-8', { fatal: true });

export function toHexByte(b: number): string {
  return (b & 0xff).toString(16).padStart(2, '0');
}

export function toBinaryByte(b: number): string {
  return (b & 0xff).toString(2).padStart(8, '0');
}

export function bytesToHex(bytes: Uint8Array, separator = ''): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push(toHexByte(bytes[i]));
  }
  return parts.join(separator);
}

export function hexToBytes(hex: string): Uint8Array {
  const cleaned = hex.replace(/[\s:_-]/g, '');
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cleaned)) {
    throw new Error('Invalid hexadecimal string');
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * RFC 8949 Section 4.2.1 bytewise lexicographic comparison of encoded CBOR byte sequences.
 */
export function compareBytesLexicographic(a: Uint8Array, b: Uint8Array): number {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

/* =========================================================================
 * IEEE-754 Half-Precision (binary16) Helpers for RFC 8949 Appendix A
 * ========================================================================= */
export function decodeFloat16(bits: number): number {
  const sign = (bits & 0x8000) ? -1 : 1;
  const exp = (bits >> 10) & 0x1f;
  const frac = bits & 0x03ff;
  if (exp === 0) {
    return sign * Math.pow(2, -14) * (frac / 1024);
  }
  if (exp === 0x1f) {
    return frac === 0 ? sign * Infinity : NaN;
  }
  return sign * Math.pow(2, exp - 15) * (1 + frac / 1024);
}

function encodeFloat16IfExact(val: number): number | null {
  if (Number.isNaN(val)) {
    return 0x7e00;
  }
  if (val === Infinity) {
    return 0x7c00;
  }
  if (val === -Infinity) {
    return 0xfc00;
  }
  if (Object.is(val, 0)) {
    return 0x0000;
  }
  if (Object.is(val, -0)) {
    return 0x8000;
  }
  const f32Buf = new ArrayBuffer(4);
  const f32View = new DataView(f32Buf);
  f32View.setFloat32(0, val, false);
  const x = f32View.getUint32(0, false);
  const sign = (x >> 16) & 0x8000;
  const exp32 = ((x >> 23) & 0xff) - 127;
  const frac32 = x & 0x007fffff;

  let bits: number;
  if (exp32 < -24 || exp32 > 15) {
    return null;
  } else if (exp32 < -14) {
    const shift = -14 - exp32;
    const mant = 0x00800000 | frac32;
    if ((mant & ((1 << (13 + shift)) - 1)) !== 0) {
      return null;
    }
    bits = sign | (mant >> (13 + shift));
  } else {
    if ((frac32 & 0x1fff) !== 0) {
      return null;
    }
    bits = sign | ((exp32 + 15) << 10) | (frac32 >> 13);
  }

  return Object.is(decodeFloat16(bits), val) ? bits : null;
}

function encodeFloatCanonical(val: number, out: number[]): void {
  const f16 = encodeFloat16IfExact(val);
  if (f16 !== null) {
    out.push(0xf9, (f16 >> 8) & 0xff, f16 & 0xff);
    return;
  }
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setFloat32(0, val, false);
  if (Object.is(view.getFloat32(0, false), val)) {
    out.push(0xfa, view.getUint8(0), view.getUint8(1), view.getUint8(2), view.getUint8(3));
    return;
  }
  view.setFloat64(0, val, false);
  out.push(
    0xfb,
    view.getUint8(0),
    view.getUint8(1),
    view.getUint8(2),
    view.getUint8(3),
    view.getUint8(4),
    view.getUint8(5),
    view.getUint8(6),
    view.getUint8(7)
  );
}

/* =========================================================================
 * RFC 8949 Section 4.2 Deterministic Encoder
 * ========================================================================= */
function pushHead(out: number[], mt: CborMajorType, arg: bigint): void {
  const hi = (mt & 0x07) << 5;
  if (arg < 0n) {
    throw new Error('CBOR head argument cannot be negative');
  }
  if (arg < 24n) {
    out.push(hi | Number(arg));
  } else if (arg <= 0xffn) {
    out.push(hi | 24, Number(arg));
  } else if (arg <= 0xffffn) {
    const n = Number(arg);
    out.push(hi | 25, (n >> 8) & 0xff, n & 0xff);
  } else if (arg <= 0xffffffffn) {
    const n = Number(arg);
    out.push(hi | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  } else if (arg <= 0xffffffffffffffffn) {
    out.push(
      hi | 27,
      Number((arg >> 56n) & 0xffn),
      Number((arg >> 48n) & 0xffn),
      Number((arg >> 40n) & 0xffn),
      Number((arg >> 32n) & 0xffn),
      Number((arg >> 24n) & 0xffn),
      Number((arg >> 16n) & 0xffn),
      Number((arg >> 8n) & 0xffn),
      Number(arg & 0xffn)
    );
  } else {
    throw new Error('Integer exceeds 64-bit CBOR range');
  }
}

function encodeValueInto(value: CborValue, out: number[], depth: number): void {
  if (depth > QCBOR_MAX_DEPTH) {
    throw new Error(`ERR_MAX_DEPTH_EXCEEDED: nesting depth ${depth} exceeds QCBOR_MAX_DEPTH (${QCBOR_MAX_DEPTH})`);
  }

  if (value === null) {
    out.push(0xf6);
    return;
  }
  if (value === undefined) {
    out.push(0xf7);
    return;
  }
  if (typeof value === 'boolean') {
    out.push(value ? 0xf5 : 0xf4);
    return;
  }
  if (typeof value === 'bigint') {
    if (value >= 0n) {
      pushHead(out, 0, value);
    } else {
      pushHead(out, 1, -1n - value);
    }
    return;
  }
  if (typeof value === 'number') {
    if (Number.isInteger(value) && !Object.is(value, -0) && Number.isSafeInteger(value)) {
      if (value >= 0) {
        pushHead(out, 0, BigInt(value));
      } else {
        pushHead(out, 1, BigInt(-1 - value));
      }
    } else {
      encodeFloatCanonical(value, out);
    }
    return;
  }
  if (typeof value === 'string') {
    const utf8 = utf8Encoder.encode(value);
    pushHead(out, 3, BigInt(utf8.length));
    for (let i = 0; i < utf8.length; i++) {
      out.push(utf8[i]);
    }
    return;
  }
  if (value instanceof Uint8Array) {
    pushHead(out, 2, BigInt(value.length));
    for (let i = 0; i < value.length; i++) {
      out.push(value[i]);
    }
    return;
  }
  if (Array.isArray(value)) {
    pushHead(out, 4, BigInt(value.length));
    for (let i = 0; i < value.length; i++) {
      encodeValueInto(value[i], out, depth + 1);
    }
    return;
  }
  if (isCborTagged(value)) {
    pushHead(out, 6, BigInt(value.__cborTag));
    encodeValueInto(value.value, out, depth + 1);
    return;
  }
  if (value instanceof Map) {
    const encodedPairs: Array<{ kBytes: Uint8Array; vBytes: Uint8Array }> = [];
    for (const [k, v] of value.entries()) {
      const kOut: number[] = [];
      const vOut: number[] = [];
      encodeValueInto(k, kOut, depth + 1);
      encodeValueInto(v, vOut, depth + 1);
      encodedPairs.push({ kBytes: new Uint8Array(kOut), vBytes: new Uint8Array(vOut) });
    }
    encodedPairs.sort((a, b) => compareBytesLexicographic(a.kBytes, b.kBytes));
    pushHead(out, 5, BigInt(encodedPairs.length));
    for (const pair of encodedPairs) {
      for (let i = 0; i < pair.kBytes.length; i++) out.push(pair.kBytes[i]);
      for (let i = 0; i < pair.vBytes.length; i++) out.push(pair.vBytes[i]);
    }
    return;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value);
    const encodedPairs: Array<{ kBytes: Uint8Array; vBytes: Uint8Array }> = [];
    for (const k of keys) {
      const kOut: number[] = [];
      const vOut: number[] = [];
      encodeValueInto(k, kOut, depth + 1);
      encodeValueInto(value[k], vOut, depth + 1);
      encodedPairs.push({ kBytes: new Uint8Array(kOut), vBytes: new Uint8Array(vOut) });
    }
    // RFC 8949 Section 4.2.1 bytewise lexicographic sorting of deterministic key encodings
    encodedPairs.sort((a, b) => compareBytesLexicographic(a.kBytes, b.kBytes));
    pushHead(out, 5, BigInt(encodedPairs.length));
    for (const pair of encodedPairs) {
      for (let i = 0; i < pair.kBytes.length; i++) out.push(pair.kBytes[i]);
      for (let i = 0; i < pair.vBytes.length; i++) out.push(pair.vBytes[i]);
    }
    return;
  }

  throw new Error(`Unsupported CBOR value type: ${typeof value}`);
}

export function encodeCanonicalCbor(value: CborValue): Uint8Array {
  const out: number[] = [];
  encodeValueInto(value, out, 0);
  return new Uint8Array(out);
}

/* =========================================================================
 * Strict Canonical Decoder with Per-Byte Offset Annotations & AST
 * ========================================================================= */
function makeBaseAnnotations(bytes: Uint8Array, baseOffset: number): ByteAnnotation[] {
  const arr: ByteAnnotation[] = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    arr[i] = {
      offset: baseOffset + i,
      byte: bytes[i],
      hex: toHexByte(bytes[i]),
      binary: toBinaryByte(bytes[i]),
      role: 'unparsed',
      majorType: null,
      additionalInfo: null,
      nodeId: null,
      path: '$',
      label: 'Unparsed byte',
      rfcNote: 'Parser halted before reaching this offset',
    };
  }
  return arr;
}

function formatScalarSummary(mt: CborMajorType, val: CborValue): string {
  if (mt === 0 || mt === 1) return String(val);
  if (mt === 2 && val instanceof Uint8Array) {
    const preview = bytesToHex(val.slice(0, 6));
    return `h'${preview}${val.length > 6 ? '...' : ''}' (${val.length} B)`;
  }
  if (mt === 3 && typeof val === 'string') {
    const clipped = val.length > 28 ? `${val.slice(0, 28)}...` : val;
    return `"${clipped}"`;
  }
  if (mt === 7) {
    if (val === null) return 'null';
    if (val === undefined) return 'undefined';
    if (typeof val === 'boolean') return val ? 'true' : 'false';
    return String(val);
  }
  return String(val);
}

function describeHeadRfcNote(mt: CborMajorType, ai: number, arg: bigint): string {
  const aiDesc =
    ai < 24
      ? `inline 5-bit argument (${ai})`
      : ai === 24
        ? '1-byte uint8 argument follows'
        : ai === 25
          ? mt === 7
            ? 'IEEE-754 half-precision float16'
            : '2-byte big-endian uint16 argument follows'
          : ai === 26
            ? mt === 7
              ? 'IEEE-754 single-precision float32'
              : '4-byte big-endian uint32 argument follows'
            : mt === 7
              ? 'IEEE-754 double-precision float64'
              : '8-byte big-endian uint64 argument follows';
  return `RFC 8949 ${MAJOR_TYPE_NAMES[mt]}, AI=${ai} (${aiDesc}), arg=${arg.toString()}`;
}

export function decodeStrictCbor(
  bytes: Uint8Array,
  options: CborDecodeOptions = {}
): CborDecodeResult {
  const maxDepth = options.maxDepth ?? QCBOR_MAX_DEPTH;
  const maxArenaBytes = options.maxArenaBytes ?? QCBOR_ARENA_BYTES;
  const enforceCanonicalKeys = options.enforceCanonicalKeys ?? true;
  const enforceCanonicalFloat = options.enforceCanonicalFloat ?? false;
  const allowTrailing = options.allowTrailing ?? false;
  const baseOffset = options.baseOffset ?? 0;
  const rootPath = options.rootPath ?? '$';

  const annotations = makeBaseAnnotations(bytes, baseOffset);
  const nodes: CborAstNode[] = [];
  let pos = 0;
  let maxDepthReached = 0;
  let itemCount = 0;
  let nodeSeq = 0;

  const fail = (
    code: CborErrorCode,
    message: string,
    localOffset: number,
    expected?: string,
    actual?: string
  ): CborDecodeResult => {
    const safeIdx = Math.min(Math.max(0, localOffset), Math.max(0, bytes.length - 1));
    if (bytes.length > 0 && safeIdx < annotations.length) {
      annotations[safeIdx] = {
        ...annotations[safeIdx],
        role: 'error',
        label: code,
        rfcNote: message,
      };
    }
    return {
      ok: false,
      annotations,
      nodes,
      totalBytes: bytes.length,
      bytesConsumed: pos,
      maxDepthReached,
      itemCount,
      error: {
        code,
        message,
        offset: baseOffset + localOffset,
        expected,
        actual,
      },
    };
  };

  if (bytes.length === 0) {
    return fail('ERR_UNEXPECTED_EOF', 'Empty CBOR input buffer (0 bytes).', 0, '>= 1 byte', '0 bytes');
  }
  if (bytes.length > maxArenaBytes) {
    return fail(
      'ERR_BUFFER_OVERFLOW',
      `Frame size ${bytes.length} B exceeds QCBOR_ARENA_BYTES (${maxArenaBytes} B).`,
      maxArenaBytes,
      `<= ${maxArenaBytes} B`,
      `${bytes.length} B`
    );
  }

  class ParseAbort extends Error {
    result: CborDecodeResult;
    constructor(result: CborDecodeResult) {
      super(result.error?.message ?? 'CBOR parse error');
      this.result = result;
    }
  }

  const readItem = (depth: number, path: string): CborAstNode => {
    if (depth > maxDepth) {
      throw new ParseAbort(
        fail(
          'ERR_MAX_DEPTH_EXCEEDED',
          `Nesting depth ${depth} exceeds QCBOR_MAX_DEPTH (${maxDepth}).`,
          pos,
          `depth <= ${maxDepth}`,
          `depth ${depth}`
        )
      );
    }
    if (depth > maxDepthReached) {
      maxDepthReached = depth;
    }
    if (pos >= bytes.length) {
      throw new ParseAbort(
        fail('ERR_UNEXPECTED_EOF', `Unexpected end of buffer at offset 0x${toHexByte(baseOffset + pos)}.`, pos)
      );
    }

    const headPos = pos;
    const ib = bytes[pos++];
    const mt = ((ib >> 5) & 0x07) as CborMajorType;
    const ai = ib & 0x1f;
    const nodeId = `n${++nodeSeq}`;

    if (ai === 31) {
      throw new ParseAbort(
        fail(
          'ERR_INDEFINITE_FORBIDDEN',
          `Indefinite-length initial byte 0x${toHexByte(ib)} (AI=31) is forbidden by RFC 8949 Section 4.2 deterministic profile.`,
          headPos,
          'Definite length (AI 0..27)',
          `0x${toHexByte(ib)} (AI=31)`
        )
      );
    }
    if (ai >= 28 && ai <= 30) {
      throw new ParseAbort(
        fail(
          'ERR_RESERVED_AI',
          `Reserved additional info value AI=${ai} in byte 0x${toHexByte(ib)}.`,
          headPos,
          'AI 0..27',
          `AI=${ai}`
        )
      );
    }

    const argStart = pos;
    let arg = 0n;

    if (ai < 24) {
      arg = BigInt(ai);
    } else if (ai === 24) {
      if (bytes.length - pos < 1) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', 'Truncated 1-byte argument after AI=24 header.', pos, '1 byte', '0 bytes')
        );
      }
      arg = BigInt(bytes[pos++]);
      if (mt !== 7 && arg < 24n) {
        throw new ParseAbort(
          fail(
            'ERR_NON_CANONICAL_INT',
            `Non-canonical 1-byte encoding for value ${arg.toString()} (0x${toHexByte(ib)} 0x${toHexByte(Number(arg))}); values < 24 MUST fit in 5-bit AI.`,
            headPos,
            `0x${toHexByte((mt << 5) | Number(arg))}`,
            `0x${toHexByte(ib)} 0x${toHexByte(Number(arg))}`
          )
        );
      }
      if (mt === 7 && arg < 32n) {
        throw new ParseAbort(
          fail(
            'ERR_NON_CANONICAL_INT',
            `Simple value ${arg.toString()} < 32 MUST NOT use 1-byte AI=24 form (RFC 8949 Section 3.3).`,
            headPos,
            'AI < 24 or simple >= 32',
            `0xf8 0x${toHexByte(Number(arg))}`
          )
        );
      }
    } else if (ai === 25) {
      if (bytes.length - pos < 2) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', 'Truncated 2-byte argument after AI=25 header.', pos, '2 bytes', `${bytes.length - pos} bytes`)
        );
      }
      arg = (BigInt(bytes[pos]) << 8n) | BigInt(bytes[pos + 1]);
      pos += 2;
      if (mt !== 7 && arg <= 0xffn) {
        throw new ParseAbort(
          fail(
            'ERR_NON_CANONICAL_INT',
            `Non-canonical 2-byte encoding for value ${arg.toString()}; values <= 255 MUST use shorter form.`,
            headPos,
            'Inline or 1-byte AI=24',
            `AI=25 (${arg.toString()})`
          )
        );
      }
    } else if (ai === 26) {
      if (bytes.length - pos < 4) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', 'Truncated 4-byte argument after AI=26 header.', pos, '4 bytes', `${bytes.length - pos} bytes`)
        );
      }
      arg =
        (BigInt(bytes[pos]) << 24n) |
        (BigInt(bytes[pos + 1]) << 16n) |
        (BigInt(bytes[pos + 2]) << 8n) |
        BigInt(bytes[pos + 3]);
      pos += 4;
      if (mt !== 7 && arg <= 0xffffn) {
        throw new ParseAbort(
          fail(
            'ERR_NON_CANONICAL_INT',
            `Non-canonical 4-byte encoding for value ${arg.toString()}; values <= 65535 MUST use shorter form.`,
            headPos,
            '<= 2-byte form',
            `AI=26 (${arg.toString()})`
          )
        );
      }
    } else {
      // ai === 27
      if (bytes.length - pos < 8) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', 'Truncated 8-byte argument after AI=27 header.', pos, '8 bytes', `${bytes.length - pos} bytes`)
        );
      }
      arg =
        (BigInt(bytes[pos]) << 56n) |
        (BigInt(bytes[pos + 1]) << 48n) |
        (BigInt(bytes[pos + 2]) << 40n) |
        (BigInt(bytes[pos + 3]) << 32n) |
        (BigInt(bytes[pos + 4]) << 24n) |
        (BigInt(bytes[pos + 5]) << 16n) |
        (BigInt(bytes[pos + 6]) << 8n) |
        BigInt(bytes[pos + 7]);
      pos += 8;
      if (mt !== 7 && arg <= 0xffffffffn) {
        throw new ParseAbort(
          fail(
            'ERR_NON_CANONICAL_INT',
            `Non-canonical 8-byte encoding for value ${arg.toString()}; values <= 2^32-1 MUST use shorter form.`,
            headPos,
            '<= 4-byte form',
            `AI=27 (${arg.toString()})`
          )
        );
      }
    }

    const argEnd = pos;
    const payloadStart = pos;
    itemCount++;

    const headNote = describeHeadRfcNote(mt, ai, arg);

    // Annotate header + argument bytes immediately
    annotations[headPos] = {
      ...annotations[headPos],
      role: 'header',
      majorType: mt,
      additionalInfo: ai,
      nodeId,
      path,
      label: `${MAJOR_TYPE_SHORT[mt]} header`,
      rfcNote: headNote,
    };
    for (let i = argStart; i < argEnd; i++) {
      annotations[i] = {
        ...annotations[i],
        role: 'arg',
        majorType: mt,
        additionalInfo: ai,
        nodeId,
        path,
        label: `${MAJOR_TYPE_SHORT[mt]} arg[${i - argStart}]`,
        rfcNote: `Big-endian argument byte ${i - argStart + 1} of ${argEnd - argStart} (value=${arg.toString()})`,
      };
    }

    let val: CborValue;
    let children: CborAstNode[] | undefined;
    let entries: Array<{ key: CborAstNode; value: CborAstNode }> | undefined;
    let summary = '';

    if (mt === 0) {
      val = arg <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(arg) : arg;
      summary = formatScalarSummary(mt, val);
    } else if (mt === 1) {
      const neg = -1n - arg;
      val = neg >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(neg) : neg;
      summary = formatScalarSummary(mt, val);
    } else if (mt === 2) {
      const len = Number(arg);
      if (arg > BigInt(bytes.length - pos)) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', `Byte string claims ${arg.toString()} bytes, but only ${bytes.length - pos} remain.`, pos, `${arg.toString()} B`, `${bytes.length - pos} B`)
        );
      }
      const slice = bytes.slice(pos, pos + len);
      for (let i = 0; i < len; i++) {
        annotations[pos + i] = {
          ...annotations[pos + i],
          role: 'payload',
          majorType: 2,
          additionalInfo: ai,
          nodeId,
          path,
          label: `bstr[${i}]`,
          rfcNote: `Byte string payload offset ${i} of ${len} bytes at ${path}`,
        };
      }
      pos += len;
      val = slice;
      summary = formatScalarSummary(mt, val);
    } else if (mt === 3) {
      const len = Number(arg);
      if (arg > BigInt(bytes.length - pos)) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', `Text string claims ${arg.toString()} UTF-8 bytes, but only ${bytes.length - pos} remain.`, pos, `${arg.toString()} B`, `${bytes.length - pos} B`)
        );
      }
      const slice = bytes.slice(pos, pos + len);
      let decodedStr: string;
      try {
        decodedStr = utf8DecoderStrict.decode(slice);
      } catch {
        throw new ParseAbort(
          fail('ERR_INVALID_UTF8', `Invalid UTF-8 byte sequence in Major 3 text string at ${path}.`, pos)
        );
      }
      for (let i = 0; i < len; i++) {
        annotations[pos + i] = {
          ...annotations[pos + i],
          role: 'payload',
          majorType: 3,
          additionalInfo: ai,
          nodeId,
          path,
          label: `tstr[${i}]`,
          rfcNote: `UTF-8 text payload for "${decodedStr}" (${len} B) at ${path}`,
        };
      }
      pos += len;
      val = decodedStr;
      summary = formatScalarSummary(mt, val);
    } else if (mt === 4) {
      const count = Number(arg);
      if (arg > BigInt(bytes.length - pos)) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', `Array header declares ${arg.toString()} elements, exceeding remaining ${bytes.length - pos} bytes.`, headPos)
        );
      }
      const arrVal: CborValue[] = [];
      children = [];
      for (let i = 0; i < count; i++) {
        const child = readItem(depth + 1, `${path}[${i}]`);
        children.push(child);
        arrVal.push(child.value);
      }
      val = arrVal;
      summary = `Array(${count})`;
    } else if (mt === 5) {
      const pairs = Number(arg);
      if (arg > BigInt(Math.floor((bytes.length - pos) / 2))) {
        throw new ParseAbort(
          fail('ERR_UNEXPECTED_EOF', `Map header declares ${arg.toString()} pairs, exceeding remaining ${bytes.length - pos} bytes.`, headPos)
        );
      }
      entries = [];
      let prevKeySlice: Uint8Array | null = null;
      let allStringKeys = true;
      const objRecord: Record<string, CborValue> = {};
      const mapRecord: CborMapEntries = new Map();

      for (let i = 0; i < pairs; i++) {
        const keyStart = pos;
        const keyNode = readItem(depth + 1, `${path}.<key:${i}>`);
        const keyEnd = pos;
        const curKeySlice = bytes.slice(keyStart, keyEnd);

        if (prevKeySlice !== null) {
          const cmp = compareBytesLexicographic(prevKeySlice, curKeySlice);
          if (cmp === 0) {
            throw new ParseAbort(
              fail(
                'ERR_DUPLICATE_KEY',
                `Duplicate CBOR map key (${keyNode.summary}) at offset 0x${toHexByte(baseOffset + keyStart)}.`,
                keyStart,
                'Unique canonical map keys',
                keyNode.summary
              )
            );
          }
          if (enforceCanonicalKeys && cmp > 0) {
            throw new ParseAbort(
              fail(
                'ERR_NON_CANONICAL_KEY_ORDER',
                `Map key ${keyNode.summary} violates RFC 8949 Section 4.2.1 bytewise lexicographic ordering.`,
                keyStart,
                `Encoded bytes > 0x${bytesToHex(prevKeySlice)}`,
                `0x${bytesToHex(curKeySlice)}`
              )
            );
          }
        }
        prevKeySlice = curKeySlice;

        const keyLabel =
          typeof keyNode.value === 'string'
            ? keyNode.value
            : typeof keyNode.value === 'number' || typeof keyNode.value === 'bigint'
              ? String(keyNode.value)
              : `key_${i}`;
        const valPath = typeof keyNode.value === 'string' ? `${path}.${keyLabel}` : `${path}[${keyLabel}]`;
        const valNode = readItem(depth + 1, valPath);
        entries.push({ key: keyNode, value: valNode });

        if (typeof keyNode.value === 'string') {
          objRecord[keyNode.value] = valNode.value;
        } else {
          allStringKeys = false;
        }
        mapRecord.set(keyNode.value, valNode.value);
      }
      val = allStringKeys ? objRecord : mapRecord;
      summary = `Map(${pairs})`;
    } else if (mt === 6) {
      const tagNum = Number(arg);
      const taggedChild = readItem(depth + 1, `${path}<tag:${tagNum}>`);
      children = [taggedChild];
      val = cborTag(tagNum, taggedChild.value);
      summary = tagNum === 17 ? 'Tag(17 · COSE_Mac0)' : `Tag(${tagNum})`;
    } else {
      // Major 7: Simple values & IEEE-754 floats
      if (ai === 20) {
        val = false;
      } else if (ai === 21) {
        val = true;
      } else if (ai === 22) {
        val = null;
      } else if (ai === 23) {
        val = undefined;
      } else if (ai === 25) {
        val = decodeFloat16(Number(arg));
      } else if (ai === 26) {
        const view = new DataView(bytes.buffer, bytes.byteOffset + argStart, 4);
        val = view.getFloat32(0, false);
        if (enforceCanonicalFloat && encodeFloat16IfExact(val) !== null) {
          throw new ParseAbort(
            fail(
              'ERR_NON_CANONICAL_FLOAT',
              `Float32 ${val} fits exactly in IEEE-754 float16 (RFC 8949 Section 4.2.1).`,
              headPos
            )
          );
        }
      } else if (ai === 27) {
        const view = new DataView(bytes.buffer, bytes.byteOffset + argStart, 8);
        val = view.getFloat64(0, false);
        if (enforceCanonicalFloat) {
          const checkBuf = new ArrayBuffer(4);
          const checkView = new DataView(checkBuf);
          checkView.setFloat32(0, val, false);
          if (encodeFloat16IfExact(val) !== null || Object.is(checkView.getFloat32(0, false), val)) {
            throw new ParseAbort(
              fail(
                'ERR_NON_CANONICAL_FLOAT',
                `Float64 ${val} fits in a shorter IEEE-754 representation (RFC 8949 Section 4.2.1).`,
                headPos
              )
            );
          }
        }
      } else {
        throw new ParseAbort(
          fail(
            'ERR_UNSUPPORTED_SIMPLE',
            `Unsupported Major 7 simple value (AI=${ai}, arg=${arg.toString()}).`,
            headPos,
            'false(20), true(21), null(22), undef(23), float(25..27)',
            `AI=${ai}`
          )
        );
      }
      summary = formatScalarSummary(7, val);
    }

    const node: CborAstNode = {
      id: nodeId,
      path,
      depth,
      majorType: mt,
      additionalInfo: ai,
      headerStart: baseOffset + headPos,
      argStart: baseOffset + argStart,
      argEnd: baseOffset + argEnd,
      payloadStart: baseOffset + payloadStart,
      end: baseOffset + pos,
      rawArg: arg.toString(),
      summary,
      rfcNote: headNote,
      value: val,
      children,
      entries,
    };
    nodes.push(node);
    return node;
  };

  try {
    const ast = readItem(0, rootPath);
    if (!allowTrailing && pos !== bytes.length) {
      for (let i = pos; i < bytes.length; i++) {
        annotations[i] = {
          ...annotations[i],
          role: 'trailing',
          label: 'Trailing byte',
          rfcNote: `Unexpected trailing garbage byte at offset 0x${toHexByte(baseOffset + i)}`,
        };
      }
      return fail(
        'ERR_TRAILING_BYTES',
        `${bytes.length - pos} trailing byte(s) after root CBOR item at offset 0x${toHexByte(baseOffset + pos)}.`,
        pos,
        `EOF at byte ${pos}`,
        `${bytes.length} total bytes`
      );
    }
    return {
      ok: true,
      value: ast.value,
      ast,
      annotations,
      nodes,
      totalBytes: bytes.length,
      bytesConsumed: pos,
      maxDepthReached,
      itemCount,
    };
  } catch (err) {
    if (err instanceof ParseAbort) {
      return err.result;
    }
    throw err;
  }
}

/**
 * Convert decoded CborValue into JSON-friendly display value.
 */
export function cborValueToJsonDisplay(val: CborValue): unknown {
  if (typeof val === 'bigint') {
    return val.toString();
  }
  if (val instanceof Uint8Array) {
    return `h'${bytesToHex(val)}'`;
  }
  if (Array.isArray(val)) {
    return val.map(cborValueToJsonDisplay);
  }
  if (isCborTagged(val)) {
    return { [`tag(${val.__cborTag})`]: cborValueToJsonDisplay(val.value) };
  }
  if (val instanceof Map) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of val.entries()) {
      out[String(k)] = cborValueToJsonDisplay(v);
    }
    return out;
  }
  if (val !== null && typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = cborValueToJsonDisplay(v);
    }
    return out;
  }
  return val;
}
