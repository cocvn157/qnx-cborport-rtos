/**
 * Raw imports of the authentic MIT C11 QNX Neutrino 8.0 target files
 * so #target always stays bit-exact with qnx_target/.
 */

import qnxCborH from '../../qnx_target/qnx_cbor.h?raw';
import qnxCborC from '../../qnx_target/qnx_cbor.c?raw';
import qnxCborResmgrC from '../../qnx_target/qnx_cbor_resmgr.c?raw';
import makefileRaw from '../../qnx_target/Makefile?raw';

export interface TargetSourceFile {
  id: 'qnx_cbor.h' | 'qnx_cbor.c' | 'qnx_cbor_resmgr.c' | 'Makefile';
  path: string;
  language: 'c' | 'makefile';
  role: string;
  content: string;
  lineCount: number;
  bytes: number;
  hasMalloc: boolean;
}

function buildMeta(
  id: TargetSourceFile['id'],
  path: string,
  language: 'c' | 'makefile',
  role: string,
  content: string
): TargetSourceFile {
  const normalized = content.replace(/\r\n/g, '\n');
  const lineCount = normalized.split('\n').length;
  // Detect actual C heap function calls (excluding comments)
  const stripped = normalized.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  const hasMalloc = /\b(malloc|calloc|realloc|free)\s*\(/.test(stripped);

  return {
    id,
    path,
    language,
    role,
    content: normalized,
    lineCount,
    bytes: new TextEncoder().encode(normalized).length,
    hasMalloc,
  };
}

export const TARGET_SOURCE_FILES: TargetSourceFile[] = [
  buildMeta(
    'qnx_cbor.h',
    'qnx_target/qnx_cbor.h',
    'c',
    'Public MIT C11 API, deterministic bounds (QCBOR_MAX_DEPTH=8, QCBOR_ARENA_BYTES=2048), and error codes',
    qnxCborH
  ),
  buildMeta(
    'qnx_cbor.c',
    'qnx_target/qnx_cbor.c',
    'c',
    'Zero-malloc RFC 8949 canonical encoder/validator, self-contained SHA-256/HMAC-SHA256, and constant-time COSE-MAC0',
    qnxCborC
  ),
  buildMeta(
    'qnx_cbor_resmgr.c',
    'qnx_target/qnx_cbor_resmgr.c',
    'c',
    'QNX Neutrino 8.0 /dev/cbor_gate iofunc resource manager with ClockCycles() telemetry and host self-test',
    qnxCborResmgrC
  ),
  buildMeta(
    'Makefile',
    'qnx_target/Makefile',
    'makefile',
    'QNX SDP 8.0 qcc cross-compilation build for aarch64le / x86_64 and strict C11 host-test target',
    makefileRaw
  ),
];
