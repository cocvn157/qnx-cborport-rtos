/**
 * Five-Module Interactive QNX Neutrino 8.0 Open-Source Porting Codelab (#codelab).
 */

export interface CodelabQuestion {
  prompt: string;
  options: string[];
  correctIndex: number;
  explanation: string;
}

export interface CodelabModule {
  id: string;
  stepNumber: number;
  title: string;
  durationMin: number;
  targetFile: string;
  objective: string;
  summary: string;
  keyTakeaways: string[];
  codeTitle: string;
  codeSnippet: string;
  shellCommand: string;
  check: CodelabQuestion;
}

export const CODELAB_MODULES: CodelabModule[] = [
  {
    id: 'static-arena',
    stepNumber: 1,
    title: 'Eliminate malloc() for MISRA and QNX static arenas',
    durationMin: 6,
    targetFile: 'qnx_target/qnx_cbor.h',
    objective:
      'Replace heap-allocating upstream CBOR DOM trees (libcbor / tinycbor dynamic builders) with caller-owned fixed 2,048-byte stack/BSS arenas.',
    summary:
      'Safety-critical QNX Neutrino 8.0 resource managers cannot risk heap fragmentation, unbounded lock contention in malloc(), or non-deterministic OOM failures inside an IPC fast path. QnxCborPort passes a caller-owned uint8_t arena and capacity into every encoder and validator context.',
    keyTakeaways: [
      'Every buffer write checks (n > enc->cap) || (enc->len > enc->cap - n) to prevent integer wraparound overflow.',
      'Zero stdlib.h heap symbols appear in libqnxcbor.a — verifiable via ntoaarch64-nm -u libqnxcbor.a.',
      'Fixed QCBOR_ARENA_BYTES (2,048 B) fits inside a single 4 KB QNX memory page with deterministic WCET.',
    ],
    codeTitle: 'qnx_cbor.c — overflow-safe static buffer append',
    codeSnippet: `static qcbor_err_t enc_put_bytes(qcbor_enc_t *enc, const uint8_t *src, size_t n) {
    if (enc->err != QCBOR_OK) {
        return enc->err;
    }
    if ((n > enc->cap) || (enc->len > (enc->cap - n))) {
        enc->err = QCBOR_ERR_BUFFER_OVERFLOW;
        return enc->err;
    }
    if (n > 0U) {
        memcpy(&enc->buf[enc->len], src, n);
        enc->len += n;
    }
    return QCBOR_OK;
}`,
    shellCommand:
      'ntoaarch64-nm -u build/aarch64le/libqnxcbor.a | grep -E "malloc|calloc|realloc|free" || echo "PASS: 0 heap symbols"',
    check: {
      prompt: 'Why does enc_put_bytes check (enc->len > (enc->cap - n)) instead of (enc->len + n > enc->cap)?',
      options: [
        'It executes fewer ARM64 instructions during MsgSend',
        'It prevents unsigned size_t wraparound overflow when n is attacker-controlled',
        'QNX qcc forbids the + operator on size_t under -std=c11',
      ],
      correctIndex: 1,
      explanation:
        'If n is very large (for example near SIZE_MAX), enc->len + n can wrap around to a small integer and bypass a naive bounds check. Guarding n > cap first and subtracting cap - n is immune to unsigned wraparound.',
    },
  },
  {
    id: 'canonical-rfc8949',
    stepNumber: 2,
    title: 'Enforce RFC 8949 canonical encoding and depth caps',
    durationMin: 8,
    targetFile: 'qnx_target/qnx_cbor.c',
    objective:
      'Eliminate parser-differential and stack-exhaustion attacks by enforcing RFC 8949 Section 4.2 deterministic rules and QCBOR_MAX_DEPTH = 8.',
    summary:
      'Permissive CBOR decoders accept indefinite-length streams (AI=31), over-encoded integers (0x18 0x05 instead of 0x05), unsorted map keys, and deeply nested arrays. In authenticated telemetry pipelines, two different byte strings decoding to the same logical message enable signature malleability and stack overflow.',
    keyTakeaways: [
      'Initial byte AI == 31 returns QCBOR_ERR_INDEFINITE_FORBIDDEN immediately at the exact offending byte offset.',
      'AI 24..27 reject any argument that fits in a shorter representation (e.g., val < 24 with AI=24).',
      'Map keys are compared via raw encoded bytewise lexicographic order (RFC 8949 Section 4.2.1), rejecting both out-of-order and duplicate keys.',
    ],
    codeTitle: 'qnx_cbor.c — rejecting indefinite-length and non-canonical heads',
    codeSnippet: `if (ai == 31U) {
    return dec_fail(dec, QCBOR_ERR_INDEFINITE_FORBIDDEN, head_pos);
}
if (ai == 24U) {
    if ((dec->len - dec->pos) < 1U) {
        return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
    }
    val = (uint64_t)dec->buf[dec->pos++];
    if ((mt != QCBOR_MT_SIMPLE) && (val < 24ULL)) {
        return dec_fail(dec, QCBOR_ERR_NON_CANONICAL_INT, head_pos);
    }
}`,
    shellCommand: 'npm.cmd run audit:cli',
    check: {
      prompt: 'Under RFC 8949 Section 4.2.1 deterministic encoding, how MUST CBOR map keys be ordered on the wire?',
      options: [
        'Alphabetical order of decoded JSON string characters only',
        'Bytewise lexicographic order of each key’s deterministic encoded CBOR bytes',
        'Insertion order from the sender struct layout',
      ],
      correctIndex: 1,
      explanation:
        'RFC 8949 Section 4.2.1 specifies bytewise lexicographic sorting of the deterministically encoded key byte sequences, which cleanly handles integers, byte strings, and text strings without ambiguity.',
    },
  },
  {
    id: 'cose-mac0-ct',
    stepNumber: 3,
    title: 'Constant-time COSE-MAC0 authentication',
    durationMin: 7,
    targetFile: 'qnx_target/qnx_cbor.c',
    objective:
      'Authenticate Tag 17 COSE_Mac0 frames using self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and branchless tag comparison.',
    summary:
      'Standard memcmp() exits early at the first mismatching byte, exposing a timing oracle over repeated IPC or CAN-gateway retries. QnxCborPort computes the RFC 9052 MAC_structure ["MAC0", protected, external_aad, payload] inside the static scratch arena and compares all 32 tag bytes via volatile bitwise XOR folding.',
    keyTakeaways: [
      'Protected header { 1: 5 } binds algorithm HMAC 256/256 into the MAC_structure so algorithm downgrade fails MAC verification.',
      'qcbor_ct_memeq() accumulates (a[i] ^ b[i]) into a volatile uint8_t so the compiler cannot short-circuit the loop.',
      'HMAC key_block stack memory is explicitly scrubbed via a volatile pointer before returning.',
    ],
    codeTitle: 'qnx_cbor.c — branchless constant-time tag verification',
    codeSnippet: `bool qcbor_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    if ((a == NULL) || (b == NULL)) {
        return false;
    }
    volatile uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0U);
}`,
    shellCommand: 'npx.cmd vitest run tests/coseAuth.test.ts',
    check: {
      prompt: 'Why is the diff accumulator declared volatile inside qcbor_ct_memeq()?',
      options: [
        'To place diff in shared QNX DMA memory',
        'To prevent optimizing compilers from transforming the XOR loop back into an early-exit memcmp',
        'Because C11 does not allow bitwise OR on standard uint8_t variables',
      ],
      correctIndex: 1,
      explanation:
        'Modern -O2 compilers recognize non-volatile equality loops and may emit early-exit branches or call libc memcmp(). Marking diff volatile forces all 32 byte comparisons to execute in constant time.',
    },
  },
  {
    id: 'resmgr-iofunc',
    stepNumber: 4,
    title: 'Wire /dev/cbor_gate with QNX resmgr_attach and iofunc',
    durationMin: 8,
    targetFile: 'qnx_target/qnx_cbor_resmgr.c',
    objective:
      'Mount a POSIX character device /dev/cbor_gate inside QNX Neutrino 8.0 that validates MsgSend writes and exposes telemetry via read() and devctl().',
    summary:
      'In QNX Neutrino 8.0, microkernel services expose clean POSIX pathnames using dispatch_create(), iofunc_func_init(), iofunc_attr_init(), and resmgr_attach(). Clients simply write() a binary COSE-MAC0 frame to /dev/cbor_gate and receive EOK (valid), EINVAL (malformed CBOR), EMSGSIZE (arena overflow), or EACCES (MAC tamper).',
    keyTakeaways: [
      'resmgr_msgread() copies client IPC payload directly into static g_rx_arena[2048] with msg_max_size bounded at attach time.',
      'ClockCycles() brackets qcbor_cose_mac0_verify() to track exact worst-case execution cycles without syscalls.',
      'DCMD_CBOR_GET_STATS devctl and io_read expose JSON/struct counters for live fleet monitoring.',
    ],
    codeTitle: 'qnx_cbor_resmgr.c — attaching /dev/cbor_gate with iofunc',
    codeSnippet: `iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_connect_funcs,
                 _RESMGR_IO_NFUNCS, &g_io_funcs);
g_io_funcs.write  = io_write_cbor_gate;
g_io_funcs.read   = io_read_cbor_gate;
g_io_funcs.devctl = io_devctl_cbor_gate;

iofunc_attr_init(&g_attr, S_IFCHR | 0660, NULL, NULL);
int id = resmgr_attach(dpp, &rattr, "/dev/cbor_gate",
                       _FTYPE_ANY, 0, &g_connect_funcs, &g_io_funcs, &g_attr);`,
    shellCommand: 'on -p 20r /usr/local/bin/qnx_cbor_resmgr & sleep 1 && cat /dev/cbor_gate',
    check: {
      prompt: 'Which POSIX errno does /dev/cbor_gate return when a frame is canonical CBOR but fails constant-time HMAC-SHA256 verification?',
      options: [
        'EOK (0) with a warning logged to slog2',
        'EACCES (13) to distinguish cryptographic authentication failure from syntax EINVAL (22)',
        'ENOMEM (12) because the heap allocation failed',
      ],
      correctIndex: 1,
      explanation:
        'Separating EINVAL (non-canonical or malformed CBOR syntax), EMSGSIZE (frame > 2,048 B arena), and EACCES (COSE-MAC0 authentication mismatch) lets upstream safety supervisors react precisely to bus corruption vs active tampering.',
    },
  },
  {
    id: 'qcc-cross-profile',
    stepNumber: 5,
    title: 'Cross-compile with qcc and profile .kev IPC latency',
    durationMin: 6,
    targetFile: 'qnx_target/Makefile',
    objective:
      'Build libqnxcbor.a and qnx_cbor_resmgr for aarch64le or x86_64 with strict -Werror flags, then trace real-time IPC latency using QNX tracelogger.',
    summary:
      'Sourcing QNX SDP 8.0 sets QNX_HOST and QNX_TARGET so qcc -Vgcc_ntoaarch64le builds both the static library and resource manager binary with zero warnings. On target hardware or QEMU, tracelogger captures .kev kernel traces so you can verify sub-15 microsecond MsgSend validation latency under load.',
    keyTakeaways: [
      'Compile with -std=c11 -O2 -Wall -Wextra -Werror -Wconversion -fno-exceptions for clean MISRA-aligned diagnostics.',
      'Convert raw ClockCycles() deltas to microseconds via SYSPAGE_ENTRY(qtime)->cycles_per_sec.',
      'Inspect /dev/cbor_gate IPC turnaround in QNX Momentics System Profiler using tracelogger -f cbor_gate.kev.',
    ],
    codeTitle: 'qnx_target/Makefile — strict QNX 8.0 qcc cross-build',
    codeSnippet: `ARCH       ?= aarch64le
TARGET_VAR  = gcc_nto$(ARCH)
CFLAGS_QNX  = -V$(TARGET_VAR) -std=c11 -O2 -Wall -Wextra -Werror \\
              -Wconversion -fno-common -fno-exceptions -D_QNX_SOURCE

$(BUILD_DIR)/qnx_cbor.o: qnx_cbor.c qnx_cbor.h | $(BUILD_DIR)
\t$(QCC) $(CFLAGS_QNX) -c qnx_cbor.c -o $@`,
    shellCommand:
      'source ~/qnx800/qnxsdp-env.sh && make -C qnx_target ARCH=aarch64le && tracelogger -s 5 -f /tmp/cbor_gate.kev',
    check: {
      prompt: 'How does qnx_cbor_resmgr convert hardware ClockCycles() deltas into wall-clock microseconds across ARM64 and x86_64 targets?',
      options: [
        'By hardcoding a 1.5 GHz divider constant in qnx_cbor.h',
        'By reading the target tick frequency from SYSPAGE_ENTRY(qtime)->cycles_per_sec',
        'By calling sleep(1) at boot to calibrate a busy loop',
      ],
      correctIndex: 1,
      explanation:
        'QNX Neutrino exposes the exact boot-calibrated timer frequency in SYSPAGE_ENTRY(qtime)->cycles_per_sec, ensuring accurate microsecond timing conversion on both aarch64le and x86_64 targets.',
    },
  },
];
