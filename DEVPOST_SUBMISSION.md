# Devpost Submission Copy — QnxCborPort

- **Project Name:** QnxCborPort
- **Tagline:** Zero-allocation C11 RFC 8949 deterministic CBOR + COSE-MAC0 codec, QNX Neutrino 8.0 `/dev/cbor_gate` `iofunc` resource manager port, live byte dissector, and 5-module porting codelab.
- **Hackathon:** QNX Global Hackathon
- **Track / Category:** Open-Source Contribution & Ports (+ Best Codelab, Best QNX Tech)
- **License:** MIT
- **GitHub Repository:** https://github.com/cocvn157/qnx-cborport-rtos
- **Live Interactive App:** https://cocvn157.github.io/qnx-cborport-rtos/
- **Interactive 5-Module Codelab:** https://cocvn157.github.io/qnx-cborport-rtos/#codelab
- **C11 Target Port Viewer:** https://cocvn157.github.io/qnx-cborport-rtos/#target
- **HD Demo Video (1280×720 H.264):** https://cdn.jsdelivr.net/gh/cocvn157/qnx-cborport-rtos@media/qnx-cborport-demo.mp4

---

## Inspiration

Embedded telemetry links running on QNX Neutrino 8.0 — such as ADAS CAN-to-HMI gateways and IEC 62304 medical actuator controllers — need compact, deterministic, authenticated binary serialization over POSIX IPC (`MsgSend` / resource managers). Popular open-source C CBOR libraries (`libcbor`, dynamic `tinycbor` encoders) rely on `malloc()`/`free()`, permit non-canonical integer lengths or indefinite-length streams (`0x1f`), and lack integrated constant-time COSE-MAC0 verification. We built **QnxCborPort** to give QNX 8.0 developers a drop-in, MIT-licensed, zero-heap C11 port with a native `/dev/cbor_gate` `iofunc` resource manager and an interactive porting codelab.

## What it does

1. **Zero-Allocation MIT C11 Codec (`qnx_target/qnx_cbor.h`, `qnx_target/qnx_cbor.c`):**
   - Strictly zero `malloc`, `calloc`, `realloc`, or `free` calls; operates inside a fixed caller-owned `2,048 B` static stack/BSS arena.
   - Enforces full **RFC 8949 Section 4.2 deterministic CBOR**: rejects indefinite-length items (`ERR_INDEFINITE_FORBIDDEN`), over-encoded integers (`ERR_NON_CANONICAL_INT`), out-of-order or duplicate map keys (`ERR_NON_CANONICAL_KEY_ORDER`, `ERR_DUPLICATE_KEY`), nesting depth beyond `QCBOR_MAX_DEPTH = 8` (`ERR_MAX_DEPTH_EXCEEDED`), invalid UTF-8, trailing garbage, and buffer overflows (`ERR_BUFFER_OVERFLOW`).
   - Bundles self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, stack key scrubbing, and branchless `volatile` constant-time `qcbor_ct_memeq()` for RFC 9052 Tag-17 `COSE_Mac0` envelopes.
2. **QNX Neutrino 8.0 `/dev/cbor_gate` Resource Manager (`qnx_target/qnx_cbor_resmgr.c`, `qnx_target/Makefile`):**
   - Uses `dispatch_create()`, `iofunc_func_init()`, `iofunc_attr_init()`, and `resmgr_attach()` to mount `/dev/cbor_gate`.
   - Validates client `write()` / `MsgSend()` binary frames into static BSS arenas, distinguishes syntax rejections (`EINVAL`), arena overflows (`EMSGSIZE`), and cryptographic tamper failures (`EACCES`), and measures exact cycle latency via `ClockCycles()` + `SYSPAGE_ENTRY(qtime)->cycles_per_sec` exported over `io_read` and `DCMD_CBOR_GET_STATS` `devctl`.
   - Ships a QNX SDP 8.0 `qcc` cross-compilation `Makefile` supporting `aarch64le` and `x86_64`.
3. **Interactive Byte-Level Wire Dissector & 5-Module `#codelab` (`src/`):**
   - Bit-exact TypeScript mirror of `qnx_cbor.c` powering a live hex matrix where every byte is annotated with its `MT (3b) | AI (5b)` bit layout, RFC 8949 role, and synced AST span.
   - 1-click byte flip tamper injector (`^0x01`, `^0x08`, `^0x20`), `0xbf` indefinite-length injector, static `2,048 B` stack arena gauge, JSON <-> canonical CBOR round-trip studio, and a 5-module interactive QNX 8.0 porting codelab (`#codelab`) with verification checks.

## How we built it

- **C11 + QNX 8.0 Core:** Wrote clean, `-std=c11 -Wall -Wextra -Werror -Wconversion` zero-heap code in `qnx_target/` with strict overflow-safe pointer arithmetic and volatile constant-time verification.
- **Bit-Exact Verification Engine:** Built a zero-dependency TypeScript RFC 8949 + FIPS 180-4 SHA-256 + RFC 9052 COSE-MAC0 codec verified against 76 Vitest tests (including RFC 8949 Appendix A vectors, NIST SHA-256 vectors, RFC 4231 HMAC vectors, all rejection codes, and C11 source static checks) plus a standalone CLI conformance runner (`npm run audit:cli`).
- **Interface Craft:** Designed a Swiss technical-manual UI in React 19, TypeScript, Tailwind CSS 4, `IBM Plex Sans`, and `IBM Plex Mono` (`tabular-nums`) with desktop (`1280×720`) and mobile (`390×844`) Playwright Chrome verification.

## Challenges we ran into

- Implementing RFC 8949 Section 4.2.1 canonical map key verification without dynamic memory allocation required comparing raw encoded wire slices (`prev_key_ptr/len` vs `cur_key_ptr/len`) in-place during recursive descent while strictly bounding recursion at `QCBOR_MAX_DEPTH = 8`.
- Mapping inner CBOR payload byte spans back onto global wire offsets inside a Tag-17 COSE-MAC0 envelope so hovering any decoded AST field highlights the exact wire bytes and pinpoints tamper/error offsets to the single byte.

## Accomplishments that we're proud of

- **Zero heap allocations** verified across the entire C11 library and QNX resource manager.
- **76/76 passing Vitest conformance tests** and **8/8 CLI audit suites** covering RFC 8949, FIPS 180-4, RFC 4231, RFC 9052, and all 4 QNX embedded IPC scenarios.
- **End-to-end developer education:** Any engineer can test live byte-flip attacks in the browser, walk through all 5 `#codelab` porting modules, and drop `qnx_target/` straight into a QNX SDP 8.0 workspace.

## What's next for QnxCborPort

- Add hardware-accelerated ARMv8 Crypto Extensions (SHA2) fast path guarded by `__ARM_FEATURE_CRYPTO` while preserving the portable C11 fallback.
- Extend `/dev/cbor_gate` with `COSE_Sign1` (Ed25519) key-ring support and QNX `tracelogger` custom user-event instrumentation (`TraceEvent(_NTO_TRACE_INSERTUSRSTREVENT, ...)`).
