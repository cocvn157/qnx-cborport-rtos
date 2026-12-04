# QnxCborPort

**Zero-Allocation C11 RFC 8949 Deterministic CBOR + COSE-MAC0 Codec & QNX Neutrino 8.0 `/dev/cbor_gate` `iofunc` Resource Manager Port**

[![License: MIT](https://img.shields.io/badge/License-MIT-047857.svg)](LICENSE)
[![Standard: RFC 8949 + RFC 9052](https://img.shields.io/badge/Standard-RFC%208949%20%2B%20RFC%209052-1D4ED8.svg)](#architecture)
[![QNX Neutrino 8.0](https://img.shields.io/badge/Target-QNX%20Neutrino%208.0-18181B.svg)](qnx_target/)

- **Live Wire Inspector & Round-Trip Studio:** [https://cocvn157.github.io/qnx-cborport-rtos/](https://cocvn157.github.io/qnx-cborport-rtos/)
- **Interactive 5-Module QNX 8.0 Porting Codelab:** [https://cocvn157.github.io/qnx-cborport-rtos/#codelab](https://cocvn157.github.io/qnx-cborport-rtos/#codelab)
- **Live C11 Target Source Viewer:** [https://cocvn157.github.io/qnx-cborport-rtos/#target](https://cocvn157.github.io/qnx-cborport-rtos/#target)
- **HD Demo Video (1280×720 H.264):** [https://cdn.jsdelivr.net/gh/cocvn157/qnx-cborport-rtos@media/qnx-cborport-demo.mp4](https://cdn.jsdelivr.net/gh/cocvn157/qnx-cborport-rtos@media/qnx-cborport-demo.mp4)

![QnxCborPort Interactive RFC 8949 Wire Dissector and Static Arena Gauge](demo/screenshot.png)

---

## Why QnxCborPort

Upstream C CBOR libraries (`libcbor`, dynamic `tinycbor` builders) allocate heap memory (`malloc`/`realloc`), accept non-canonical integer lengths or indefinite-length streams (`0x1f`), and compare MAC tags using early-exit `memcmp()`. Inside safety-critical QNX Neutrino 8.0 resource managers handling CAN-to-HMI ADAS telemetry or medical actuator commands, heap fragmentation, unbounded recursion, and parser-differential malleability violate deterministic WCET and integrity budgets.

**QnxCborPort** delivers an open-source, MIT-licensed, **zero-allocation C11** port of RFC 8949 deterministic CBOR + RFC 9052 COSE-MAC0 (HMAC-SHA256), wrapped in a ready-to-cross-compile **QNX Neutrino 8.0 `/dev/cbor_gate` `iofunc` resource manager**, paired with a bit-exact TypeScript wire dissector and a **5-module interactive QNX 8.0 porting codelab**.

---

## Architecture

### 1. Authentic MIT C11 Library & QNX Neutrino 8.0 Resource Manager (`qnx_target/`)

| File | Responsibility | Heap Allocs |
| :--- | :--- | :---: |
| [`qnx_target/qnx_cbor.h`](qnx_target/qnx_cbor.h) | Public C11 API, compile-time bounds (`QCBOR_MAX_DEPTH = 8`, `QCBOR_ARENA_BYTES = 2048`), deterministic error enum | `0` |
| [`qnx_target/qnx_cbor.c`](qnx_target/qnx_cbor.c) | Zero-`malloc` RFC 8949 canonical encoder & strict validator (rejects `0x1f` indefinite-length, non-minimal ints, unsorted/duplicate map keys, invalid UTF-8, depth `> 8`, trailing garbage) + self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and `volatile` constant-time `qcbor_ct_memeq()` | `0` |
| [`qnx_target/qnx_cbor_resmgr.c`](qnx_target/qnx_cbor_resmgr.c) | QNX Neutrino 8.0 `/dev/cbor_gate` resource manager (`dispatch_create`, `iofunc_func_init`, `iofunc_attr_init`, `resmgr_attach`, `io_write`, `io_read`, `io_devctl`, `ClockCycles()` / `SYSPAGE_ENTRY(qtime)->cycles_per_sec` timing) + portable C11 host self-test harness | `0` |
| [`qnx_target/Makefile`](qnx_target/Makefile) | QNX SDP 8.0 `qcc` cross-compilation (`ARCH=aarch64le` & `ARCH=x86_64`) with `-std=c11 -O2 -Wall -Wextra -Werror -Wconversion -fno-exceptions` | — |

### 2. Bit-Exact TypeScript Engine & Interactive Workbench (`src/`)

- **Live Hex / Byte-Span Dissector (`#workbench`):** Click or hover any CBOR byte to inspect its `MT (3-bit) | AI (5-bit)` layout, RFC 8949 rule, and owning AST node span.
- **1-Click Tamper & Attack Injector:** Flip any byte (`^0x01`, `^0x08`, `^0x20`) or inject an indefinite-length marker (`0xbf`) to watch strict canonical validation (`EINVAL`) or constant-time COSE-MAC0 verification (`EACCES`) fail deterministically in real time.
- **Four QNX 8.0 IPC Frame Presets:**
  1. **ADAS CAN-to-HMI Vehicle Telemetry Frame** — canonical valid + COSE-MAC0 verified (`EOK`, `209 B`, `0` heap allocs, `7.61 us` est. A72).
  2. **Surgical Actuator Dose Command** — canonical valid + bounded nesting proof (`EOK`, `163 B`, depth `2/8`).
  3. **Malformed Indefinite-Length / Non-Canonical Attack Frame** — rejected at exact inner offset `0x16` (`ERR_INDEFINITE_FORBIDDEN`, `EINVAL`).
  4. **Tampered COSE-MAC0 Payload** — valid CBOR syntax with 1-bit `brake_kpa` mutation (`420 -> 2468`) caught by constant-time HMAC-SHA256 (`32/32` tag bytes differ, `EACCES`).
- **JSON <-> Canonical CBOR Round-Trip Studio:** Edit telemetry JSON live, re-encode with RFC 8949 §4.2.1 bytewise lexicographic key sorting, and re-sign a Tag-17 COSE-MAC0 envelope.
- **5-Module Interactive `#codelab`:** Step-by-step QNX 8.0 porting guide covering static arenas, RFC 8949 canonical enforcement, constant-time COSE-MAC0, `/dev/cbor_gate` `resmgr_attach`/`iofunc`, and `qcc` cross-compilation + `.kev` latency profiling, complete with copyable commands and verification checks.

---

## Quick Start

### Web Inspector, Tests & CLI Conformance Audit

```bash
npm install
npm run test          # 76 Vitest tests (RFC 8949 Appendix A, rejections, COSE-MAC0, scenarios, C11 audit)
npm run typecheck     # TypeScript strict check (0 errors)
npm run audit:cli     # CLI conformance & security audit across all RFC vectors and QNX IPC scenarios
npm run dev           # Launch interactive wire dissector & #codelab locally
```

### Cross-Compile for QNX Neutrino 8.0 (`aarch64le` / `x86_64`)

```bash
# Source your QNX Software Development Platform 8.0 environment
source ~/qnx800/qnxsdp-env.sh

# Build libqnxcbor.a and /dev/cbor_gate resource manager for ARM64 (RPi 4 / i.MX8)
make -C qnx_target ARCH=aarch64le

# Or build for x86_64 QNX 8.0 QEMU VM
make -C qnx_target ARCH=x86_64

# Verify zero dynamic heap symbols in libqnxcbor.a
ntoaarch64-nm -u qnx_target/build/aarch64le/libqnxcbor.a | grep -E "malloc|calloc|realloc|free" || echo "PASS: 0 heap symbols"

# Run on QNX 8.0 target
on -p 20r ./qnx_target/build/aarch64le/qnx_cbor_resmgr &
cat /dev/cbor_gate
```

### Host C11 Self-Test (Linux / macOS / MSYS2)

```bash
make -C qnx_target host-test
```

---

## License

MIT License — Copyright (c) 2026 Luu Quoc Trung (`@cocvn157`). See [LICENSE](LICENSE).
