/**
 * @file qnx_cbor.h
 * @brief Zero-Allocation C11 RFC 8949 Deterministic CBOR + COSE-MAC0 Codec
 *        for QNX Neutrino 8.0 RTOS (/dev/cbor_gate Resource Manager Port).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Luu Quoc Trung (@cocvn157)
 *
 * Design guarantees:
 *  - Zero dynamic heap allocation (no malloc/calloc/realloc/free).
 *  - Fixed caller-owned arena (default QCBOR_ARENA_BYTES = 2048 B).
 *  - Strict RFC 8949 Section 4.2 deterministic encoding and validation:
 *      * Rejects indefinite-length items (additional info 31 / 0x1f).
 *      * Rejects non-minimal integer/length encodings.
 *      * Enforces RFC 8949 Section 4.2.1 bytewise lexicographic map key ordering.
 *      * Rejects duplicate map keys and trailing garbage bytes.
 *      * Enforces recursion/nesting depth <= QCBOR_MAX_DEPTH (8).
 *  - Self-contained FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and constant-time
 *    RFC 9052 COSE_Mac0 (Tag 17, alg HMAC 256/256) verification.
 */

#ifndef QNX_CBOR_H
#define QNX_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Compile-time deterministic safety bounds (MISRA C:2012 friendly)
 * ========================================================================= */
#define QCBOR_MAX_DEPTH         (8U)
#define QCBOR_ARENA_BYTES       (2048U)
#define QCBOR_SHA256_BYTES      (32U)
#define QCBOR_COSE_TAG_BYTES    (32U)
#define QCBOR_COSE_MAC0_TAG_NUM (17ULL)
#define QCBOR_COSE_ALG_HMAC256  (5LL)

/* =========================================================================
 * RFC 8949 Major Types (high 3 bits of initial byte)
 * ========================================================================= */
typedef enum qcbor_major_type {
    QCBOR_MT_UINT   = 0U, /* Unsigned integer 0..2^64-1 */
    QCBOR_MT_NINT   = 1U, /* Negative integer -1..-2^64 */
    QCBOR_MT_BSTR   = 2U, /* Definite-length byte string */
    QCBOR_MT_TSTR   = 3U, /* Definite-length UTF-8 text string */
    QCBOR_MT_ARRAY  = 4U, /* Definite-length array of data items */
    QCBOR_MT_MAP    = 5U, /* Definite-length map of canonical key/value pairs */
    QCBOR_MT_TAG    = 6U, /* Semantic tag (e.g., 17 for COSE_Mac0) */
    QCBOR_MT_SIMPLE = 7U  /* Simple values (false/true/null) & IEEE-754 */
} qcbor_major_type_t;

/* =========================================================================
 * Deterministic Status & Rejection Codes
 * ========================================================================= */
typedef enum qcbor_err {
    QCBOR_OK                        = 0,
    QCBOR_ERR_INVALID_ARG           = -1,
    QCBOR_ERR_BUFFER_OVERFLOW       = -2,
    QCBOR_ERR_UNEXPECTED_EOF        = -3,
    QCBOR_ERR_INDEFINITE_FORBIDDEN  = -4,
    QCBOR_ERR_RESERVED_AI           = -5,
    QCBOR_ERR_NON_CANONICAL_INT     = -6,
    QCBOR_ERR_MAX_DEPTH_EXCEEDED    = -7,
    QCBOR_ERR_NON_CANONICAL_KEY_ORD = -8,
    QCBOR_ERR_DUPLICATE_KEY         = -9,
    QCBOR_ERR_TRAILING_BYTES        = -10,
    QCBOR_ERR_INVALID_UTF8          = -11,
    QCBOR_ERR_UNSUPPORTED_SIMPLE    = -12,
    QCBOR_ERR_COSE_STRUCTURE        = -13,
    QCBOR_ERR_COSE_MAC_MISMATCH     = -14
} qcbor_err_t;

/* =========================================================================
 * Zero-Allocation Encoder & Strict Decoder Contexts
 * ========================================================================= */
typedef struct qcbor_enc {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    qcbor_err_t err;
} qcbor_enc_t;

typedef struct qcbor_slice {
    const uint8_t *ptr;
    size_t         len;
} qcbor_slice_t;

typedef struct qcbor_dec {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
    uint32_t       max_depth_seen;
    uint32_t       item_count;
    size_t         err_offset;
    qcbor_err_t    err;
} qcbor_dec_t;

typedef struct qcbor_cose_mac0_view {
    qcbor_slice_t protected_hdr;
    qcbor_slice_t unprotected_hdr;
    qcbor_slice_t payload;
    qcbor_slice_t tag;
    bool          has_tag17;
} qcbor_cose_mac0_view_t;

typedef struct qcbor_gate_stats {
    uint64_t frames_received;
    uint64_t frames_accepted;
    uint64_t frames_rejected_cbor;
    uint64_t frames_rejected_mac;
    int32_t  last_error_code;
    uint32_t last_error_offset;
    uint32_t max_depth_observed;
    uint32_t arena_capacity_bytes;
    uint32_t peak_arena_bytes;
    uint64_t total_cycles;
    uint64_t max_cycles;
    uint64_t cycles_per_sec;
} qcbor_gate_stats_t;

/* =========================================================================
 * Encoder API (RFC 8949 Section 4.2 Shortest Canonical Representation)
 * ========================================================================= */
void        qcbor_enc_init(qcbor_enc_t *enc, uint8_t *buf, size_t cap);
qcbor_err_t qcbor_enc_uint(qcbor_enc_t *enc, uint64_t value);
qcbor_err_t qcbor_enc_nint(qcbor_enc_t *enc, int64_t value);
qcbor_err_t qcbor_enc_int(qcbor_enc_t *enc, int64_t value);
qcbor_err_t qcbor_enc_bstr(qcbor_enc_t *enc, const uint8_t *data, size_t len);
qcbor_err_t qcbor_enc_tstr(qcbor_enc_t *enc, const char *str, size_t len);
qcbor_err_t qcbor_enc_array_hdr(qcbor_enc_t *enc, size_t count);
qcbor_err_t qcbor_enc_map_hdr(qcbor_enc_t *enc, size_t pairs);
qcbor_err_t qcbor_enc_tag(qcbor_enc_t *enc, uint64_t tag_num);
qcbor_err_t qcbor_enc_bool(qcbor_enc_t *enc, bool value);
qcbor_err_t qcbor_enc_null(qcbor_enc_t *enc);

/* =========================================================================
 * Strict Canonical Decoder / Validator API (0 Heap Allocations)
 * ========================================================================= */
void        qcbor_dec_init(qcbor_dec_t *dec, const uint8_t *buf, size_t len);
qcbor_err_t qcbor_validate_canonical(qcbor_dec_t *dec);
qcbor_err_t qcbor_dec_head(qcbor_dec_t *dec, qcbor_major_type_t *mt_out, uint64_t *arg_out);
const char *qcbor_err_str(qcbor_err_t err);

/* =========================================================================
 * Self-Contained SHA-256, HMAC-SHA256 & Constant-Time COSE-MAC0 API
 * ========================================================================= */
void qcbor_sha256(const uint8_t *msg, size_t msg_len, uint8_t digest[QCBOR_SHA256_BYTES]);
void qcbor_hmac_sha256(
    const uint8_t *key,
    size_t         key_len,
    const uint8_t *msg,
    size_t         msg_len,
    uint8_t        out[QCBOR_SHA256_BYTES]
);
bool qcbor_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

/**
 * @brief Parse and verify an RFC 9052 COSE_Mac0 envelope (Tag 17) inside
 *        caller-supplied stack/BSS memory with zero heap allocations.
 */
qcbor_err_t qcbor_cose_mac0_verify(
    const uint8_t          *envelope,
    size_t                  envelope_len,
    const uint8_t          *key,
    size_t                  key_len,
    const uint8_t          *external_aad,
    size_t                  external_aad_len,
    uint8_t                 scratch_arena[QCBOR_ARENA_BYTES],
    qcbor_cose_mac0_view_t *view_out,
    size_t                 *err_offset_out,
    uint32_t               *max_depth_out
);

/**
 * @brief Sign a canonical CBOR payload into a Tag-17 COSE_Mac0 envelope
 *        using caller-supplied buffer and zero heap allocations.
 */
qcbor_err_t qcbor_cose_mac0_sign(
    const uint8_t *payload,
    size_t         payload_len,
    const uint8_t *key,
    size_t         key_len,
    const uint8_t *kid,
    size_t         kid_len,
    uint8_t       *out_buf,
    size_t         out_cap,
    size_t        *out_len
);

#ifdef __cplusplus
}
#endif

#endif /* QNX_CBOR_H */
