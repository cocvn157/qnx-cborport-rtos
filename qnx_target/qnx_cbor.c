/**
 * @file qnx_cbor.c
 * @brief Zero-Allocation C11 RFC 8949 Deterministic CBOR + COSE-MAC0 Codec.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Luu Quoc Trung (@cocvn157)
 *
 * Strictly forbids dynamic heap allocation (no stdlib malloc/free).
 * Designed for deterministic WCET inside QNX Neutrino 8.0 resource managers.
 */

#include "qnx_cbor.h"
#include <string.h>

/* =========================================================================
 * Internal helpers
 * ========================================================================= */
static qcbor_err_t enc_put_byte(qcbor_enc_t *enc, uint8_t b) {
    if (enc->err != QCBOR_OK) {
        return enc->err;
    }
    if (enc->len >= enc->cap) {
        enc->err = QCBOR_ERR_BUFFER_OVERFLOW;
        return enc->err;
    }
    enc->buf[enc->len++] = b;
    return QCBOR_OK;
}

static qcbor_err_t enc_put_bytes(qcbor_enc_t *enc, const uint8_t *src, size_t n) {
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
}

static qcbor_err_t enc_head(qcbor_enc_t *enc, qcbor_major_type_t mt, uint64_t val) {
    const uint8_t hi = (uint8_t)(((uint8_t)mt & 0x07U) << 5U);

    if (val < 24ULL) {
        return enc_put_byte(enc, (uint8_t)(hi | (uint8_t)val));
    }
    if (val <= 0xFFULL) {
        uint8_t tmp[2];
        tmp[0] = (uint8_t)(hi | 24U);
        tmp[1] = (uint8_t)val;
        return enc_put_bytes(enc, tmp, 2U);
    }
    if (val <= 0xFFFFULL) {
        uint8_t tmp[3];
        tmp[0] = (uint8_t)(hi | 25U);
        tmp[1] = (uint8_t)(val >> 8U);
        tmp[2] = (uint8_t)(val & 0xFFU);
        return enc_put_bytes(enc, tmp, 3U);
    }
    if (val <= 0xFFFFFFFFULL) {
        uint8_t tmp[5];
        tmp[0] = (uint8_t)(hi | 26U);
        tmp[1] = (uint8_t)((val >> 24U) & 0xFFU);
        tmp[2] = (uint8_t)((val >> 16U) & 0xFFU);
        tmp[3] = (uint8_t)((val >> 8U) & 0xFFU);
        tmp[4] = (uint8_t)(val & 0xFFU);
        return enc_put_bytes(enc, tmp, 5U);
    }
    {
        uint8_t tmp[9];
        tmp[0] = (uint8_t)(hi | 27U);
        tmp[1] = (uint8_t)((val >> 56U) & 0xFFU);
        tmp[2] = (uint8_t)((val >> 48U) & 0xFFU);
        tmp[3] = (uint8_t)((val >> 40U) & 0xFFU);
        tmp[4] = (uint8_t)((val >> 32U) & 0xFFU);
        tmp[5] = (uint8_t)((val >> 24U) & 0xFFU);
        tmp[6] = (uint8_t)((val >> 16U) & 0xFFU);
        tmp[7] = (uint8_t)((val >> 8U) & 0xFFU);
        tmp[8] = (uint8_t)(val & 0xFFU);
        return enc_put_bytes(enc, tmp, 9U);
    }
}

void qcbor_enc_init(qcbor_enc_t *enc, uint8_t *buf, size_t cap) {
    if (enc == NULL) {
        return;
    }
    enc->buf = buf;
    enc->cap = (buf != NULL) ? cap : 0U;
    enc->len = 0U;
    enc->err = (buf != NULL) ? QCBOR_OK : QCBOR_ERR_INVALID_ARG;
}

qcbor_err_t qcbor_enc_uint(qcbor_enc_t *enc, uint64_t value) {
    if (enc == NULL) {
        return QCBOR_ERR_INVALID_ARG;
    }
    return enc_head(enc, QCBOR_MT_UINT, value);
}

qcbor_err_t qcbor_enc_nint(qcbor_enc_t *enc, int64_t value) {
    if ((enc == NULL) || (value >= 0)) {
        return QCBOR_ERR_INVALID_ARG;
    }
    /* RFC 8949: Major 1 encodes (-1 - arg), avoiding INT64_MIN UB */
    uint64_t mag = (uint64_t)(-(value + 1LL));
    return enc_head(enc, QCBOR_MT_NINT, mag);
}

qcbor_err_t qcbor_enc_int(qcbor_enc_t *enc, int64_t value) {
    if (value >= 0) {
        return qcbor_enc_uint(enc, (uint64_t)value);
    }
    return qcbor_enc_nint(enc, value);
}

qcbor_err_t qcbor_enc_bstr(qcbor_enc_t *enc, const uint8_t *data, size_t len) {
    if ((enc == NULL) || ((data == NULL) && (len > 0U))) {
        return QCBOR_ERR_INVALID_ARG;
    }
    qcbor_err_t rc = enc_head(enc, QCBOR_MT_BSTR, (uint64_t)len);
    if (rc != QCBOR_OK) {
        return rc;
    }
    return enc_put_bytes(enc, data, len);
}

qcbor_err_t qcbor_enc_tstr(qcbor_enc_t *enc, const char *str, size_t len) {
    if ((enc == NULL) || ((str == NULL) && (len > 0U))) {
        return QCBOR_ERR_INVALID_ARG;
    }
    qcbor_err_t rc = enc_head(enc, QCBOR_MT_TSTR, (uint64_t)len);
    if (rc != QCBOR_OK) {
        return rc;
    }
    return enc_put_bytes(enc, (const uint8_t *)str, len);
}

qcbor_err_t qcbor_enc_array_hdr(qcbor_enc_t *enc, size_t count) {
    if (enc == NULL) {
        return QCBOR_ERR_INVALID_ARG;
    }
    return enc_head(enc, QCBOR_MT_ARRAY, (uint64_t)count);
}

qcbor_err_t qcbor_enc_map_hdr(qcbor_enc_t *enc, size_t pairs) {
    if (enc == NULL) {
        return QCBOR_ERR_INVALID_ARG;
    }
    return enc_head(enc, QCBOR_MT_MAP, (uint64_t)pairs);
}

qcbor_err_t qcbor_enc_tag(qcbor_enc_t *enc, uint64_t tag_num) {
    if (enc == NULL) {
        return QCBOR_ERR_INVALID_ARG;
    }
    return enc_head(enc, QCBOR_MT_TAG, tag_num);
}

qcbor_err_t qcbor_enc_bool(qcbor_enc_t *enc, bool value) {
    if (enc == NULL) {
        return QCBOR_ERR_INVALID_ARG;
    }
    return enc_put_byte(enc, value ? 0xF5U : 0xF4U);
}

qcbor_err_t qcbor_enc_null(qcbor_enc_t *enc) {
    if (enc == NULL) {
        return QCBOR_ERR_INVALID_ARG;
    }
    return enc_put_byte(enc, 0xF6U);
}

/* =========================================================================
 * Strict RFC 8949 UTF-8 Validator (zero allocation)
 * ========================================================================= */
static bool is_valid_utf8(const uint8_t *s, size_t len) {
    size_t i = 0U;
    while (i < len) {
        uint8_t c = s[i];
        if (c <= 0x7FU) {
            i += 1U;
        } else if ((c >= 0xC2U) && (c <= 0xDFU)) {
            if ((i + 1U >= len) || ((s[i + 1U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 2U;
        } else if (c == 0xE0U) {
            if ((i + 2U >= len) || (s[i + 1U] < 0xA0U) || (s[i + 1U] > 0xBFU) ||
                ((s[i + 2U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 3U;
        } else if (((c >= 0xE1U) && (c <= 0xECU)) || ((c >= 0xEEU) && (c <= 0xEFU))) {
            if ((i + 2U >= len) || ((s[i + 1U] & 0xC0U) != 0x80U) ||
                ((s[i + 2U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 3U;
        } else if (c == 0xEDU) {
            if ((i + 2U >= len) || (s[i + 1U] < 0x80U) || (s[i + 1U] > 0x9FU) ||
                ((s[i + 2U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 3U;
        } else if (c == 0xF0U) {
            if ((i + 3U >= len) || (s[i + 1U] < 0x90U) || (s[i + 1U] > 0xBFU) ||
                ((s[i + 2U] & 0xC0U) != 0x80U) || ((s[i + 3U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 4U;
        } else if ((c >= 0xF1U) && (c <= 0xF3U)) {
            if ((i + 3U >= len) || ((s[i + 1U] & 0xC0U) != 0x80U) ||
                ((s[i + 2U] & 0xC0U) != 0x80U) || ((s[i + 3U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 4U;
        } else if (c == 0xF4U) {
            if ((i + 3U >= len) || (s[i + 1U] < 0x80U) || (s[i + 1U] > 0x8FU) ||
                ((s[i + 2U] & 0xC0U) != 0x80U) || ((s[i + 3U] & 0xC0U) != 0x80U)) {
                return false;
            }
            i += 4U;
        } else {
            return false;
        }
    }
    return true;
}

/* =========================================================================
 * Strict Canonical Decoder Implementation
 * ========================================================================= */
void qcbor_dec_init(qcbor_dec_t *dec, const uint8_t *buf, size_t len) {
    if (dec == NULL) {
        return;
    }
    dec->buf            = buf;
    dec->len            = (buf != NULL) ? len : 0U;
    dec->pos            = 0U;
    dec->max_depth_seen = 0U;
    dec->item_count     = 0U;
    dec->err_offset     = 0U;
    dec->err            = (buf != NULL) ? QCBOR_OK : QCBOR_ERR_INVALID_ARG;
}

static qcbor_err_t dec_fail(qcbor_dec_t *dec, qcbor_err_t code, size_t offset) {
    dec->err        = code;
    dec->err_offset = offset;
    return code;
}

qcbor_err_t qcbor_dec_head(qcbor_dec_t *dec, qcbor_major_type_t *mt_out, uint64_t *arg_out) {
    if ((dec == NULL) || (mt_out == NULL) || (arg_out == NULL)) {
        return QCBOR_ERR_INVALID_ARG;
    }
    if (dec->pos >= dec->len) {
        return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
    }

    const size_t head_pos = dec->pos;
    const uint8_t ib      = dec->buf[dec->pos++];
    const qcbor_major_type_t mt = (qcbor_major_type_t)((ib >> 5U) & 0x07U);
    const uint8_t ai      = (uint8_t)(ib & 0x1FU);

    if (ai == 31U) {
        return dec_fail(dec, QCBOR_ERR_INDEFINITE_FORBIDDEN, head_pos);
    }
    if (ai >= 28U) {
        return dec_fail(dec, QCBOR_ERR_RESERVED_AI, head_pos);
    }

    uint64_t val = 0ULL;
    if (ai < 24U) {
        val = (uint64_t)ai;
    } else if (ai == 24U) {
        if ((dec->len - dec->pos) < 1U) {
            return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
        }
        val = (uint64_t)dec->buf[dec->pos++];
        if ((mt != QCBOR_MT_SIMPLE) && (val < 24ULL)) {
            return dec_fail(dec, QCBOR_ERR_NON_CANONICAL_INT, head_pos);
        }
        if ((mt == QCBOR_MT_SIMPLE) && (val < 32ULL)) {
            return dec_fail(dec, QCBOR_ERR_NON_CANONICAL_INT, head_pos);
        }
    } else if (ai == 25U) {
        if ((dec->len - dec->pos) < 2U) {
            return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
        }
        val = ((uint64_t)dec->buf[dec->pos] << 8U) | (uint64_t)dec->buf[dec->pos + 1U];
        dec->pos += 2U;
        if ((mt != QCBOR_MT_SIMPLE) && (val <= 0xFFULL)) {
            return dec_fail(dec, QCBOR_ERR_NON_CANONICAL_INT, head_pos);
        }
    } else if (ai == 26U) {
        if ((dec->len - dec->pos) < 4U) {
            return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
        }
        val = ((uint64_t)dec->buf[dec->pos] << 24U) |
              ((uint64_t)dec->buf[dec->pos + 1U] << 16U) |
              ((uint64_t)dec->buf[dec->pos + 2U] << 8U) |
              ((uint64_t)dec->buf[dec->pos + 3U]);
        dec->pos += 4U;
        if ((mt != QCBOR_MT_SIMPLE) && (val <= 0xFFFFULL)) {
            return dec_fail(dec, QCBOR_ERR_NON_CANONICAL_INT, head_pos);
        }
    } else { /* ai == 27U */
        if ((dec->len - dec->pos) < 8U) {
            return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
        }
        val = ((uint64_t)dec->buf[dec->pos] << 56U) |
              ((uint64_t)dec->buf[dec->pos + 1U] << 48U) |
              ((uint64_t)dec->buf[dec->pos + 2U] << 40U) |
              ((uint64_t)dec->buf[dec->pos + 3U] << 32U) |
              ((uint64_t)dec->buf[dec->pos + 4U] << 24U) |
              ((uint64_t)dec->buf[dec->pos + 5U] << 16U) |
              ((uint64_t)dec->buf[dec->pos + 6U] << 8U) |
              ((uint64_t)dec->buf[dec->pos + 7U]);
        dec->pos += 8U;
        if ((mt != QCBOR_MT_SIMPLE) && (val <= 0xFFFFFFFFULL)) {
            return dec_fail(dec, QCBOR_ERR_NON_CANONICAL_INT, head_pos);
        }
    }

    *mt_out  = mt;
    *arg_out = val;
    return QCBOR_OK;
}

/* RFC 8949 Section 4.2.1 bytewise lexicographic ordering of encoded CBOR keys */
static int cmp_canonical_key(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    const size_t min_len = (a_len < b_len) ? a_len : b_len;
    if (min_len > 0U) {
        int c = memcmp(a, b, min_len);
        if (c != 0) {
            return c;
        }
    }
    if (a_len < b_len) {
        return -1;
    }
    if (a_len > b_len) {
        return 1;
    }
    return 0;
}

static qcbor_err_t validate_item(qcbor_dec_t *dec, uint32_t depth) {
    if (depth > QCBOR_MAX_DEPTH) {
        return dec_fail(dec, QCBOR_ERR_MAX_DEPTH_EXCEEDED, dec->pos);
    }
    if (depth > dec->max_depth_seen) {
        dec->max_depth_seen = depth;
    }

    const size_t item_start = dec->pos;
    qcbor_major_type_t mt   = QCBOR_MT_UINT;
    uint64_t arg            = 0ULL;

    qcbor_err_t rc = qcbor_dec_head(dec, &mt, &arg);
    if (rc != QCBOR_OK) {
        return rc;
    }
    dec->item_count++;

    switch (mt) {
        case QCBOR_MT_UINT:
        case QCBOR_MT_NINT:
            return QCBOR_OK;

        case QCBOR_MT_BSTR:
            if (arg > (uint64_t)(dec->len - dec->pos)) {
                return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
            }
            dec->pos += (size_t)arg;
            return QCBOR_OK;

        case QCBOR_MT_TSTR:
            if (arg > (uint64_t)(dec->len - dec->pos)) {
                return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, dec->pos);
            }
            if (!is_valid_utf8(&dec->buf[dec->pos], (size_t)arg)) {
                return dec_fail(dec, QCBOR_ERR_INVALID_UTF8, dec->pos);
            }
            dec->pos += (size_t)arg;
            return QCBOR_OK;

        case QCBOR_MT_ARRAY: {
            if (arg > (uint64_t)(dec->len - dec->pos)) {
                return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, item_start);
            }
            for (uint64_t i = 0ULL; i < arg; ++i) {
                rc = validate_item(dec, depth + 1U);
                if (rc != QCBOR_OK) {
                    return rc;
                }
            }
            return QCBOR_OK;
        }

        case QCBOR_MT_MAP: {
            if (arg > (uint64_t)((dec->len - dec->pos) / 2U)) {
                return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, item_start);
            }
            const uint8_t *prev_key_ptr = NULL;
            size_t         prev_key_len = 0U;

            for (uint64_t i = 0ULL; i < arg; ++i) {
                const size_t key_start = dec->pos;
                rc = validate_item(dec, depth + 1U);
                if (rc != QCBOR_OK) {
                    return rc;
                }
                const uint8_t *cur_key_ptr = &dec->buf[key_start];
                const size_t   cur_key_len = dec->pos - key_start;

                if (prev_key_ptr != NULL) {
                    int ord = cmp_canonical_key(prev_key_ptr, prev_key_len, cur_key_ptr, cur_key_len);
                    if (ord == 0) {
                        return dec_fail(dec, QCBOR_ERR_DUPLICATE_KEY, key_start);
                    }
                    if (ord > 0) {
                        return dec_fail(dec, QCBOR_ERR_NON_CANONICAL_KEY_ORD, key_start);
                    }
                }
                prev_key_ptr = cur_key_ptr;
                prev_key_len = cur_key_len;

                rc = validate_item(dec, depth + 1U);
                if (rc != QCBOR_OK) {
                    return rc;
                }
            }
            return QCBOR_OK;
        }

        case QCBOR_MT_TAG:
            return validate_item(dec, depth + 1U);

        case QCBOR_MT_SIMPLE: {
            const uint8_t ai = (uint8_t)(dec->buf[item_start] & 0x1FU);
            /* Allow false (20), true (21), null (22), undefined (23), floats (25..27) */
            if ((ai >= 20U) && (ai <= 23U)) {
                return QCBOR_OK;
            }
            if ((ai >= 25U) && (ai <= 27U)) {
                return QCBOR_OK;
            }
            return dec_fail(dec, QCBOR_ERR_UNSUPPORTED_SIMPLE, item_start);
        }

        default:
            return dec_fail(dec, QCBOR_ERR_INVALID_ARG, item_start);
    }
}

qcbor_err_t qcbor_validate_canonical(qcbor_dec_t *dec) {
    if ((dec == NULL) || (dec->buf == NULL)) {
        return QCBOR_ERR_INVALID_ARG;
    }
    if (dec->len == 0U) {
        return dec_fail(dec, QCBOR_ERR_UNEXPECTED_EOF, 0U);
    }
    if (dec->len > QCBOR_ARENA_BYTES) {
        return dec_fail(dec, QCBOR_ERR_BUFFER_OVERFLOW, QCBOR_ARENA_BYTES);
    }
    qcbor_err_t rc = validate_item(dec, 0U);
    if (rc != QCBOR_OK) {
        return rc;
    }
    if (dec->pos != dec->len) {
        return dec_fail(dec, QCBOR_ERR_TRAILING_BYTES, dec->pos);
    }
    return QCBOR_OK;
}

const char *qcbor_err_str(qcbor_err_t err) {
    switch (err) {
        case QCBOR_OK:                        return "QCBOR_OK";
        case QCBOR_ERR_INVALID_ARG:           return "ERR_INVALID_ARG";
        case QCBOR_ERR_BUFFER_OVERFLOW:       return "ERR_BUFFER_OVERFLOW";
        case QCBOR_ERR_UNEXPECTED_EOF:        return "ERR_UNEXPECTED_EOF";
        case QCBOR_ERR_INDEFINITE_FORBIDDEN:  return "ERR_INDEFINITE_FORBIDDEN";
        case QCBOR_ERR_RESERVED_AI:           return "ERR_RESERVED_AI";
        case QCBOR_ERR_NON_CANONICAL_INT:     return "ERR_NON_CANONICAL_INT";
        case QCBOR_ERR_MAX_DEPTH_EXCEEDED:    return "ERR_MAX_DEPTH_EXCEEDED";
        case QCBOR_ERR_NON_CANONICAL_KEY_ORD: return "ERR_NON_CANONICAL_KEY_ORDER";
        case QCBOR_ERR_DUPLICATE_KEY:         return "ERR_DUPLICATE_KEY";
        case QCBOR_ERR_TRAILING_BYTES:        return "ERR_TRAILING_BYTES";
        case QCBOR_ERR_INVALID_UTF8:          return "ERR_INVALID_UTF8";
        case QCBOR_ERR_UNSUPPORTED_SIMPLE:    return "ERR_UNSUPPORTED_SIMPLE";
        case QCBOR_ERR_COSE_STRUCTURE:        return "ERR_COSE_STRUCTURE";
        case QCBOR_ERR_COSE_MAC_MISMATCH:     return "ERR_COSE_MAC_MISMATCH";
        default:                              return "ERR_UNKNOWN";
    }
}

/* =========================================================================
 * Self-Contained FIPS 180-4 SHA-256 (0 Heap Allocations)
 * ========================================================================= */
static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

typedef struct sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  block[64];
    size_t   block_len;
} sha256_ctx_t;

static void sha256_compress(sha256_ctx_t *ctx, const uint8_t blk[64]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; ++i) {
        w[i] = ((uint32_t)blk[i * 4U] << 24U) |
               ((uint32_t)blk[i * 4U + 1U] << 16U) |
               ((uint32_t)blk[i * 4U + 2U] << 8U) |
               ((uint32_t)blk[i * 4U + 3U]);
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
        uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t S1   = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch   = (e & f) ^ ((~e) & g);
        uint32_t tmp1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0   = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj  = (a & b) ^ (a & c) ^ (b & c);
        uint32_t tmp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + tmp1;
        d = c;
        c = b;
        b = a;
        a = tmp1 + tmp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->state[0]  = 0x6a09e667U;
    ctx->state[1]  = 0xbb67ae85U;
    ctx->state[2]  = 0x3c6ef372U;
    ctx->state[3]  = 0xa54ff53aU;
    ctx->state[4]  = 0x510e527fU;
    ctx->state[5]  = 0x9b05688cU;
    ctx->state[6]  = 0x1f83d9abU;
    ctx->state[7]  = 0x5be0cd19U;
    ctx->bitlen    = 0ULL;
    ctx->block_len = 0U;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        ctx->block[ctx->block_len++] = data[i];
        if (ctx->block_len == 64U) {
            sha256_compress(ctx, ctx->block);
            ctx->bitlen   += 512ULL;
            ctx->block_len = 0U;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t digest[QCBOR_SHA256_BYTES]) {
    const uint64_t total_bits = ctx->bitlen + ((uint64_t)ctx->block_len * 8ULL);
    ctx->block[ctx->block_len++] = 0x80U;
    if (ctx->block_len > 56U) {
        while (ctx->block_len < 64U) {
            ctx->block[ctx->block_len++] = 0x00U;
        }
        sha256_compress(ctx, ctx->block);
        ctx->block_len = 0U;
    }
    while (ctx->block_len < 56U) {
        ctx->block[ctx->block_len++] = 0x00U;
    }
    for (size_t i = 0U; i < 8U; ++i) {
        ctx->block[56U + i] = (uint8_t)((total_bits >> (56U - (i * 8U))) & 0xFFU);
    }
    sha256_compress(ctx, ctx->block);

    for (size_t i = 0U; i < 8U; ++i) {
        digest[i * 4U]      = (uint8_t)((ctx->state[i] >> 24U) & 0xFFU);
        digest[i * 4U + 1U] = (uint8_t)((ctx->state[i] >> 16U) & 0xFFU);
        digest[i * 4U + 2U] = (uint8_t)((ctx->state[i] >> 8U) & 0xFFU);
        digest[i * 4U + 3U] = (uint8_t)(ctx->state[i] & 0xFFU);
    }
}

void qcbor_sha256(const uint8_t *msg, size_t msg_len, uint8_t digest[QCBOR_SHA256_BYTES]) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    if ((msg != NULL) && (msg_len > 0U)) {
        sha256_update(&ctx, msg, msg_len);
    }
    sha256_final(&ctx, digest);
}

void qcbor_hmac_sha256(
    const uint8_t *key,
    size_t         key_len,
    const uint8_t *msg,
    size_t         msg_len,
    uint8_t        out[QCBOR_SHA256_BYTES]
) {
    uint8_t key_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[QCBOR_SHA256_BYTES];

    memset(key_block, 0, sizeof(key_block));
    if (key_len > 64U) {
        qcbor_sha256(key, key_len, key_block);
    } else if ((key != NULL) && (key_len > 0U)) {
        memcpy(key_block, key, key_len);
    }

    for (size_t i = 0U; i < 64U; ++i) {
        ipad[i] = (uint8_t)(key_block[i] ^ 0x36U);
        opad[i] = (uint8_t)(key_block[i] ^ 0x5CU);
    }

    sha256_ctx_t inner;
    sha256_init(&inner);
    sha256_update(&inner, ipad, sizeof(ipad));
    if ((msg != NULL) && (msg_len > 0U)) {
        sha256_update(&inner, msg, msg_len);
    }
    sha256_final(&inner, inner_hash);

    sha256_ctx_t outer;
    sha256_init(&outer);
    sha256_update(&outer, opad, sizeof(opad));
    sha256_update(&outer, inner_hash, sizeof(inner_hash));
    sha256_final(&outer, out);

    /* Scrub key material from stack before return */
    volatile uint8_t *scrub = key_block;
    for (size_t i = 0U; i < sizeof(key_block); ++i) {
        scrub[i] = 0U;
    }
}

bool qcbor_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    if ((a == NULL) || (b == NULL)) {
        return false;
    }
    volatile uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0U);
}

/* =========================================================================
 * RFC 9052 COSE_Mac0 Sign & Constant-Time Verify
 * ========================================================================= */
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
) {
    if ((payload == NULL) || (key == NULL) || (out_buf == NULL) || (out_len == NULL)) {
        return QCBOR_ERR_INVALID_ARG;
    }

    /* Protected header: { 1: 5 } (COSE alg = HMAC 256/256) */
    uint8_t prot_buf[16];
    qcbor_enc_t prot_enc;
    qcbor_enc_init(&prot_enc, prot_buf, sizeof(prot_buf));
    (void)qcbor_enc_map_hdr(&prot_enc, 1U);
    (void)qcbor_enc_uint(&prot_enc, 1ULL);
    (void)qcbor_enc_int(&prot_enc, QCBOR_COSE_ALG_HMAC256);

    /* MAC_structure = ["MAC0", protected_bstr, external_aad_bstr, payload_bstr] */
    uint8_t mac_struct[QCBOR_ARENA_BYTES];
    qcbor_enc_t ms_enc;
    qcbor_enc_init(&ms_enc, mac_struct, sizeof(mac_struct));
    (void)qcbor_enc_array_hdr(&ms_enc, 4U);
    (void)qcbor_enc_tstr(&ms_enc, "MAC0", 4U);
    (void)qcbor_enc_bstr(&ms_enc, prot_enc.buf, prot_enc.len);
    (void)qcbor_enc_bstr(&ms_enc, (const uint8_t *)"", 0U);
    (void)qcbor_enc_bstr(&ms_enc, payload, payload_len);
    if (ms_enc.err != QCBOR_OK) {
        return ms_enc.err;
    }

    uint8_t tag[QCBOR_COSE_TAG_BYTES];
    qcbor_hmac_sha256(key, key_len, ms_enc.buf, ms_enc.len, tag);

    /* Encode Tag 17 [protected, unprotected, payload, tag] */
    qcbor_enc_t env;
    qcbor_enc_init(&env, out_buf, out_cap);
    (void)qcbor_enc_tag(&env, QCBOR_COSE_MAC0_TAG_NUM);
    (void)qcbor_enc_array_hdr(&env, 4U);
    (void)qcbor_enc_bstr(&env, prot_enc.buf, prot_enc.len);
    if ((kid != NULL) && (kid_len > 0U)) {
        (void)qcbor_enc_map_hdr(&env, 1U);
        (void)qcbor_enc_uint(&env, 4ULL); /* COSE header label 4 = kid */
        (void)qcbor_enc_bstr(&env, kid, kid_len);
    } else {
        (void)qcbor_enc_map_hdr(&env, 0U);
    }
    (void)qcbor_enc_bstr(&env, payload, payload_len);
    (void)qcbor_enc_bstr(&env, tag, sizeof(tag));

    if (env.err != QCBOR_OK) {
        return env.err;
    }
    *out_len = env.len;
    return QCBOR_OK;
}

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
) {
    if ((envelope == NULL) || (key == NULL) || (scratch_arena == NULL) || (view_out == NULL)) {
        return QCBOR_ERR_INVALID_ARG;
    }

    /* Step 1: Strict canonical RFC 8949 validation on full envelope */
    qcbor_dec_t validator;
    qcbor_dec_init(&validator, envelope, envelope_len);
    qcbor_err_t rc = qcbor_validate_canonical(&validator);
    if (max_depth_out != NULL) {
        *max_depth_out = validator.max_depth_seen;
    }
    if (rc != QCBOR_OK) {
        if (err_offset_out != NULL) {
            *err_offset_out = validator.err_offset;
        }
        return rc;
    }

    /* Step 2: Unpack Tag 17 (optional) + 4-element COSE_Mac0 array */
    qcbor_dec_t dec;
    qcbor_dec_init(&dec, envelope, envelope_len);
    qcbor_major_type_t mt = QCBOR_MT_UINT;
    uint64_t arg          = 0ULL;
    view_out->has_tag17   = false;

    rc = qcbor_dec_head(&dec, &mt, &arg);
    if (rc != QCBOR_OK) {
        return rc;
    }
    if (mt == QCBOR_MT_TAG) {
        if (arg != QCBOR_COSE_MAC0_TAG_NUM) {
            if (err_offset_out != NULL) {
                *err_offset_out = 0U;
            }
            return QCBOR_ERR_COSE_STRUCTURE;
        }
        view_out->has_tag17 = true;
        rc = qcbor_dec_head(&dec, &mt, &arg);
        if (rc != QCBOR_OK) {
            return rc;
        }
    }
    if ((mt != QCBOR_MT_ARRAY) || (arg != 4ULL)) {
        if (err_offset_out != NULL) {
            *err_offset_out = dec.pos;
        }
        return QCBOR_ERR_COSE_STRUCTURE;
    }

    /* Element 0: protected bstr */
    rc = qcbor_dec_head(&dec, &mt, &arg);
    if ((rc != QCBOR_OK) || (mt != QCBOR_MT_BSTR)) {
        return QCBOR_ERR_COSE_STRUCTURE;
    }
    view_out->protected_hdr.ptr = &dec.buf[dec.pos];
    view_out->protected_hdr.len = (size_t)arg;
    dec.pos += (size_t)arg;

    /* Element 1: unprotected map (skip validated map item) */
    const size_t unprot_start = dec.pos;
    rc = validate_item(&dec, 1U);
    if (rc != QCBOR_OK) {
        return rc;
    }
    view_out->unprotected_hdr.ptr = &dec.buf[unprot_start];
    view_out->unprotected_hdr.len = dec.pos - unprot_start;

    /* Element 2: payload bstr */
    rc = qcbor_dec_head(&dec, &mt, &arg);
    if ((rc != QCBOR_OK) || (mt != QCBOR_MT_BSTR)) {
        return QCBOR_ERR_COSE_STRUCTURE;
    }
    view_out->payload.ptr = &dec.buf[dec.pos];
    view_out->payload.len = (size_t)arg;
    const size_t payload_offset = dec.pos;
    dec.pos += (size_t)arg;

    /* Element 3: 32-byte HMAC-SHA256 tag bstr */
    const size_t tag_head_offset = dec.pos;
    rc = qcbor_dec_head(&dec, &mt, &arg);
    if ((rc != QCBOR_OK) || (mt != QCBOR_MT_BSTR) || (arg != QCBOR_COSE_TAG_BYTES)) {
        if (err_offset_out != NULL) {
            *err_offset_out = tag_head_offset;
        }
        return QCBOR_ERR_COSE_STRUCTURE;
    }
    view_out->tag.ptr = &dec.buf[dec.pos];
    view_out->tag.len = (size_t)arg;

    /* Step 3: Validate inner CBOR payload strictly as canonical RFC 8949 */
    qcbor_dec_t inner_dec;
    qcbor_dec_init(&inner_dec, view_out->payload.ptr, view_out->payload.len);
    rc = qcbor_validate_canonical(&inner_dec);
    if (max_depth_out != NULL) {
        const uint32_t combined = inner_dec.max_depth_seen + 1U;
        if (combined > *max_depth_out) {
            *max_depth_out = combined;
        }
    }
    if (rc != QCBOR_OK) {
        if (err_offset_out != NULL) {
            *err_offset_out = payload_offset + inner_dec.err_offset;
        }
        return rc;
    }

    /* Step 4: Rebuild MAC_structure inside caller scratch arena & constant-time compare */
    qcbor_enc_t ms_enc;
    qcbor_enc_init(&ms_enc, scratch_arena, QCBOR_ARENA_BYTES);
    (void)qcbor_enc_array_hdr(&ms_enc, 4U);
    (void)qcbor_enc_tstr(&ms_enc, "MAC0", 4U);
    (void)qcbor_enc_bstr(&ms_enc, view_out->protected_hdr.ptr, view_out->protected_hdr.len);
    (void)qcbor_enc_bstr(
        &ms_enc,
        (external_aad != NULL) ? external_aad : (const uint8_t *)"",
        (external_aad != NULL) ? external_aad_len : 0U
    );
    (void)qcbor_enc_bstr(&ms_enc, view_out->payload.ptr, view_out->payload.len);
    if (ms_enc.err != QCBOR_OK) {
        return ms_enc.err;
    }

    uint8_t expected_tag[QCBOR_COSE_TAG_BYTES];
    qcbor_hmac_sha256(key, key_len, ms_enc.buf, ms_enc.len, expected_tag);

    if (!qcbor_ct_memeq(expected_tag, view_out->tag.ptr, QCBOR_COSE_TAG_BYTES)) {
        if (err_offset_out != NULL) {
            *err_offset_out = (size_t)(view_out->tag.ptr - envelope);
        }
        return QCBOR_ERR_COSE_MAC_MISMATCH;
    }

    return QCBOR_OK;
}
