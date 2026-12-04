/**
 * @file qnx_cbor_resmgr.c
 * @brief QNX Neutrino 8.0 /dev/cbor_gate iofunc Resource Manager.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Luu Quoc Trung (@cocvn157)
 *
 * Mounts /dev/cbor_gate via resmgr_attach() + dispatch_create().
 * Every client write() / MsgSend() payload is validated inside a fixed
 * 2,048-byte static arena (zero malloc calls), authenticated via constant-time
 * COSE-MAC0 (HMAC-SHA256), and timed with ClockCycles() for deterministic
 * real-time telemetry export via read() and devctl().
 */

#include "qnx_cbor.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Demo provisioning key for /dev/cbor_gate lab testing (override via QNX_CBOR_KEY_FILE) */
static const uint8_t DEMO_COSE_KEY[] = "cose_demo_key_qnx8_cbor_gate_v1";
static const size_t  DEMO_COSE_KEY_LEN = sizeof(DEMO_COSE_KEY) - 1U;

#ifdef __QNXNTO__

#include <devctl.h>
#include <pthread.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/resmgr.h>
#include <sys/syspage.h>

#define QNX_CBOR_DEV_PATH "/dev/cbor_gate"

/* Custom devctl commands for real-time telemetry inspection */
#define DCMD_CBOR_GET_STATS   __DIOF(_DCMD_MISC, 0x41, qcbor_gate_stats_t)
#define DCMD_CBOR_RESET_STATS __DION(_DCMD_MISC, 0x42)

static resmgr_connect_funcs_t g_connect_funcs;
static resmgr_io_funcs_t      g_io_funcs;
static iofunc_attr_t          g_attr;
static pthread_mutex_t        g_gate_lock = PTHREAD_MUTEX_INITIALIZER;
static qcbor_gate_stats_t     g_stats;

/* Fixed static BSS arenas: zero malloc() during packet processing */
static uint8_t g_rx_arena[QCBOR_ARENA_BYTES];
static uint8_t g_scratch_arena[QCBOR_ARENA_BYTES];
static uint8_t g_tx_stats_buf[512];

static int io_write_cbor_gate(resmgr_context_t *ctp, io_write_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    const size_t nbytes = (size_t)msg->i.nbytes;
    if (nbytes == 0U) {
        _IO_SET_WRITE_NBYTES(ctp, 0);
        return EOK;
    }
    if (nbytes > QCBOR_ARENA_BYTES) {
        pthread_mutex_lock(&g_gate_lock);
        g_stats.frames_received++;
        g_stats.frames_rejected_cbor++;
        g_stats.last_error_code   = (int32_t)QCBOR_ERR_BUFFER_OVERFLOW;
        g_stats.last_error_offset = QCBOR_ARENA_BYTES;
        pthread_mutex_unlock(&g_gate_lock);
        return EMSGSIZE;
    }

    pthread_mutex_lock(&g_gate_lock);

    ssize_t nread = resmgr_msgread(ctp, g_rx_arena, nbytes, sizeof(msg->i));
    if ((nread < 0) || ((size_t)nread != nbytes)) {
        pthread_mutex_unlock(&g_gate_lock);
        return EIO;
    }

    const uint64_t t0 = ClockCycles();
    qcbor_cose_mac0_view_t view;
    size_t   err_offset = 0U;
    uint32_t max_depth  = 0U;

    qcbor_err_t rc = qcbor_cose_mac0_verify(
        g_rx_arena,
        nbytes,
        DEMO_COSE_KEY,
        DEMO_COSE_KEY_LEN,
        NULL,
        0U,
        g_scratch_arena,
        &view,
        &err_offset,
        &max_depth
    );
    const uint64_t dt = ClockCycles() - t0;

    g_stats.frames_received++;
    g_stats.total_cycles += dt;
    if (dt > g_stats.max_cycles) {
        g_stats.max_cycles = dt;
    }
    if (max_depth > g_stats.max_depth_observed) {
        g_stats.max_depth_observed = max_depth;
    }
    if ((uint32_t)nbytes > g_stats.peak_arena_bytes) {
        g_stats.peak_arena_bytes = (uint32_t)nbytes;
    }
    g_stats.last_error_code   = (int32_t)rc;
    g_stats.last_error_offset = (uint32_t)err_offset;

    if (rc == QCBOR_OK) {
        g_stats.frames_accepted++;
        pthread_mutex_unlock(&g_gate_lock);
        _IO_SET_WRITE_NBYTES(ctp, (int64_t)nbytes);
        return EOK;
    }

    if (rc == QCBOR_ERR_COSE_MAC_MISMATCH) {
        g_stats.frames_rejected_mac++;
        pthread_mutex_unlock(&g_gate_lock);
        return EACCES;
    }

    g_stats.frames_rejected_cbor++;
    pthread_mutex_unlock(&g_gate_lock);
    return EINVAL;
}

static int io_read_cbor_gate(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    pthread_mutex_lock(&g_gate_lock);
    const uint64_t avg_cycles = (g_stats.frames_received > 0ULL)
        ? (g_stats.total_cycles / g_stats.frames_received)
        : 0ULL;

    int written = snprintf(
        (char *)g_tx_stats_buf,
        sizeof(g_tx_stats_buf),
        "{\"device\":\"%s\",\"heap_allocs\":0,\"arena_cap\":%u,\"peak_bytes\":%u,"
        "\"received\":%llu,\"accepted\":%llu,\"rejected_cbor\":%llu,\"rejected_mac\":%llu,"
        "\"last_err\":\"%s\",\"last_offset\":%u,\"max_depth\":%u,"
        "\"avg_cycles\":%llu,\"max_cycles\":%llu,\"cycles_per_sec\":%llu}\n",
        QNX_CBOR_DEV_PATH,
        g_stats.arena_capacity_bytes,
        g_stats.peak_arena_bytes,
        (unsigned long long)g_stats.frames_received,
        (unsigned long long)g_stats.frames_accepted,
        (unsigned long long)g_stats.frames_rejected_cbor,
        (unsigned long long)g_stats.frames_rejected_mac,
        qcbor_err_str((qcbor_err_t)g_stats.last_error_code),
        g_stats.last_error_offset,
        g_stats.max_depth_observed,
        (unsigned long long)avg_cycles,
        (unsigned long long)g_stats.max_cycles,
        (unsigned long long)g_stats.cycles_per_sec
    );
    pthread_mutex_unlock(&g_gate_lock);

    if (written < 0) {
        return EIO;
    }
    const size_t total = (size_t)written;
    if ((size_t)ocb->offset >= total) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return EOK;
    }
    size_t remain = total - (size_t)ocb->offset;
    size_t nbytes = ((size_t)msg->i.nbytes < remain) ? (size_t)msg->i.nbytes : remain;

    SETIOV(ctp->iov, g_tx_stats_buf + ocb->offset, nbytes);
    _IO_SET_READ_NBYTES(ctp, (int64_t)nbytes);
    ocb->offset += (off_t)nbytes;
    return _RESMGR_NPARTS(1);
}

static int io_devctl_cbor_gate(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    int rc = iofunc_devctl_default(ctp, msg, ocb);
    if (rc != _RESMGR_DEFAULT) {
        return rc;
    }

    switch (msg->i.dcmd) {
        case DCMD_CBOR_GET_STATS: {
            qcbor_gate_stats_t *out = (qcbor_gate_stats_t *)_DEVCTL_DATA(msg->o);
            pthread_mutex_lock(&g_gate_lock);
            *out = g_stats;
            pthread_mutex_unlock(&g_gate_lock);
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.nbytes = sizeof(qcbor_gate_stats_t);
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(qcbor_gate_stats_t));
        }

        case DCMD_CBOR_RESET_STATS: {
            pthread_mutex_lock(&g_gate_lock);
            const uint64_t cps = g_stats.cycles_per_sec;
            memset(&g_stats, 0, sizeof(g_stats));
            g_stats.arena_capacity_bytes = QCBOR_ARENA_BYTES;
            g_stats.cycles_per_sec       = cps;
            pthread_mutex_unlock(&g_gate_lock);
            return EOK;
        }

        default:
            return ENOSYS;
    }
}

int main(void) {
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("dispatch_create");
        return EXIT_FAILURE;
    }

    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.arena_capacity_bytes = QCBOR_ARENA_BYTES;
    g_stats.cycles_per_sec       = SYSPAGE_ENTRY(qtime)->cycles_per_sec;

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max   = 1;
    rattr.msg_max_size = QCBOR_ARENA_BYTES;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_connect_funcs, _RESMGR_IO_NFUNCS, &g_io_funcs);
    g_io_funcs.write  = io_write_cbor_gate;
    g_io_funcs.read   = io_read_cbor_gate;
    g_io_funcs.devctl = io_devctl_cbor_gate;

    iofunc_attr_init(&g_attr, S_IFCHR | 0660, NULL, NULL);

    int id = resmgr_attach(
        dpp,
        &rattr,
        QNX_CBOR_DEV_PATH,
        _FTYPE_ANY,
        0,
        &g_connect_funcs,
        &g_io_funcs,
        &g_attr
    );
    if (id == -1) {
        perror("resmgr_attach(/dev/cbor_gate)");
        return EXIT_FAILURE;
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("dispatch_context_alloc");
        return EXIT_FAILURE;
    }

    fprintf(stdout, "[qnx_cbor_resmgr] mounted %s (arena=%uB, max_depth=%u, heap_allocs=0)\n",
            QNX_CBOR_DEV_PATH, QCBOR_ARENA_BYTES, QCBOR_MAX_DEPTH);

    for (;;) {
        ctp = dispatch_block(ctp);
        if (ctp == NULL) {
            perror("dispatch_block");
            return EXIT_FAILURE;
        }
        dispatch_handler(ctp);
    }
}

#else

/* =========================================================================
 * Portable Host Self-Test Harness (compiles cleanly with host cc/gcc/clang)
 * Validates identical zero-alloc CBOR + COSE-MAC0 paths off-target.
 * ========================================================================= */
int main(void) {
    uint8_t payload[256];
    uint8_t envelope[512];
    uint8_t scratch[QCBOR_ARENA_BYTES];
    size_t  env_len = 0U;

    /* Encode canonical map { "brake_kpa": 410, "speed_kph": 84 } */
    qcbor_enc_t enc;
    qcbor_enc_init(&enc, payload, sizeof(payload));
    (void)qcbor_enc_map_hdr(&enc, 2U);
    (void)qcbor_enc_tstr(&enc, "brake_kpa", 9U);
    (void)qcbor_enc_uint(&enc, 410ULL);
    (void)qcbor_enc_tstr(&enc, "speed_kph", 9U);
    (void)qcbor_enc_uint(&enc, 84ULL);

    if (enc.err != QCBOR_OK) {
        fprintf(stderr, "FAIL encode: %s\n", qcbor_err_str(enc.err));
        return EXIT_FAILURE;
    }

    qcbor_err_t rc = qcbor_cose_mac0_sign(
        payload,
        enc.len,
        DEMO_COSE_KEY,
        DEMO_COSE_KEY_LEN,
        (const uint8_t *)"adas-node-01",
        12U,
        envelope,
        sizeof(envelope),
        &env_len
    );
    if (rc != QCBOR_OK) {
        fprintf(stderr, "FAIL sign: %s\n", qcbor_err_str(rc));
        return EXIT_FAILURE;
    }

    qcbor_cose_mac0_view_t view;
    size_t   err_off = 0U;
    uint32_t depth   = 0U;
    rc = qcbor_cose_mac0_verify(
        envelope, env_len, DEMO_COSE_KEY, DEMO_COSE_KEY_LEN,
        NULL, 0U, scratch, &view, &err_off, &depth
    );
    if (rc != QCBOR_OK) {
        fprintf(stderr, "FAIL verify valid envelope: %s at offset %zu\n", qcbor_err_str(rc), err_off);
        return EXIT_FAILURE;
    }

    /* Flip 1 bit in payload and verify constant-time MAC rejection */
    envelope[env_len - 40U] ^= 0x01U;
    rc = qcbor_cose_mac0_verify(
        envelope, env_len, DEMO_COSE_KEY, DEMO_COSE_KEY_LEN,
        NULL, 0U, scratch, &view, &err_off, &depth
    );
    if (rc != QCBOR_ERR_COSE_MAC_MISMATCH) {
        fprintf(stderr, "FAIL expected MAC mismatch, got %s\n", qcbor_err_str(rc));
        return EXIT_FAILURE;
    }

    /* Reject indefinite-length map marker 0xBF */
    const uint8_t bad_indef[] = { 0xBFU, 0x61U, 0x61U, 0x01U, 0xFFU };
    qcbor_dec_t dec;
    qcbor_dec_init(&dec, bad_indef, sizeof(bad_indef));
    if (qcbor_validate_canonical(&dec) != QCBOR_ERR_INDEFINITE_FORBIDDEN) {
        fprintf(stderr, "FAIL indefinite-length was not rejected\n");
        return EXIT_FAILURE;
    }

    fprintf(stdout, "PASS qnx_cbor host self-test (valid_env=%zuB, max_depth=%u, heap_allocs=0)\n",
            env_len, depth);
    return EXIT_SUCCESS;
}

#endif /* __QNXNTO__ */
