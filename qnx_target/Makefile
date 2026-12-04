# QnxCborPort — QNX Neutrino 8.0 Cross-Compilation Makefile
# SPDX-License-Identifier: MIT
#
# Usage (after sourcing $QNX_BASE/qnxsdp-env.sh):
#   make ARCH=aarch64le        # ARM64 (Raspberry Pi 4 / i.MX8 / QNX 8.0 target)
#   make ARCH=x86_64           # x86_64 (QNX 8.0 QEMU VM)
#   make host-test             # Host C11 compiler self-test (gcc / clang)

ARCH       ?= aarch64le
QCC        ?= qcc
AR         ?= nto$(ARCH)-ar
HOST_CC    ?= cc

TARGET_VAR  = gcc_nto$(ARCH)
CFLAGS_QNX  = -V$(TARGET_VAR) -std=c11 -O2 -Wall -Wextra -Werror -Wconversion \
              -fno-common -fno-exceptions -D_QNX_SOURCE
CFLAGS_HOST = -std=c11 -O2 -Wall -Wextra -Werror -Wconversion -pedantic

BUILD_DIR   = build/$(ARCH)
LIB_OUT     = $(BUILD_DIR)/libqnxcbor.a
BIN_OUT     = $(BUILD_DIR)/qnx_cbor_resmgr

.PHONY: all clean host-test

all: $(LIB_OUT) $(BIN_OUT)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/qnx_cbor.o: qnx_cbor.c qnx_cbor.h | $(BUILD_DIR)
	$(QCC) $(CFLAGS_QNX) -c qnx_cbor.c -o $@

$(LIB_OUT): $(BUILD_DIR)/qnx_cbor.o
	$(AR) rcs $@ $<

$(BIN_OUT): qnx_cbor_resmgr.c $(LIB_OUT) qnx_cbor.h | $(BUILD_DIR)
	$(QCC) $(CFLAGS_QNX) qnx_cbor_resmgr.c $(LIB_OUT) -o $@

host-test: qnx_cbor.c qnx_cbor_resmgr.c qnx_cbor.h
	$(HOST_CC) $(CFLAGS_HOST) qnx_cbor.c qnx_cbor_resmgr.c -o qnx_cbor_selftest
	./qnx_cbor_selftest

clean:
	rm -rf build qnx_cbor_selftest qnx_cbor_selftest.exe
