# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
#
# Makefile for Constant-Time Verification Tools

CC = gcc
# D-5: build the harness AGAINST THE PRODUCTION-DEFAULT constant-time AES path
# (-DAMA_AES_CONSTTIME=ON), so the timing measurements faithfully reflect
# what end users get from `cmake -DAMA_USE_NATIVE_PQC=ON` (the canonical
# build).  Without this flag the harness silently exercised the table-based
# S-box reference path and produced misleading "[KNOWN - table-based]"
# attribution for failures actually unrelated to the S-box.
#
# -DAMA_USE_NATIVE_PQC for the same reason, and it was missing.  The
# CRYPTO_SRCS comment below says linking ama_kyber.c / ama_dilithium.c
# "keeps the harness binary in lockstep with what `cmake
# -DAMA_USE_NATIVE_PQC=ON` produces for the production build".  Linking the
# translation units without the macro does not: both compile their `#else`
# arms, so every ML-KEM and ML-DSA entry point in this binary returned
# AMA_ERROR_NOT_IMPLEMENTED, and the dispatch auto-tune in ama_dispatch.c
# microbenched its NTT kernels inside a binary whose PQC was stubbed out.
# It also left 15 -Wall -Wextra warnings standing (fourteen `defined but
# not used` statics whose only callers are inside the native arms, plus one
# unused parameter), which is how a real warning in this build would have
# gone unnoticed.  Defining it costs one more source (ama_slhdsa.c, below --
# ama_core.c references ama_sphincs_* under the macro) and the build is
# warning-clean.
#
# The optimization flags match CMAKE_C_FLAGS_RELEASE (CMakeLists.txt:
# -O3 -DNDEBUG -fomit-frame-pointer -funroll-loops), because the lockstep
# claim above is empty if the codegen differs: the optimization level is
# load-bearing for exactly this class of measurement — rebuilding an
# instruction-count constant-time target at a different level immediately
# measured a 9,424-instruction key-dependent spread in the secp256k1 scalar
# arithmetic (see check_workflow_commands.check_cmake_build_type).  This
# harness compiled at plain -O2 with no NDEBUG while the comment above
# claimed lockstep with the shipped library; now the flags and the claim
# agree.  (IPO/LTO is the remaining divergence: the CMake build may add it
# when AMA_ENABLE_LTO is on; a plain Makefile link does not.)
CFLAGS = -O3 -DNDEBUG -fomit-frame-pointer -funroll-loops -Wall -Wextra -I../../include -I../../tests/c/dudect -DAMA_AES_CONSTTIME=ON -DAMA_USE_NATIVE_PQC
LDFLAGS = -lm -lpthread

# Source directories
SRC_DIR = ../../src/c
INCLUDE_DIR = ../../include

# Targets
DUDECT_HARNESS = dudect_harness
DUDECT_CRYPTO  = dudect_crypto

# Source files needed by each harness.
#
# ama_cpuid.c is here because ama_secure_stack_wipe() begins by clearing the
# vector and mask registers (AMA_REGS_WIPE, INVARIANT-6), and how far that
# clear may go is read from the CPUID cache behind the platform once-primitive
# (ama_regs_wipe_level, INVARIANT-15).  ama_consttime.c alone no longer links:
# the first build after that change failed here with an undefined reference
# to ama_regs_wipe_level.  tests/test_makefile_targets.py builds both
# harnesses from this file, so a dependency these lists lack fails a test
# and not only the lane that runs `make`.
CONSTTIME_SRC = $(SRC_DIR)/ama_consttime.c \
                $(SRC_DIR)/ama_cpuid.c

# All sources needed for the crypto-primitive harness.  ama_aes_bitsliced.c
# provides the constant-time S-box that ama_aes_gcm.c uses when
# AMA_AES_CONSTTIME is defined; without it the link fails with an undefined
# reference to ama_aes256_key_expansion_consttime.
#
# ama_kyber.c and ama_dilithium.c carry the scalar-reference NTT entry
# points (`ama_kyber_*_generic_ref` / `ama_dilithium_*_generic_ref`) that
# the v3.2.0 dispatch auto-tune block in ama_dispatch.c microbenches the
# SIMD NTT kernels against.  The legacy crypto harness must link them in,
# otherwise the auto-tune section of ama_dispatch.c emits four undefined
# references (PR #326 CI fix).  These TUs also keep the harness binary
# in lockstep with what `cmake -DAMA_USE_NATIVE_PQC=ON` produces for the
# production build, which is the whole point of the AMA_AES_CONSTTIME
# flag above.
DISPATCH_DIR = ../../src/c/dispatch
# ama_hkdf.c defines the public HKDF-SHA-2 variants (ama_hkdf_sha256/384/512),
# which call ama_hmac_sha256 / ama_hmac_sha384; ama_hmac_sha256.c in turn calls
# the SHA-256 core in ama_sha256.c.  These must be linked in or the harness
# fails with undefined references to ama_hmac_sha256 / ama_hmac_sha384.
#
# We deliberately do NOT link the hardware SHA-256 kernels (ama_sha256_ni.c /
# neon).  Their per-file ISA flags (-msha / -march=armv8-a+crypto) do not fit
# this single-invocation build, and ama_sha256.c gates its accelerated backends
# behind AMA_HAVE_X86_SHANI_IMPL / AMA_HAVE_NEON_IMPL (undefined here), so it
# resolves to the scalar SHA-256 core — sufficient for the harness, which does
# not measure SHA-256 timing (the authoritative HW-kernel byte-identity check
# is tests/c/test_sha256_dispatch_equiv.c under the full CMake build).
#
# ama_ascon.c backs the three Ascon lanes in dudect_crypto.c (tag compare,
# encrypt, hash).  A harness that references a primitive and a Makefile that
# does not compile it is a link error, not a skipped lane — which is what this
# list is for.  Ascon is self-contained (no PQC symbol, no dispatch slot), so
# it adds nothing else to the link.
CRYPTO_SRCS = $(SRC_DIR)/ama_consttime.c \
              $(SRC_DIR)/ama_core.c \
              $(SRC_DIR)/ama_ascon.c \
              $(SRC_DIR)/ama_sha3.c \
              $(SRC_DIR)/ama_sha256.c \
              $(SRC_DIR)/ama_hmac_sha256.c \
              $(SRC_DIR)/ama_hmac_sha384.c \
              $(SRC_DIR)/ama_ed25519.c \
              $(SRC_DIR)/ama_aes_gcm.c \
              $(SRC_DIR)/ama_aes_bitsliced.c \
              $(SRC_DIR)/ama_hkdf.c \
              $(SRC_DIR)/ama_cpuid.c \
              $(SRC_DIR)/ama_kyber.c \
              $(SRC_DIR)/ama_dilithium.c \
              $(SRC_DIR)/ama_slhdsa.c \
              $(SRC_DIR)/ama_platform_rand.c \
              $(DISPATCH_DIR)/ama_dispatch.c

.PHONY: all clean test test-full test-crypto test-crypto-full help

all: $(DUDECT_HARNESS) $(DUDECT_CRYPTO)

$(DUDECT_HARNESS): dudect_harness.c $(CONSTTIME_SRC)
	$(CC) $(CFLAGS) -o $@ $< $(CONSTTIME_SRC) $(LDFLAGS)

$(DUDECT_CRYPTO): dudect_crypto.c $(CRYPTO_SRCS)
	$(CC) $(CFLAGS) -o $@ $< $(CRYPTO_SRCS) $(LDFLAGS)

test: $(DUDECT_HARNESS)
	@echo "Running dudect-style timing analysis (utility functions)..."
	@echo "This may take a few minutes..."
	./$(DUDECT_HARNESS) 100000

test-full: $(DUDECT_HARNESS)
	@echo "Running full dudect-style timing analysis (1M iterations)..."
	@echo "This may take 5-10 minutes..."
	./$(DUDECT_HARNESS) 1000000

test-crypto: $(DUDECT_CRYPTO)
	@echo "Running dudect-style timing analysis (crypto primitives)..."
	@echo "Tests: Ed25519 sign, AES-GCM encrypt/verify, HKDF, SHA3-256"
	./$(DUDECT_CRYPTO) 100000

test-crypto-full: $(DUDECT_CRYPTO)
	@echo "Running full crypto primitive timing analysis (1M iterations)..."
	@echo "This may take 10-15 minutes..."
	./$(DUDECT_CRYPTO) 1000000

# Run both harnesses
test-all: test test-crypto

clean:
	rm -f $(DUDECT_HARNESS) $(DUDECT_CRYPTO)

help:
	@echo "Constant-Time Verification Tools"
	@echo "================================="
	@echo ""
	@echo "Targets:"
	@echo "  all              - Build all dudect harnesses"
	@echo "  test             - Run utility function timing analysis (100K)"
	@echo "  test-full        - Run full utility timing analysis (1M)"
	@echo "  test-crypto      - Run crypto primitive timing analysis (100K)"
	@echo "  test-crypto-full - Run full crypto primitive timing analysis (1M)"
	@echo "  test-all         - Run both harnesses (100K)"
	@echo "  clean            - Remove built files"
	@echo "  help             - Show this help message"
