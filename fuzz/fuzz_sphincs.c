/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * libFuzzer harness for SPHINCS+-256f (FIPS 205 SLH-DSA).
 *
 * Fuzz targets:
 * - Sign/verify round-trip with cached keypair
 * - Verify with corrupted signature must reject
 * - Verify with fully fuzzed inputs must not crash
 *
 * Note: SPHINCS+ keygen and signing are expensive operations.
 * Keypair is cached across iterations; message sizes are limited.
 *
 * Build (through fuzz/CMakeLists.txt, which instruments the library too):
 *   cmake -B build-fuzz -DAMA_BUILD_FUZZ=ON -DCMAKE_C_COMPILER=clang \
 *         -DAMA_USE_NATIVE_PQC=ON
 *   cmake --build build-fuzz --target fuzz_sphincs
 *
 * No list of translation units is given to compile by hand: the library's
 * internal dependencies move, and such a list stops linking with nothing
 * to say so.  tools/check_fuzz_target_registration.py refuses one.
 */

#include "ama_cryptography.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* SPHINCS+ keygen is very expensive — cache across iterations */
static int keys_initialized = 0;
static uint8_t cached_pk[AMA_SPHINCS_256F_PUBLIC_KEY_BYTES];
static uint8_t cached_sk[AMA_SPHINCS_256F_SECRET_KEY_BYTES];

static void ensure_keys(void) {
    if (!keys_initialized) {
        if (ama_sphincs_keypair(cached_pk, cached_sk) == AMA_SUCCESS) {
            keys_initialized = 1;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    switch (selector % 3) {
    case 0: {
        /* Sign/verify round-trip */
        ensure_keys();
        if (!keys_initialized) break;

        /* Limit message size — SPHINCS+ signing is slow */
        size_t msg_len = payload_len;
        if (msg_len > 256) msg_len = 256;

        uint8_t sig[AMA_SPHINCS_256F_SIGNATURE_BYTES];
        size_t sig_len = sizeof(sig);

        ama_error_t rc = ama_sphincs_sign(sig, &sig_len,
                                           payload, msg_len, cached_sk);
        if (rc != AMA_SUCCESS) break;

        rc = ama_sphincs_verify(payload, msg_len, sig, sig_len, cached_pk);
        if (rc != AMA_SUCCESS) {
            __builtin_trap();
        }

        /* Corrupt signature */
        sig[0] ^= 0x01;
        rc = ama_sphincs_verify(payload, msg_len, sig, sig_len, cached_pk);
        if (rc == AMA_SUCCESS) {
            __builtin_trap();
        }
        break;
    }
    case 1: {
        /* Verify with fully fuzzed inputs */
        if (payload_len < AMA_SPHINCS_256F_SIGNATURE_BYTES +
                          AMA_SPHINCS_256F_PUBLIC_KEY_BYTES)
            break;

        const uint8_t *sig = payload;
        const uint8_t *pk = payload + AMA_SPHINCS_256F_SIGNATURE_BYTES;
        const uint8_t *msg = payload + AMA_SPHINCS_256F_SIGNATURE_BYTES +
                             AMA_SPHINCS_256F_PUBLIC_KEY_BYTES;
        size_t msg_len = payload_len - AMA_SPHINCS_256F_SIGNATURE_BYTES -
                         AMA_SPHINCS_256F_PUBLIC_KEY_BYTES;

/* A signature and public key drawn from fuzz data verify with
         * probability far below 2^-100, so ANY success here is a broken
         * verifier — the kind of defect "must not crash" cannot see.  A
         * genuine forgery found by the fuzzer traps, which is the outcome
         * this harness exists for. */
        if (ama_sphincs_verify(msg, msg_len, sig,
                               AMA_SPHINCS_256F_SIGNATURE_BYTES, pk) == AMA_SUCCESS) {
            __builtin_trap();
        }
        break;
    }
    case 2: {
        /* Verify with valid PK but fuzzed signature */
        ensure_keys();
        if (!keys_initialized) break;
        if (payload_len < AMA_SPHINCS_256F_SIGNATURE_BYTES) break;

        const uint8_t *msg = (const uint8_t *)"fuzz";
        /* Real public key, fuzzed signature: a success is a forgery. */
        if (ama_sphincs_verify(msg, 4, payload,
                               AMA_SPHINCS_256F_SIGNATURE_BYTES,
                               cached_pk) == AMA_SUCCESS) {
            __builtin_trap();
        }
        break;
    }
    }

    return 0;
}
