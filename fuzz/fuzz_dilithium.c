/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * libFuzzer harness for ML-DSA-65 (Dilithium) sign/verify (FIPS 204).
 *
 * Fuzz targets:
 * - Keypair generation + sign/verify round-trip
 * - Verify with corrupted signature must fail
 * - Verify with fully fuzzed (attacker-controlled) inputs
 *
 * Build (through fuzz/CMakeLists.txt, which instruments the library too):
 *   cmake -B build-fuzz -DAMA_BUILD_FUZZ=ON -DCMAKE_C_COMPILER=clang \
 *         -DAMA_USE_NATIVE_PQC=ON
 *   cmake --build build-fuzz --target fuzz_dilithium
 *
 * No list of translation units is given to compile by hand: the library's
 * internal dependencies move, and such a list stops linking with nothing
 * to say so.  tools/check_fuzz_target_registration.py refuses one.
 */

#include "ama_cryptography.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

/* Dilithium keypair is expensive — cache one across iterations. */
static int keys_initialized = 0;
static uint8_t cached_pk[AMA_ML_DSA_65_PUBLIC_KEY_BYTES];
static uint8_t cached_sk[AMA_ML_DSA_65_SECRET_KEY_BYTES];

static void ensure_keys(void) {
    if (!keys_initialized) {
        if (ama_dilithium_keypair(cached_pk, cached_sk) == AMA_SUCCESS) {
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
        /* Sign/verify round-trip with cached key */
        ensure_keys();
        if (!keys_initialized) break;

        /* Limit message size for speed */
        size_t msg_len = payload_len;
        if (msg_len > 4096) msg_len = 4096;

        uint8_t sig[AMA_ML_DSA_65_SIGNATURE_BYTES];
        size_t sig_len = sizeof(sig);

        ama_error_t rc = ama_dilithium_sign(sig, &sig_len,
                                             payload, msg_len, cached_sk);
        if (rc != AMA_SUCCESS) break;

        /* Verify must succeed */
        rc = ama_dilithium_verify(payload, msg_len, sig, sig_len, cached_pk);
        if (rc != AMA_SUCCESS) {
            __builtin_trap();
        }

        /* Corrupt signature — must reject */
        sig[0] ^= 0x01;
        rc = ama_dilithium_verify(payload, msg_len, sig, sig_len, cached_pk);
        if (rc == AMA_SUCCESS) {
            __builtin_trap();
        }
        break;
    }
    case 1: {
        /* Verify with fully fuzzed inputs — must not crash */
        if (payload_len < AMA_ML_DSA_65_SIGNATURE_BYTES + AMA_ML_DSA_65_PUBLIC_KEY_BYTES)
            break;

        const uint8_t *sig = payload;
        const uint8_t *pk = payload + AMA_ML_DSA_65_SIGNATURE_BYTES;
        const uint8_t *msg = payload + AMA_ML_DSA_65_SIGNATURE_BYTES +
                             AMA_ML_DSA_65_PUBLIC_KEY_BYTES;
        size_t msg_len = payload_len - AMA_ML_DSA_65_SIGNATURE_BYTES -
                         AMA_ML_DSA_65_PUBLIC_KEY_BYTES;

/* A signature and public key drawn from fuzz data verify with
         * probability far below 2^-100, so ANY success here is a broken
         * verifier — the kind of defect "must not crash" cannot see.  A
         * genuine forgery found by the fuzzer traps, which is the outcome
         * this harness exists for. */
        if (ama_dilithium_verify(msg, msg_len, sig,
                                 AMA_ML_DSA_65_SIGNATURE_BYTES, pk) == AMA_SUCCESS) {
            __builtin_trap();
        }
        break;
    }
    case 2: {
        /* Keypair from seed (deterministic) — exercise keygen path */
        if (payload_len < 32) break;

        uint8_t pk[AMA_ML_DSA_65_PUBLIC_KEY_BYTES];
        uint8_t sk[AMA_ML_DSA_65_SECRET_KEY_BYTES];

        ama_dilithium_keypair_from_seed(payload, pk, sk);
        break;
    }
    }

    return 0;
}
