/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * libFuzzer harness for ChaCha20-Poly1305 AEAD (RFC 8439).
 *
 * Fuzz targets:
 * - Encrypt/decrypt round-trip
 * - Corrupted tag rejection
 * - Fully fuzzed decrypt (attacker-controlled)
 *
 * Build (through fuzz/CMakeLists.txt, which instruments the library too):
 *   cmake -B build-fuzz -DAMA_BUILD_FUZZ=ON -DCMAKE_C_COMPILER=clang \
 *         -DAMA_USE_NATIVE_PQC=ON
 *   cmake --build build-fuzz --target fuzz_chacha20poly1305
 *
 * No list of translation units is given to compile by hand: the library's
 * internal dependencies move, and such a list stops linking with nothing
 * to say so.  tools/check_fuzz_target_registration.py refuses one.
 */

#include "ama_cryptography.h"
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static void fuzz_chacha_case_0(const uint8_t *key, const uint8_t *nonce, const uint8_t *payload,
                               size_t payload_len) {
    /* Encrypt/decrypt round-trip */
    size_t aad_len = payload_len / 4;
    const uint8_t *aad = payload;
    const uint8_t *pt = payload + aad_len;
    size_t pt_len = payload_len - aad_len;
    if (pt_len > 4096) pt_len = 4096;

    uint8_t *ct = (uint8_t *)malloc(pt_len > 0 ? pt_len : 1);
    uint8_t *rt = (uint8_t *)malloc(pt_len > 0 ? pt_len : 1);
    uint8_t tag[16];

    if (!ct || !rt) { free(ct); free(rt); return; }

    ama_error_t rc = ama_chacha20poly1305_encrypt(
        key, nonce, pt, pt_len, aad, aad_len, ct, tag);
    if (rc != AMA_SUCCESS) { free(ct); free(rt); return; }

    rc = ama_chacha20poly1305_decrypt(
        key, nonce, ct, pt_len, aad, aad_len, tag, rt);
    if (rc != AMA_SUCCESS) {
        __builtin_trap();
    }

    if (pt_len > 0 && memcmp(pt, rt, pt_len) != 0) {
        __builtin_trap();
    }

    free(ct);
    free(rt);
}

static void fuzz_chacha_case_1(const uint8_t *key, const uint8_t *nonce, const uint8_t *payload,
                               size_t payload_len) {
    /* Corrupted tag must reject */
    if (payload_len < 1) return;
    size_t pt_len = payload_len;
    if (pt_len > 2048) pt_len = 2048;

    uint8_t *ct = (uint8_t *)malloc(pt_len);
    uint8_t *rt = (uint8_t *)malloc(pt_len);
    uint8_t tag[16];

    if (!ct || !rt) { free(ct); free(rt); return; }

    ama_error_t rc = ama_chacha20poly1305_encrypt(
        key, nonce, payload, pt_len, NULL, 0, ct, tag);
    if (rc != AMA_SUCCESS) { free(ct); free(rt); return; }

    tag[0] ^= 0x01;
    rc = ama_chacha20poly1305_decrypt(
        key, nonce, ct, pt_len, NULL, 0, tag, rt);
    if (rc != AMA_ERROR_VERIFY_FAILED) {
        __builtin_trap();
    }

    free(ct);
    free(rt);
}

static void fuzz_chacha_case_2(const uint8_t *key, const uint8_t *nonce, const uint8_t *payload,
                               size_t payload_len) {
    /* Fully fuzzed decrypt — must not crash */
    if (payload_len < 16) return;

    const uint8_t *tag = payload;
    const uint8_t *ct = payload + 16;
    size_t ct_len = payload_len - 16;
    if (ct_len > 2048) ct_len = 2048;

    size_t buf_len = ct_len > 0 ? ct_len : 1;
    uint8_t *pt = (uint8_t *)malloc(buf_len);
    if (!pt) return;

    /* A random tag over random ciphertext verifies with probability
     * 2^-128, and on the rejection path the caller's buffer must be
     * untouched (fail-closed).  Neither was asserted. */
    memset(pt, 0xA5, buf_len);
    ama_error_t frc = ama_chacha20poly1305_decrypt(key, nonce, ct, ct_len,
                                                   NULL, 0, tag, pt);
    if (frc == AMA_SUCCESS) {
        __builtin_trap();  /* forged tag accepted */
    }
    for (size_t i = 0; i < ct_len; i++) {
        if (pt[i] != 0xA5) {
            __builtin_trap();  /* plaintext released on a failed verify */
        }
    }
    free(pt);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need: 1 selector + 32 key + 12 nonce = 45 minimum */
    if (size < 45) return 0;

    uint8_t selector = data[0];
    const uint8_t *key = data + 1;
    const uint8_t *nonce = data + 33;
    const uint8_t *payload = data + 45;
    size_t payload_len = size - 45;

    switch (selector % 3) {
    case 0:
        fuzz_chacha_case_0(key, nonce, payload, payload_len);
        break;
    case 1:
        fuzz_chacha_case_1(key, nonce, payload, payload_len);
        break;
    case 2:
        fuzz_chacha_case_2(key, nonce, payload, payload_len);
        break;
    }

    return 0;
}
