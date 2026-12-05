/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_dispatch_info_report.c
 * @brief What ama_print_dispatch_info() writes, read back and checked.
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * Until 2026-12-05 no C test and no fuzz harness called this exported
 * function.  docs/ATTACK_SURFACE.md said one did: its generator searched
 * each suite's text for the symbol, and a comment in
 * test_aes_gcm_backend_introspect.c that describes the report was the one
 * match.  The generator reads code only now
 * (tools/measure_attack_surface.py), and this is the test the corrected
 * measurement asked for.
 *
 * WHAT IS CHECKED
 * ---------------
 * The report is the diagnostic an operator reads to learn what a host was
 * detected as, and its header says the rows are detected tiers except the
 * one that names the wired AES-GCM kernel.  So, against the accessors:
 *
 *   1. every tier row is there once, and holds the name of the tier
 *      ama_get_dispatch_info() reports for it;
 *   2. the "wired backend" row is ama_aes_gcm_active_backend()'s answer, and
 *      follows the installed pointer when the scalar slot is forced, while
 *      the tier row above it does not move;
 *   3. the banner still says the rows are detected tiers;
 *   4. the frame is aligned: every row that carries a value is the same
 *      number of bytes long, so no value has outgrown its column.
 *
 * One limit: a row is held to its own field of the structure, so two rows
 * whose tiers are equal on the host could be swapped unseen on that host.
 * Eight mutations of the printer were each run against this file on an
 * x86-64 host whose Ed25519 tier differs from the rest; all eight fail it.
 *
 * The report goes to stderr.  It is captured by reopening stderr on a file
 * (ISO C, so the same source runs under cl.exe), which is why this test
 * writes its own verdicts to stdout.
 */

#include "ama_cryptography.h"
#include "ama_dispatch.h"

#include <stdio.h>
#include <string.h>

/* AMA_TESTING_MODE hooks of the test archive this suite links. */
extern void ama_test_force_aes_gcm_scalar(void);
extern void ama_test_restore_aes_gcm(void);

#define CAPTURE_FILE "ama_dispatch_info_report_capture.txt"
#define MAX_ROWS 40
#define MAX_ROW_BYTES 256

static int g_failures = 0;

#define CHECK(cond, msg)                                                  \
    do {                                                                  \
        if (!(cond)) {                                                    \
            printf("FAIL: %s (line %d)\n", (msg), __LINE__);              \
            g_failures++;                                                 \
        }                                                                 \
    } while (0)

typedef struct {
    char rows[MAX_ROWS][MAX_ROW_BYTES];
    size_t count;
} report_t;

/* Point stderr at the capture file, print one report, and read it back.
 * stderr stays on the file afterwards; nothing in this test writes to it. */
static int capture_report(report_t *report) {
    FILE *f;

    memset(report, 0, sizeof(*report));
    if (freopen(CAPTURE_FILE, "w", stderr) == NULL) {
        printf("FAIL: cannot reopen stderr on %s\n", CAPTURE_FILE);
        return -1;
    }
    ama_print_dispatch_info();
    if (fflush(stderr) != 0) {
        printf("FAIL: cannot flush the captured report\n");
        return -1;
    }

    f = fopen(CAPTURE_FILE, "r");
    if (f == NULL) {
        printf("FAIL: cannot read %s back\n", CAPTURE_FILE);
        return -1;
    }
    while (report->count < MAX_ROWS
           && fgets(report->rows[report->count], MAX_ROW_BYTES, f) != NULL) {
        char *row = report->rows[report->count];
        size_t n = strlen(row);
        while (n > 0 && (row[n - 1] == '\n' || row[n - 1] == '\r')) {
            row[--n] = '\0';
        }
        report->count++;
    }
    fclose(f);
    return 0;
}

/* The value a row carries under `label`: the text after the label, without
 * the padding and without the frame's closing glyph (the only bytes on a row
 * with the high bit set after the label).  Returns how many rows carry the
 * label; `value` holds the last one's. */
static size_t row_value(const report_t *report, const char *label,
                        char *value, size_t value_len) {
    size_t found = 0;
    size_t i;

    value[0] = '\0';
    for (i = 0; i < report->count; i++) {
        const char *at = strstr(report->rows[i], label);
        size_t n = 0;
        if (at == NULL) {
            continue;
        }
        found++;
        at += strlen(label);
        while (*at == ' ') {
            at++;
        }
        while (at[n] != '\0' && ((unsigned char)at[n] & 0x80u) == 0
               && n + 1 < value_len) {
            value[n] = at[n];
            n++;
        }
        while (n > 0 && value[n - 1] == ' ') {
            n--;
        }
        value[n] = '\0';
    }
    return found;
}

static void check_tier_row(const report_t *report, const char *label,
                           ama_impl_level_t level) {
    char value[MAX_ROW_BYTES];
    size_t found = row_value(report, label, value, sizeof(value));
    const char *want = ama_impl_level_name(level);

    if (found != 1) {
        printf("FAIL: %zu row(s) labelled \"%s\", expected 1\n", found, label);
        g_failures++;
        return;
    }
    if (strcmp(value, want) != 0) {
        printf("FAIL: row \"%s\" reads \"%s\"; ama_get_dispatch_info() says \"%s\"\n",
               label, value, want);
        g_failures++;
    }
}

int main(void) {
    static report_t report;
    static report_t forced_report;
    const ama_dispatch_info_t *info;
    const char *backend;
    char value[MAX_ROW_BYTES];
    char tier_before[MAX_ROW_BYTES];
    size_t found;
    size_t i;
    size_t value_rows = 0;
    size_t row_bytes = 0;
    int banner = 0;

    ama_dispatch_init();
    info = ama_get_dispatch_info();
    backend = ama_aes_gcm_active_backend();
    CHECK(info != NULL && backend != NULL, "the accessors answer");
    if (info == NULL || backend == NULL) {
        return 1;
    }

    if (capture_report(&report) != 0) {
        return 1;
    }
    CHECK(report.count >= 14, "the report has its rows");

    /* 1. Each tier row, against the structure it is printed from. */
    found = row_value(&report, "Architecture:", value, sizeof(value));
    CHECK(found == 1 && strcmp(value, info->arch_name) == 0,
          "the Architecture row is info->arch_name");
    check_tier_row(&report, "SHA-3/Keccak:", info->sha3);
    check_tier_row(&report, "ML-KEM-1024:", info->kyber);
    check_tier_row(&report, "ML-DSA-65:", info->dilithium);
    check_tier_row(&report, "SPHINCS+-256f:", info->sphincs);
    check_tier_row(&report, "AES-256-GCM:", info->aes_gcm);
    check_tier_row(&report, "Ed25519:", info->ed25519);
    check_tier_row(&report, "ChaCha20-Poly1305:", info->chacha20poly1305);
    check_tier_row(&report, "Argon2:", info->argon2);

    /* The X25519 row is the tier's name, alone or with the one annotation
     * the report gives a kernel that is detected and not wired. */
    found = row_value(&report, "X25519 4-way:", value, sizeof(value));
    {
        const char *tier = ama_impl_level_name(info->x25519);
        size_t tier_len = strlen(tier);
        CHECK(found == 1 && strncmp(value, tier, tier_len) == 0
                  && (value[tier_len] == '\0'
                      || strcmp(value + tier_len, " (opt-in, off)") == 0),
              "the X25519 row is its tier, bare or marked (opt-in, off)");
    }

    /* 2. The wired-backend row is the accessor's answer... */
    found = row_value(&report, "wired backend:", value, sizeof(value));
    CHECK(found == 1 && strcmp(value, backend) == 0,
          "the wired-backend row is ama_aes_gcm_active_backend()");
    (void)row_value(&report, "AES-256-GCM:", tier_before, sizeof(tier_before));

    /* ...and follows the installed pointer, which the tier beside it does
     * not.  On a host whose default backend is already the software path the
     * forced label equals the default one, and the row still has to match. */
    {
        const char *forced;
        const char *restored;
        int captured;

        ama_test_force_aes_gcm_scalar();
        forced = ama_aes_gcm_active_backend();
        captured = capture_report(&forced_report);
        ama_test_restore_aes_gcm();
        restored = ama_aes_gcm_active_backend();
        if (captured != 0) {
            return 1;
        }

        found = row_value(&forced_report, "wired backend:", value, sizeof(value));
        CHECK(forced != NULL && found == 1 && strcmp(value, forced) == 0,
              "with the scalar slot forced, the wired-backend row names the "
              "software path the accessor names");
        CHECK(forced != NULL && strcmp(forced, "vaes-avx2") != 0
                  && strcmp(forced, "aes-ni-pclmul") != 0
                  && strcmp(forced, "arm-aes-pmull") != 0,
              "the forced label names no hardware kernel");
        (void)row_value(&forced_report, "AES-256-GCM:", value, sizeof(value));
        CHECK(strcmp(value, tier_before) == 0,
              "the AES-256-GCM tier row does not move when the wiring does");
        CHECK(restored != NULL && strcmp(restored, backend) == 0,
              "the slot is restored");
    }

    /* 3. The banner's claim, which the header's documentation repeats. */
    for (i = 0; i < report.count; i++) {
        if (strstr(report.rows[i], "DETECTED") != NULL) {
            banner = 1;
        }
    }
    CHECK(banner, "the banner says the rows are DETECTED tiers");

    /* 4. Every row with a value is the same length in bytes.  The frame's
     * glyphs are the same bytes on each, so a row that differs is a value
     * wider than its 24-column field. */
    for (i = 0; i < report.count; i++) {
        size_t n;
        if (strchr(report.rows[i], ':') == NULL) {
            continue;
        }
        n = strlen(report.rows[i]);
        if (value_rows == 0) {
            row_bytes = n;
        } else if (n != row_bytes) {
            printf("FAIL: row %zu is %zu bytes, the first value row is %zu: %s\n",
                   i, n, row_bytes, report.rows[i]);
            g_failures++;
        }
        value_rows++;
    }
    CHECK(value_rows == 11, "eleven rows carry a value");

    /* Take stderr off the capture file before removing it: an open file
     * cannot be removed on Windows. */
    if (freopen(
#if defined(_WIN32)
            "NUL",
#else
            "/dev/null",
#endif
            "w", stderr) != NULL) {
        (void)remove(CAPTURE_FILE);
    }

    if (g_failures != 0) {
        printf("%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("OK: the dispatch report matches the accessors (%zu rows, backend %s)\n",
           report.count, backend);
    return 0;
}
