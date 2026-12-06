/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_dispatch_cache_file.c
 * @brief AMA_DISPATCH_CACHE_FILE roundtrip + safety contract test
 *
 * Pins the v3.2.0 dispatch-cache surface so future changes can't
 * regress its three load-bearing properties:
 *
 *   1. Cache file is created with mode 0600 (user-only) — closes the
 *      default-umask 0666 risk that `fopen("we")` left open
 *      (CodeQL #534).  Mode is checked via stat().
 *
 *   2. The fingerprint string follows the documented schema
 *      (`v<version>|<arch>|sha3=N|...|avx2=N|...`) — guards against
 *      doc/implementation drift (Copilot review #325 alerts #9 / #12 /
 *      #13).  Schema match is checked by string-presence assertions on
 *      the key names that appear in `include/ama_dispatch.h` and
 *      `CHANGELOG.md` v3.2.0 release-line.
 *
 *   3. The verbose-mode "cache HIT" log reports the cached timing
 *      values rather than zeros — alert #10 was that the cache-hit
 *      verdict log displayed `simd=0 ns vs generic=0 ns` because the
 *      load path ignored timing fields.  Post-fix, the timings round-
 *      trip through the file.  Checked by re-reading the cache file
 *      after a write and asserting the Keccak timing keys carry
 *      positive measurements exactly where a SIMD single-state Keccak
 *      was installed for the auto-tune bench to judge, and the -1
 *      "not measured" sentinel exactly where none was.
 *
 *   4. A file written under the previous version of the key is not
 *      honoured.  The key's version moves when a release changes what
 *      a verdict was measured on without moving a level (v2 to v3 on
 *      2026-12-05: the NEON transforms were rewritten).  Held on the
 *      host the test runs on: a child writes this host's file, the
 *      test rewrites its key to the previous version, adds a line no
 *      library writes, and a second child must replace the file.  A
 *      control first plants the same line under the CURRENT version
 *      and requires the file left alone, so that the replacement is
 *      the version's doing and not the planting's.
 *
 *      LABELS (AGENTS.md section 6.4), mutations measured 2026-12-05
 *      on x86-64 (gcc 13.3).  PIN: with the key written `v2|` again
 *      this row fails, before the schema row, which requires the same
 *      prefix, is reached; with the loader made to compare keys from
 *      the first `|` on, this row fails and nothing else does.  The
 *      control is a PIN of its own: with the file saved on a hit as
 *      well as on a miss, it fails.
 *
 * The test is build-config-aware: it must run with
 * `AMA_DISPATCH_NO_AUTOTUNE` unset (so the bench actually runs and
 * writes the cache) and on a non-MSVC build (the cache code path is
 * `#else`-stubbed under MSVC — the cache is a no-op there and the
 * assertions below would all fail spuriously).
 */

/* _XOPEN_SOURCE 700, not _POSIX_C_SOURCE alone: realpath(3) sits behind
 * glibc's __USE_XOPEN_EXTENDED / __USE_XOPEN2K8, and under -std=c11
 * (which defines __STRICT_ANSI__) _POSIX_C_SOURCE=200809L does not turn
 * those on.  Measured on this toolchain: with _POSIX_C_SOURCE alone both
 * gcc and clang report `call to undeclared function 'realpath'`; with
 * _XOPEN_SOURCE 700 both compile clean.  700 implies POSIX.1-2008, so it
 * is a superset of the line it replaces. */
#define _XOPEN_SOURCE 700

/* Apple libc hides O_NOFOLLOW (and mkdtemp) behind
 * `!defined(_POSIX_C_SOURCE) || defined(_DARWIN_C_SOURCE)`, and the
 * feature-test macro above puts it in strict-POSIX mode; the
 * `C Library (macos-latest, clang)` lane failed on exactly that
 * (`use of undeclared identifier 'O_NOFOLLOW'`).  _DARWIN_C_SOURCE
 * re-exposes the BSD surface without lowering the POSIX baseline, as
 * src/c/dispatch/ama_dispatch.c does for issetugid().  No-op elsewhere. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include <stdio.h>

/* _WIN32, not _MSC_VER: the cache is compiled out of every Windows build
 * (src/c/dispatch/ama_dispatch.c, `#if !defined(_WIN32)`), the GNU one
 * included.  While this said _MSC_VER a MinGW build compiled the POSIX
 * body below and stopped on it -- O_NOFOLLOW, a two-argument mkdir() and
 * <sys/wait.h> are not in that C library -- so `cmake --build` of a MinGW
 * test tree had never completed (measured 2026-12-05, gcc 13-win32; the
 * lane that builds MinGW named four targets and this was not one). */
#if defined(_WIN32)
int main(void) {
    printf("SKIP: the dispatch cache is not built on Windows\n");
    return 77;
}
#else

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "ama_dispatch.h"
#include "../../src/c/internal/ama_testing_exports.h"

extern const char *dispatch_cache_path_sanitize_for_tests(const char *path);

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static int file_mode(const char *path, mode_t *out) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    *out = st.st_mode & 0777;
    return 0;
}

static int read_file(const char *path, char *buf, size_t buflen) {
    FILE *fp = fopen(path, "r");
    if (!fp) return -1;
    size_t n = fread(buf, 1, buflen - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return (int)n;
}

/* The key's current version, and the one before it. */
#define KEY_CURRENT "fingerprint=v3|"
#define KEY_PREVIOUS "fingerprint=v2|"
/* A line no library writes.  A hit leaves the file as it is; a miss
 * replaces the whole file, and this line with it. */
#define PLANTED_LINE "planted_by_test_dispatch_cache_file=1\n"

/* One dispatch initialisation with the cache at `path`, in a child forked
 * before this process has touched the dispatcher: initialisation happens
 * once per process, and this test needs three.  Returns the child's exit
 * status, or -1. */
static int init_in_child(const char *path) {
    fflush(stdout);
    fflush(stderr);
    pid_t child = fork();
    if (child == 0) {
        if (setenv("AMA_DISPATCH_CACHE_FILE", path, 1) != 0
            || unsetenv("AMA_DISPATCH_NO_AUTOTUNE") != 0) {
            _exit(3);
        }
        ama_dispatch_init();
        _exit(0);
    }
    if (child < 0) return -1;
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

/* Rewrites the cache file in place (same inode, owner and mode) as `body`
 * followed by the planted line. */
static int plant(const char *path, const char *body) {
    FILE *fp = fopen(path, "w");
    if (!fp) return -1;
    int bad = fputs(body, fp) < 0 || fputs(PLANTED_LINE, fp) < 0;
    return (fclose(fp) != 0 || bad) ? -1 : 0;
}

/* Property 4 of the header.  Returns 0 when it holds; prints why not. */
static int previous_key_version_is_a_miss(const char *path) {
    char body[4096];
    char after[4096];

    (void)unlink(path);
    if (init_in_child(path) != 0 || read_file(path, body, sizeof(body)) <= 0) {
        fprintf(stderr, "FAIL: a first initialisation did not write '%s'\n", path);
        return 1;
    }
    char *key = strstr(body, KEY_CURRENT);
    if (key == NULL) {
        fprintf(stderr,
            "FAIL: the cache file's key does not begin '%s': the version "
            "this test plants a predecessor of is not the one written\n",
            KEY_CURRENT);
        return 1;
    }

    /* Control: this host's own file, current version, plus the line. */
    if (plant(path, body) != 0 || init_in_child(path) != 0
        || read_file(path, after, sizeof(after)) <= 0) {
        fprintf(stderr, "FAIL: could not plant the control file at '%s'\n", path);
        return 1;
    }
    if (strstr(after, PLANTED_LINE) == NULL) {
        fprintf(stderr,
            "FAIL: a file under the current key was replaced: either it "
            "was not honoured or a hit rewrites the file, and the row "
            "below then says nothing about versions\n");
        return 1;
    }

    /* The same file as the previous version's library wrote it here. */
    memcpy(key, KEY_PREVIOUS, strlen(KEY_PREVIOUS));
    if (plant(path, body) != 0 || init_in_child(path) != 0
        || read_file(path, after, sizeof(after)) <= 0) {
        fprintf(stderr, "FAIL: could not plant the previous version's file at '%s'\n", path);
        return 1;
    }
    if (strstr(after, PLANTED_LINE) != NULL || strstr(after, KEY_CURRENT) == NULL
        || strstr(after, KEY_PREVIOUS) != NULL) {
        fprintf(stderr,
            "FAIL: a cache file written under the previous version of the "
            "key ('%s') was honoured: its verdicts are about kernels this "
            "library does not contain\n", KEY_PREVIOUS);
        return 1;
    }
    printf("OK: a file under the previous key version is replaced, and one "
           "under the current version is left alone\n");
    return 0;
}

int main(void) {
    char cache_path[256];
    snprintf(cache_path, sizeof(cache_path),
             "/tmp/ama_dispatch_cache_test.%ld.txt", (long)getpid());

    /* Before anything in this process touches the dispatcher. */
    if (previous_key_version_is_a_miss(cache_path) != 0) {
        (void)unlink(cache_path);
        return 1;
    }
    (void)unlink(cache_path);

    /* Bench-and-write phase ----------------------------------------- */
    setenv("AMA_DISPATCH_CACHE_FILE", cache_path, 1);
    unsetenv("AMA_DISPATCH_NO_AUTOTUNE");
    ama_dispatch_init();

    if (!file_exists(cache_path)) {
        fprintf(stderr,
            "FAIL: cache file '%s' was not created after "
            "ama_dispatch_init()\n", cache_path);
        return 1;
    }

    /* Mode contract ------------------------------------------------- */
    mode_t mode = 0;
    if (file_mode(cache_path, &mode) != 0) {
        fprintf(stderr, "FAIL: stat('%s') failed\n", cache_path);
        (void)unlink(cache_path);
        return 1;
    }
    if (mode != 0600) {
        fprintf(stderr,
            "FAIL: cache file mode is %04o, expected 0600 "
            "(user-only).  Was the umask-respecting fopen('we') "
            "pattern reintroduced?\n", (unsigned)mode);
        (void)unlink(cache_path);
        return 1;
    }

    /* Schema contract ----------------------------------------------- */
    char body[4096];
    int n = read_file(cache_path, body, sizeof(body));
    if (n <= 0) {
        fprintf(stderr, "FAIL: cache file '%s' was empty\n", cache_path);
        (void)unlink(cache_path);
        return 1;
    }
    /* Fingerprint must include arch + per-slot impl levels + CPU-feature
     * keys (verbatim names from include/ama_dispatch.h v3.2.0).  Any
     * drift between docs and emitted key names would be caught here.
     *
     * The version prefix moved v1 -> v2 when the verdict record gained
     * `keccak_fallback_regressed`.  That field decides whether a regressed
     * top tier falls to the intermediate kernel or to the scalar baseline,
     * and a v1 file does not carry it — an absent key parses as 0, i.e.
     * "install the intermediate tier", which is the fail-open the field
     * exists to close.  Bumping the prefix makes every v1 file miss and
     * re-bench rather than replay an incomplete verdict, and pinning the
     * prefix here is what stops a future field being added without one.
     * It moved v2 -> v3 on 2026-12-05 for a different reason, which
     * property 4 in the header states and previous_key_version_is_a_miss()
     * measures. */
    const char *required_keys[] = {
        KEY_CURRENT,
        "|sha3=", "|kyber=", "|dilithium=", "|aes_gcm=",
        "|chacha20=", "|argon2=", "|x25519=", "|ed25519=",
        "|sphincs=",
        "|avx2=", "|avx512f=", "|avx512kc=", "|aesni=",
        "|pclmul=", "|vaes=", "|arm_aes=", "|arm_pmull=",
        "keccak_regressed=",
        "keccak_fallback_regressed=",
        "keccak_x4_regressed=",
        "kyber_ntt_regressed=",
        "kyber_invntt_regressed=",
        "dilithium_ntt_regressed=",
        "dilithium_invntt_regressed=",
        "keccak_simd_ns=",
        "keccak_generic_ns=",
        "keccak_fallback_ns=",
        "keccak_fallback_generic_ns=",
        NULL,
    };
    for (const char **p = required_keys; *p; ++p) {
        if (!strstr(body, *p)) {
            fprintf(stderr,
                "FAIL: cache file missing required schema key '%s'\n"
                "       (see include/ama_dispatch.h / CHANGELOG.md "
                "v3.2.0 — if the schema is intentionally evolving, "
                "update this assertion list together with the docs)\n",
                *p);
            (void)unlink(cache_path);
            return 1;
        }
    }

    /* Timing fields must be NUMERIC integers so the cache-hit verbose log
     * reports the cached readings rather than zeros (Copilot alert #10), and
     * every reading must be either a real measurement (> 0) or the explicit
     * "not measured" sentinel (-1) — and WHICH of the two is decided below,
     * not left to the file.
     *
     * ZERO is the state this pins out, and it is the interesting one: it used
     * to mean both "the bench never ran" and "the bench ran and the clock
     * returned nothing", and nothing could tell those apart.  The previous
     * version of this check branched on `ama_get_dispatch_info()->sha3 !=
     * AMA_IMPL_GENERIC` to guess which had happened — but that field reports
     * the dispatch LEVEL, which the BMI1/BMI2 *scalar* Keccak also raises above
     * GENERIC, while the bench is gated on a SIMD kernel actually being
     * installed.  On every -DAMA_ENABLE_SIMD=OFF build (the MSan and Valgrind
     * lanes are both configured that way) the guess was wrong and this test
     * failed; it was papered over with an `#ifdef AMA_TEST_UNDER_MSAN` skip of
     * the whole file, which removed the coverage instead of the ambiguity.
     *
     * dispatch_init_internal now seeds the timings to -1, so the states are
     * distinguishable at the source, and this test asserts the real
     * invariant on every host and every build configuration with no
     * build-specific skip.  The loop below rejects the two readings that are
     * never admissible (0, and anything below -1); the block after it decides
     * between the two that are, from an exact record rather than a guess.
     *
     * `ama_get_dispatch_info()` is safe to call here because
     * `ama_dispatch_init()` already ran above to populate the cache. */
    static const char *const timing_keys[] = {
        "keccak_simd_ns=", "keccak_generic_ns=", NULL,
    };
    for (const char *const *k = timing_keys; *k; ++k) {
        const char *timing_line = strstr(body, *k);
        if (!timing_line) {
            fprintf(stderr,
                "FAIL: timing key %s not present "
                "(structurally checked above; this is a programmer "
                "error if we reach here)\n", *k);
            (void)unlink(cache_path);
            return 1;
        }
        long long ns_value = 0;
        if (sscanf(timing_line + strlen(*k), "%lld", &ns_value) != 1) {
            fprintf(stderr,
                "FAIL: %s must parse as an integer, got '%.40s' — "
                "the cache file is malformed\n", *k, timing_line);
            (void)unlink(cache_path);
            return 1;
        }
        if (ns_value == 0) {
            fprintf(stderr,
                "FAIL: %s0 — zero is neither a measurement nor the "
                "not-measured sentinel. A slot that was not benched must "
                "record -1; a slot that was benched must record a positive "
                "duration. Zero means a reading was taken and came back "
                "empty, which the cache-hit log would then report as a real "
                "timing.\n", *k);
            (void)unlink(cache_path);
            return 1;
        }
        if (ns_value < -1) {
            fprintf(stderr,
                "FAIL: %s%lld — the only admissible negative value is the "
                "-1 not-measured sentinel\n", *k, ns_value);
            (void)unlink(cache_path);
            return 1;
        }
    }

    /* Both readings describe the same bench, so they must agree about whether
     * it ran. One measured and one sentinel would mean the pair was written
     * from two different states.
     *
     * And whether it ran is not the file's to say.  Accepting "-1/-1 or both
     * positive" on every host, which is all the checks above do, holds the
     * cache to its own account of the bench.  Measured against this test
     * before the check below existed, with the slot-1 bench gate in
     * dispatch_init_internal mutated: forced shut on aarch64 (under QEMU,
     * NEON Keccak installed) it wrote -1/-1 — the auto-tune no longer
     * guarding that host against a regressed kernel — and the test passed;
     * forced open on x86-64, which has no SIMD single-state Keccak, it
     * benched the scalar baseline against itself, wrote two positive
     * readings, and the test passed again.
     *
     * ama_test_keccak_simd_before_autotune() reports whether a kernel other
     * than the scalar baseline held the single-state slot when the auto-tune
     * phase began, recorded before the bench gate reads the table.  This
     * process unset AMA_DISPATCH_NO_AUTOTUNE and unlinked the cache file, so
     * the phase ran with a cache miss: the bench ran iff that is 1, and the
     * readings must say exactly that. */
    long long keccak_simd_ns_reported = 0;
    {
        long long simd_ns = 0, generic_ns = 0;
        (void)sscanf(strstr(body, "keccak_simd_ns=") + strlen("keccak_simd_ns="),
                     "%lld", &simd_ns);
        (void)sscanf(strstr(body, "keccak_generic_ns=") + strlen("keccak_generic_ns="),
                     "%lld", &generic_ns);
        if ((simd_ns == -1) != (generic_ns == -1)) {
            fprintf(stderr,
                "FAIL: keccak_simd_ns=%lld and keccak_generic_ns=%lld "
                "disagree about whether the bench ran\n",
                simd_ns, generic_ns);
            (void)unlink(cache_path);
            return 1;
        }
        const int simd_installed = ama_test_keccak_simd_before_autotune();
        if (simd_installed && (simd_ns <= 0 || generic_ns <= 0)) {
            fprintf(stderr,
                "FAIL: a SIMD single-state Keccak was installed when the "
                "auto-tune phase began, so the slot-1 bench had to run, but "
                "the cache records keccak_simd_ns=%lld keccak_generic_ns=%lld. "
                "The bench gate in dispatch_init_internal did not run it, and "
                "the auto-tune no longer guards this host against a regressed "
                "kernel.\n",
                simd_ns, generic_ns);
            (void)unlink(cache_path);
            return 1;
        }
        if (!simd_installed && (simd_ns != -1 || generic_ns != -1)) {
            fprintf(stderr,
                "FAIL: no SIMD single-state Keccak was installed when the "
                "auto-tune phase began, so there was nothing for the slot-1 "
                "bench to judge and both readings must be the -1 sentinel, but "
                "the cache records keccak_simd_ns=%lld keccak_generic_ns=%lld. "
                "The bench gate ran the scalar baseline against itself.\n",
                simd_ns, generic_ns);
            (void)unlink(cache_path);
            return 1;
        }
        keccak_simd_ns_reported = simd_ns;
        const ama_dispatch_info_t *info = ama_get_dispatch_info();
        printf("  keccak timings: simd=%lld generic=%lld (SIMD Keccak at "
               "auto-tune: %s; dispatch sha3 level=%d)\n",
               simd_ns, generic_ns, simd_installed ? "yes" : "no",
               info ? (int)info->sha3 : -1);
    }

    /* Setuid-safety contract — passing a setuid binary an env-var
     * file path is the canonical escalation vector.  The cache code
     * MUST drop the env var in tainted contexts (issetugid() / AT_SECURE).
     * This test isn't running setuid (CTest user owns the binary), so
     * the env var is honoured here — but we DO assert that the cache
     * file is owned by the running user, which is the corollary of
     * the mode 0600 + user-only-create contract above. */
    /* Checked on the opened file, not on the name: fstat() of a descriptor
     * opened with O_NOFOLLOW describes the very object the cache code wrote,
     * where a stat() of the path describes whatever the name points at by
     * then (and follows a symlink planted in its place). */
    struct stat st;
    const int own_fd = open(cache_path, O_RDONLY | O_NOFOLLOW);
    const int own_ok = own_fd >= 0 && fstat(own_fd, &st) == 0 && st.st_uid == geteuid();
    if (own_fd >= 0) (void)close(own_fd);
    if (!own_ok) {
        fprintf(stderr,
            "FAIL: cache file '%s' is not owned by effective uid %ld "
            "(%s)\n", cache_path, (long)geteuid(),
            own_fd < 0 ? "could not be opened without following a link"
                       : "owned by another uid");
        (void)unlink(cache_path);
        return 1;
    }

    /* Sanitizer rejection contract — direct unit test of
     * `dispatch_cache_path_sanitize_for_tests`.  Pins CodeQL #535 / #537
     * close-out: env var → path splitter rejection → cache code path
     * treats as "env unset", so no openat(__file) call is reachable
     * from a tainted source.
     *
     * Architecturally we cannot exercise the rejection contract via
     * fork+ama_dispatch_init in the same test process: Linux
     * fork() inherits the parent's `pthread_once` state, so the
     * child sees the dispatch table as "already initialised" and
     * never re-enters dispatch_init_internal() (and never calls
     * the sanitizer on the bad env value).  An earlier draft of
     * this test fell into exactly that trap — Copilot review #326
     * r3275565655 surfaced that the hardcoded `/tmp/etc/ama_evil`
     * probe never appeared in any run, not because the sanitizer
     * rejected the path, but because the cache code path never
     * fired in the child at all.
     *
     * The clean alternative is the direct unit test below: the
     * sanitizer is a pure-input pure-output predicate, so calling
     * the test-mode-exported `dispatch_cache_path_sanitize_for_tests`
     * with every "must reject" class and every "must accept"
     * class IS the contract.  No fork, no filesystem side-effect
     * dependency, no race with pthread_once.
     *
     * Pointer-identity is intentionally not part of the contract: the
     * production path splits into a canonicalized parent-directory fd
     * plus a validated basename.  The test shim reconstructs the same
     * canonical display form for accept-class assertions.  The tests
     * below assert non-NULL on accept and stable canonicalization for
     * representative dot-segment inputs, which is the only contract
     * dispatch_cache_load_at / dispatch_cache_save_at rely on. */
    typedef struct {
        const char *description;
        const char *input;
        int         expect_accept;  /* 1 = must return non-NULL; 0 = must return NULL */
    } sanitizer_case_t;

    /* Accept-class inputs must point at paths whose parent directory
     * EXISTS on the test host so realpath() can resolve.  /tmp is the
     * one directory POSIX (and CTest's runner) guarantees is present
     * across Linux, macOS, and BSD CI lanes — pin every accept case
     * to that prefix so the test is hermetic.
     *
     * MUST-REJECT inputs — every one closes a documented attack class:
     *   a `.` / `..` BASENAME (the only dot segment the splitter refuses)
     *   embedded ASCII control chars (log-injection via verbose log line)
     *   empty (degenerate)
     *   oversized (DoS / stack overflow defence)
     * MUST-ACCEPT inputs — the routine MUST NOT over-reject and break
     * the documented opt-in feature for users who supply normal paths:
     *   absolute paths under an existing directory
     *   single dots, multi-dots inside a filename (not `..` segments)
     *   high-bit UTF-8 (valid filenames on every Unix filesystem)
     *   parentheses, dashes, dots-not-followed-by-dot
     */
    /* `..` INSIDE THE DIRECTORY PART IS NOT A REJECT CASE.  Three rows here
     * used to claim it was ("/tmp/foo/../etc/passwd", "/tmp/foo/..",
     * "/tmp/a/../b") and passed on every CI host -- but only because
     * /tmp/foo and /tmp/a do not exist there, so realpath() failed with
     * ENOENT.  Create /tmp/a on the runner and the "mid-segment" row fails
     * with no code change: the splitter resolves a `..` in the directory
     * part through realpath() and accepts the canonical result, which is
     * the right behaviour for a user-owned opt-in path (the authority
     * boundary is the descriptor opened from the canonical directory).  A
     * test whose verdict depends on which directories happen to be absent
     * is not a test of the sanitizer.  The rows are gone; the positive
     * canonicalisation contract for a `..` segment is pinned below against
     * a directory this test creates, and the basename rule keeps its row. */
    static const sanitizer_case_t cases[] = {
        /* --- MUST-REJECT --- */
        { "`..` as the basename",  "/tmp/..",                        0 },
        { "`.` as the basename",   "/tmp/.",                         0 },
        { "empty",                 "",                               0 },
        { "newline injection",     "/tmp/x\nFAKE=value",             0 },
        { "carriage return",       "/tmp/x\r",                       0 },
        { "tab character",         "/tmp/x\ty",                      0 },
        { "DEL (0x7F)",            "/tmp/x\x7F",                     0 },
        { "low control 0x01",      "/tmp/\x01x",                     0 },
        /* --- MUST-ACCEPT (every parent dir exists on every CI lane) --- */
        { "simple absolute path",  "/tmp/ama-cache.txt",             1 },
        { "single dot in name",    "/tmp/ama.cache",                 1 },
        { "dots-no-double-dot",    "/tmp/a.b.c.d.cache",             1 },
        /* `\xe2\x9c\x94` is the UTF-8 encoding of U+2714 HEAVY CHECK
         * MARK; the trailing string literal is kept separate so the
         * compiler's hex-escape lexer does not extend `\x94` into
         * `\x94c` (3-digit hex = 0x94C, which clang rejects under
         * `-Wall -Werror` with "hex escape sequence out of range").
         * The two adjacent string literals are concatenated at
         * translation phase 6 per C11 §5.1.1.2, so the on-wire byte
         * sequence is unchanged. */
        { "high-bit UTF-8",        "/tmp/\xe2\x9c\x94" "cache",      1 },
        { "parens and dashes",     "/tmp/ama-(v3.2.0).cache",        1 },
    };
    int sanitizer_failures = 0;
    int n_cases = (int)(sizeof(cases) / sizeof(cases[0]));
    for (int i = 0; i < n_cases; i++) {
        const char *got = dispatch_cache_path_sanitize_for_tests(cases[i].input);
        int accepted = (got != NULL);
        int expected_accept = cases[i].expect_accept;
        if (accepted != expected_accept) {
            fprintf(stderr,
                "FAIL: dispatch_cache_path_sanitize(case='%s', "
                "input=%s) returned %s; expected %s\n",
                cases[i].description,
                cases[i].input[0] ? cases[i].input : "(empty string)",
                accepted ? "ACCEPT (non-NULL)" : "REJECT (NULL)",
                expected_accept ? "ACCEPT" : "REJECT");
            sanitizer_failures++;
        } else if (accepted) {
            /* Canonical form must be a well-formed absolute path and
             * must not contain residual `..` / `.` segments — the
             * latter is the contract realpath() exists to deliver.
             * (Filename components with internal dots like `a.b.c`
             * remain present; we only forbid the path-traversal
             * segments which sit between slashes.) */
            if (got[0] != '/') {
                fprintf(stderr,
                    "FAIL: dispatch_cache_path_sanitize(case='%s') accepted "
                    "but canonical form '%s' is not absolute\n",
                    cases[i].description, got);
                sanitizer_failures++;
            } else if (strstr(got, "/../") || strstr(got, "/./")
                       || (strlen(got) >= 3 && strcmp(got + strlen(got) - 3, "/..") == 0)
                       || (strlen(got) >= 2 && strcmp(got + strlen(got) - 2, "/.")  == 0)) {
                fprintf(stderr,
                    "FAIL: dispatch_cache_path_sanitize(case='%s') canonical "
                    "form '%s' still contains a `..` / `.` segment — realpath "
                    "barrier did not engage\n",
                    cases[i].description, got);
                sanitizer_failures++;
            }
        }
    }

    /* `..` in the directory part resolves through realpath() rather than
     * being refused: `<dir>/a/../b.cache` must canonicalise to
     * `<dir>/b.cache` for a directory that exists.  Built here, not
     * assumed, so the verdict cannot depend on the host's /tmp layout. */
    {
        /* `expect` holds canon_base (up to PATH_MAX) plus "/b.cache", so it
         * is sized from canon_base rather than from `base`: at 160 bytes gcc
         * rejects the snprintf below with -Wformat-truncation, and it is
         * right to -- realpath() can return a path far longer than the one
         * handed to it. */
        char base[128], sub[160], input[192], expect[4096 + 16];
        snprintf(base, sizeof(base), "/tmp/ama-dotdot-%ld", (long)getpid());
        snprintf(sub, sizeof(sub), "%s/a", base);
        snprintf(input, sizeof(input), "%s/a/../b.cache", base);
        if (mkdir(base, 0700) != 0 || mkdir(sub, 0700) != 0) {
            fprintf(stderr, "FAIL: could not create %s for the `..` probe\n", sub);
            sanitizer_failures++;
        } else {
            char canon_base[4096];
            const char *got = dispatch_cache_path_sanitize_for_tests(input);
            if (realpath(base, canon_base) == NULL) {
                fprintf(stderr, "FAIL: realpath(%s) failed\n", base);
                sanitizer_failures++;
            } else {
                snprintf(expect, sizeof(expect), "%s/b.cache", canon_base);
                if (got == NULL) {
                    fprintf(stderr,
                        "FAIL: `..` inside an existing directory part was "
                        "REJECTED ('%s'); the splitter must canonicalise it\n",
                        input);
                    sanitizer_failures++;
                } else if (strcmp(got, expect) != 0) {
                    fprintf(stderr,
                        "FAIL: '%s' canonicalised to '%s', expected '%s'\n",
                        input, got, expect);
                    sanitizer_failures++;
                }
            }
            (void)rmdir(sub);
            (void)rmdir(base);
        }
    }

    /* Oversized input — separate from the table because we build it
     * dynamically (4001 chars including NUL, exceeds the documented
     * 4000-byte limit). */
    {
        char oversized[4002];
        memset(oversized, 'a', sizeof(oversized) - 1);
        oversized[sizeof(oversized) - 1] = '\0';
        if (dispatch_cache_path_sanitize_for_tests(oversized) != NULL) {
            fprintf(stderr,
                "FAIL: dispatch_cache_path_sanitize_for_tests accepted a "
                "4001-character path; must reject anything >4000 "
                "bytes (snprintf reserve for `.tmp.<pid>` suffix)\n");
            sanitizer_failures++;
        }
    }

    /* Canonicalisation contract — realpath() must collapse a
     * `/tmp/./xyz` form into `/tmp/xyz` (or its symlink-resolved
     * equivalent, e.g. `/private/tmp/xyz` on macOS).  The pre-realpath
     * sanitizer would have accepted both inputs and returned them
     * untouched — re-acceptance alone wouldn't have caught a regression
     * to that older identity-return contract.  Comparing the two
     * canonical outputs forces the realpath barrier to actually engage:
     * a stub that returned the input pointer through unchanged would
     * fail this strcmp() because the two inputs differ syntactically. */
    {
        char dot_form[64];
        char plain[64];
        snprintf(dot_form, sizeof(dot_form),
                 "/tmp/./ama-canon-%ld.cache", (long)getpid());
        snprintf(plain, sizeof(plain),
                 "/tmp/ama-canon-%ld.cache",   (long)getpid());
        /* Both inputs share a `.` segment — strstr("..") doesn't fire
         * on a single dot, so they reach realpath().  realpath()
         * collapses the `./` and yields identical canonical forms. */
        const char *got_dot = dispatch_cache_path_sanitize_for_tests(dot_form);
        if (got_dot == NULL) {
            fprintf(stderr,
                "FAIL: realpath probe — dot-form input '%s' rejected; "
                "expected it to be canonicalised and accepted\n",
                dot_form);
            sanitizer_failures++;
        } else {
            /* The sanitizer returns a pointer into a single static
             * buffer per call; copy out before re-invoking.  4096 is
             * the Linux PATH_MAX and matches the implementation's
             * AMA_DISPATCH_PATH_MAX upper bound — anything beyond that
             * was already rejected by the 4000-byte length cap above. */
            char dot_canon[4096];
            (void)snprintf(dot_canon, sizeof(dot_canon), "%s", got_dot);
            const char *got_plain = dispatch_cache_path_sanitize_for_tests(plain);
            if (got_plain == NULL) {
                fprintf(stderr,
                    "FAIL: realpath probe — plain-form input '%s' rejected; "
                    "expected it to be accepted\n", plain);
                sanitizer_failures++;
            } else if (strcmp(dot_canon, got_plain) != 0) {
                fprintf(stderr,
                    "FAIL: realpath probe — '/tmp/./%s' canonicalised to "
                    "'%s' but '/tmp/%s' canonicalised to '%s'; realpath "
                    "barrier did not collapse the `.` segment\n",
                    plain + 5, dot_canon, plain + 5, got_plain);
                sanitizer_failures++;
            }
        }
    }

    if (sanitizer_failures > 0) {
        (void)unlink(cache_path);
        return 1;
    }

    printf("OK: dispatch cache roundtrip (mode=0600, "
           "schema+timings+ownership all pin OK, "
           "keccak_simd_ns=%lld, sanitizer accept+reject contract "
           "pinned across %d input classes + oversized)\n",
           keccak_simd_ns_reported, n_cases);
    (void)unlink(cache_path);
    return 0;
}
#endif
