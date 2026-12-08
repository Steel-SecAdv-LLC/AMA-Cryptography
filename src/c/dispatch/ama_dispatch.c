/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_dispatch.c
 * @brief Runtime SIMD dispatch system for AMA Cryptography
 *
 * Detects CPU features at initialization and selects the optimal
 * implementation for each cryptographic algorithm:
 *   x86-64: AVX-512 > AVX2 > generic
 *   AArch64: SVE2 > NEON > generic
 *
 * Function pointers are set once at init time via pthread_once /
 * InitOnceExecuteOnce (thread-safe, INVARIANT-15 compliant).
 *
 * AI Co-Architects: Eris + | Eden ~ | Devin * | Claude @
 */

/* Expose POSIX clock_gettime / CLOCK_MONOTONIC + C99 snprintf on every
 * libc.  Must precede all system headers.
 *
 * Bumped from 199309L (POSIX.1b) → 200809L (POSIX.1-2008) to align
 * with the rest of the project (tests/c/test_*.c and
 * benchmarks/benchmark_c_raw.c all use 200809L).  The previous value
 * was sufficient on glibc — POSIX.1b exposes clock_gettime, and
 * glibc separately exposes the C99 stdio surface (snprintf etc.)
 * regardless of _POSIX_C_SOURCE level — but on Apple's libc, defining
 * _POSIX_C_SOURCE at any level (including 199309L) switches
 * <stdio.h> into strict POSIX mode, which hides snprintf below
 * _POSIX_C_SOURCE = 200112L (the level POSIX.1-2001 incorporated the
 * C99 stdio additions).  Apple Clang's default
 * `-Werror=implicit-function-declaration` then fails the build at the
 * snprintf call in `print_dispatch_info` below.  200809L exposes both
 * clock_gettime and snprintf on every supported libc (glibc, musl,
 * Apple libc, BSD libc), and matches the version the rest of the C
 * test/benchmark surface already uses. */
#if !defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

/* glibc 2.10+ gates ``realpath()`` in <stdlib.h> on __USE_MISC ||
 * __USE_XOPEN_EXTENDED, neither of which is implied by
 * _POSIX_C_SOURCE 200809L (verified against
 * /usr/include/stdlib.h on Ubuntu 24.04, glibc 2.39 — the relevant
 * `#if defined __USE_MISC || defined __USE_XOPEN_EXTENDED`).  Define
 * _DEFAULT_SOURCE here so glibc exposes realpath (and the other BSD-
 * lineage helpers our cache code path uses) without otherwise
 * widening the POSIX surface area.  No-op on Apple libc / BSD /
 * musl (those expose realpath unconditionally from <stdlib.h>). */
#if !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

/* Apple libc gates BSD-lineage helpers like ``issetugid()`` (in
 * <unistd.h>) on `!defined(_POSIX_C_SOURCE) || defined(_DARWIN_C_SOURCE)`.
 * The _POSIX_C_SOURCE define above puts Apple libc into strict-POSIX
 * mode, which hides ``issetugid()`` — Apple Clang then fails the build
 * with `-Werror=implicit-function-declaration` (default-on) at the
 * dispatch_env_is_safe() call site below.  This is the root
 * cause of the `C Library (macos-latest, clang)` lane failing on every
 * commit since `58e7a2d` introduced the dispatch cache.  Defining
 * _DARWIN_C_SOURCE re-exposes the BSD surface without removing the
 * _POSIX_C_SOURCE 200809L baseline (Apple's headers accept both
 * defines simultaneously: POSIX functions stay declared from
 * _POSIX_C_SOURCE, and BSD extensions are additionally declared
 * because _DARWIN_C_SOURCE is set).  No-op on non-Apple platforms —
 * `_DARWIN_C_SOURCE` is not recognised by glibc / musl / BSD libc. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "../internal/ama_string_ops.h"  /* first: no vector register holds what memcpy/memset move */
#include "ama_dispatch.h"
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(_WIN32)   /* POSIX file/exec APIs; see the note above */
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
/* mprotect(2), for sealing the dispatch table read-only after init. */
#include <sys/mman.h>
/* <limits.h> brings in PATH_MAX on glibc / musl / Apple libc / *BSD —
 * needed for the realpath()-canonicalised cache path buffer.  Where the
 * platform leaves PATH_MAX undefined (some musl configs), the
 * dispatch_cache_path_split fallback below applies its own bound. */
#include <limits.h>
/* getauxval(AT_SECURE) lives in <sys/auxv.h> on glibc / Bionic / musl
 * (recent).  Wrapped in __has_include so older musl and the BSDs
 * (which expose issetugid() instead) build cleanly. */
#if defined(__has_include)
#  if __has_include(<sys/auxv.h>)
#    include <sys/auxv.h>
#  endif
#endif
#endif /* !_WIN32 */

/* Local bound for realpath() output.  POSIX.1-2008 guarantees PATH_MAX
 * via <limits.h> on all platforms we ship to; the fallback keeps the
 * code compilable on libcs that leave it undefined (a known musl quirk).
 * 4096 matches the Linux kernel's PATH_MAX and the tmppath buffer in
 * dispatch_cache_save_at() so the canonical-path stage cannot widen the
 * effective bound the rest of the cache layer enforces. */
#if !defined(PATH_MAX)
#  define AMA_DISPATCH_PATH_MAX 4096
#else
#  define AMA_DISPATCH_PATH_MAX PATH_MAX
#endif

/* Scalar reference NTT entry points exposed by src/c/ama_kyber.c and
 * src/c/ama_dilithium.c.  The dispatch auto-tune below microbenches the
 * AVX2 / NEON / SVE2 NTT kernels against these baselines and reverts
 * the SIMD slot pointer when the SIMD path regresses past the 10 %
 * hysteresis band.  Signatures match ama_kyber_ntt_fn /
 * ama_dilithium_ntt_fn so the dispatched and reference forms are
 * interchangeable at the call site.
 *
 * Gated on AMA_USE_NATIVE_PQC because the two translation units that
 * DEFINE these symbols (ama_kyber.c, ama_dilithium.c) are themselves in
 * the AMA_USE_NATIVE_PQC source group in the top-level CMakeLists.txt.
 * Declaring them unconditionally made an AMA_USE_NATIVE_PQC=OFF build
 * fail at link time on the library itself — the four autotune call sites
 * below are the only references, and they are gated to match.  The
 * corresponding dispatch slots stay NULL-checked either way, so a
 * PQC-less build simply never benchmarks them. */
#ifdef AMA_USE_NATIVE_PQC
extern void ama_kyber_ntt_generic_ref(int16_t poly[256], const int16_t zetas[128]);
extern void ama_kyber_invntt_generic_ref(int16_t poly[256], const int16_t zetas[128]);
extern void ama_dilithium_ntt_generic_ref(int32_t poly[256], const int32_t zetas[256]);
extern void ama_dilithium_invntt_generic_ref(int32_t poly[256], const int32_t zetas[256]);
#endif

/* ============================================================================
 * Platform once-primitive (mirrors ama_cpuid.c — INVARIANT-15 compliant)
 * ============================================================================ */
/* The shared primitive.  This file carried a copy of it (and of the Windows
 * trampoline's conversion of a function pointer to PVOID and back, which
 * ISO C does not define) until 2026-12-05. */
#include "../internal/ama_once.h"
#define AMA_DISPATCH_CALL_ONCE(flag, fn) AMA_CALL_ONCE(flag, fn)

/* ============================================================================
 * Static dispatch state
 * ============================================================================ */

extern const char *ama_ed25519_active_backend(void);
extern const char *ama_ed25519_active_fold(void);

static ama_dispatch_info_t dispatch_info;

/* The dispatch table is sealed read-only after initialisation.
 *
 * Every SHA-3/SHAKE, ML-KEM, ML-DSA, AES-GCM, ChaCha20, Argon2 and batch
 * X25519 operation is an indirect call through this table, so while it sits
 * in ordinary writable .bss any memory-write primitive anywhere else in the
 * process can retarget the whole cryptographic surface at once -- eighteen
 * entry points from one write.  ama_get_dispatch_table() returning a
 * `const` pointer constrained callers, not attackers.
 *
 * The table is therefore given its own page-aligned section, and
 * dispatch_seal() calls mprotect(PROT_READ) (VirtualProtect on Windows) on
 * it at the end of dispatch_init_internal().  After that a write faults.
 * This is defence in depth, not a boundary: code that can call mprotect can
 * unseal it again.  What it removes is the cheap, silent one-write pivot.
 *
 * AMA_TESTING_MODE keeps the table writable, because the test hooks
 * (ama_test_force_*_scalar / ama_test_restore_*_avx2) rewrite slots by
 * design; the sealing itself is covered by tests/c/test_dispatch_seal.c,
 * which is built without that define.
 *
 * The alignment is a compile-time page-size guess (4 KiB is the minimum on
 * every platform this ships to); dispatch_seal() rounds to the runtime page
 * size and fails soft, so a host with larger pages, a hardened allocator, or
 * an mprotect the sandbox refuses simply keeps the previous behaviour.
 */
/* The sealed region must OWN its pages.
 *
 * The first attempt placed the table in a page-aligned section and called
 * mprotect on it.  Measured on the built object: `.ama_dispatch` was 0x90
 * bytes at 0xea000 and `.bss` began at 0xea0a0 -- the same 4 KiB page.  So
 * the mprotect froze the head of `.bss` too, and ama_dispatch_init() itself
 * segfaulted on the next write to any static.  A hardening step that bricks
 * the library on first use is not a hardening step.
 *
 * The fix is to make the object page-owning rather than page-aligned: a
 * union padded out to AMA_DISPATCH_SEAL_PAGE and aligned to it, so no other
 * object can share a page with it.  The table itself is 144 bytes; the rest
 * is padding, and it is untouched BSS the kernel never has to back.
 *
 * AMA_DISPATCH_SEAL_PAGE is per-toolchain rather than one number, because the
 * largest page a host may report and the largest alignment a toolchain will
 * accept are different constraints -- see its definition below for the two
 * MSVC limits that decide the Windows value.
 *
 * dispatch_seal() then verifies BOTH conditions against the RUNTIME page
 * size before touching anything, and declines otherwise.
 */
/* 64 KiB on GCC/Clang: the largest page size in common use (aarch64 can be
 * configured for it; Apple silicon uses 16 KiB), so the storage owns whole
 * pages on every host those toolchains target.
 *
 * 4 KiB on Windows -- for EVERY toolchain, because the constraint belongs to
 * the PE/COFF object format rather than to a compiler.  Two separate MSVC
 * limits were measured, each of which failed a Windows lane in turn:
 *
 *   error C2345: align(65536): illegal alignment value
 *     -- the compiler caps __declspec(align()) at 8192 and rejects more.
 *
 *   fatal error LNK1164: section 0x6E1 alignment (8192) greater than
 *   /ALIGN value
 *     -- and the LINKER then rejects 8192, because the default image section
 *        alignment is 4096.  Raising it with /ALIGN is not the trade to make:
 *        it relayouts the whole image and, on a DLL, produces one Windows
 *        will not load without further flags.  Clearing the compiler's limit
 *        only moved the failure one stage later.
 *
 * 4096 is the largest value both stages accept, and it is exactly what this
 * storage needs: Windows' dwPageSize is 4096 on x64 and on ARM64, so a
 * 4 KiB object aligned to 4 KiB owns precisely one whole page and the seal
 * works unchanged.
 *
 * The guard is _WIN32 and not _MSC_VER because the ceiling is the object
 * format's.  A GNU-family compiler targeting PE -- MinGW-w64 gcc, which is
 * what CMake picks up for the nested sub-builds in
 * tests/test_aesni_is_not_gated_on_avx2.py -- takes the __GNUC__ arm above
 * but writes the same PE object, and its back end caps an object's alignment
 * at 8192 bytes (gcc's MAX_OFILE_ALIGNMENT for cygming), so 65536 is refused
 * there as well.  Selecting on the compiler left that toolchain asking for a
 * 64 KiB alignment the format cannot express; selecting on the target does
 * not.  clang-cl defines both _MSC_VER and _WIN32 and lands here too.
 *
 * Neither value is trusted: dispatch_seal() re-checks alignment and length
 * against the RUNTIME page size and declines if either fails, so a host that
 * ever reported a larger page stays unhardened rather than sealing wrongly. */
#if defined(_WIN32)
    #define AMA_DISPATCH_SEAL_PAGE 4096
#else
    #define AMA_DISPATCH_SEAL_PAGE 65536
#endif

typedef union {
    ama_dispatch_table_t table;
    unsigned char owned_pages[AMA_DISPATCH_SEAL_PAGE];
} ama_dispatch_sealed_storage_t;

/* Position matters, and differs by compiler.  MSVC's __declspec(align()) is a
 * declaration specifier and must PRECEDE the declaration; GCC's
 * __attribute__((aligned)) is accepted on either side and is written as a
 * suffix here to match the rest of this file.  Writing one where the other
 * belongs is a syntax error, not a style difference -- MSVC answered the
 * suffix form with
 *
 *   error C2054: expected '(' to follow 'dispatch_storage'
 *
 * and then cascaded into three more errors on the following declaration.  So
 * the attribute is emitted through a PRE/POST pair and each compiler gets it
 * in the only position it accepts. */
#if defined(AMA_TESTING_MODE)
    /* Writable: the force/restore hooks rewrite slots by design. */
    #define AMA_DISPATCH_SEAL_PRE
    #define AMA_DISPATCH_SEAL_POST
#elif defined(__GNUC__) || defined(__clang__)
    #define AMA_DISPATCH_SEAL_PRE
    #define AMA_DISPATCH_SEAL_POST __attribute__((aligned(AMA_DISPATCH_SEAL_PAGE)))
#elif defined(_MSC_VER)
    #define AMA_DISPATCH_SEAL_PRE __declspec(align(AMA_DISPATCH_SEAL_PAGE))
    #define AMA_DISPATCH_SEAL_POST
#else
    #define AMA_DISPATCH_SEAL_PRE
    #define AMA_DISPATCH_SEAL_POST
#endif

static AMA_DISPATCH_SEAL_PRE ama_dispatch_sealed_storage_t dispatch_storage
    AMA_DISPATCH_SEAL_POST;

/* Every existing use of `dispatch_table` keeps working unchanged. */
#define dispatch_table (dispatch_storage.table)

static AMA_ONCE_FLAG dispatch_once_flag = AMA_ONCE_FLAG_INIT;

/* Non-zero once dispatch_seal() has made the table read-only.  Deliberately
 * OUTSIDE the sealed storage: it is written after the mprotect, and in the
 * first attempt it shared the frozen page, which is what turned a failed
 * hardening into a crash. */
static int dispatch_table_sealed;

/* Make the dispatch table read-only.  Fails soft by design.
 *
 * Called once, at the end of dispatch_init_internal(), after every slot has
 * been wired and the auto-tune verdict applied.
 *
 * Two conditions are checked against the RUNTIME page size before anything
 * is protected, because getting this wrong crashes the process rather than
 * merely failing to harden it (measured: the first attempt froze the head of
 * .bss and segfaulted inside init):
 *
 *   1. the storage must START on a page boundary, and
 *   2. it must be at least one whole page long,
 *
 * so the range handed to mprotect lies entirely inside storage this
 * translation unit owns.  Anything else declines.  A host with pages larger
 * than AMA_DISPATCH_SEAL_PAGE would fail (1) or (2) and simply stay
 * unhardened.
 *
 * Soft failure is deliberate elsewhere too: mprotect can be refused by a
 * sandbox or an SELinux policy, and a cryptography library that refuses to
 * start because a hardening step was declined is worse than one that starts
 * unhardened.  dispatch_table_sealed records which happened, and
 * tests/c/test_dispatch_seal.c asserts the sealing DOES take effect on the
 * platforms CI runs, so a silent regression to "always declined" is caught.
 */
static void dispatch_seal(void) {
    dispatch_table_sealed = 0;
/* Under AMA_TESTING_MODE the table stays writable -- the force/restore hooks
 * rewrite slots by design -- so the whole body is compiled out rather than
 * short-circuited with a `return`, which clang-tidy reads as a redundant
 * control-flow statement (readability-redundant-control-flow). */
#if !defined(AMA_TESTING_MODE)
    {
        uintptr_t base = (uintptr_t)&dispatch_storage;
        size_t span = sizeof dispatch_storage;
        size_t page;

    #if defined(_WIN32)
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        page = (size_t)si.dwPageSize;
    #else
        {
            long probed = sysconf(_SC_PAGESIZE);
            if (probed <= 0) {
                return;
            }
            page = (size_t)probed;
        }
    #endif

        /* Own whole pages, or decline.
         *
         * Masks, not `%`: a page size is a power of two, so `base & (page-1)`
         * and `span & ~(page-1)` are exact and carry no divide.  That matters
         * beyond speed here -- tools/check_secret_division.py reads every
         * divide instruction in the shipped object and requires each to be on
         * a public operand, and two `%` on a runtime page size put
         * dispatch_init_internal on that list for no reason.  The
         * power-of-two property is checked rather than assumed; a platform
         * that reported otherwise would decline to seal, not seal wrongly. */
        if (page == 0 || (page & (page - 1u)) != 0) {
            return;
        }
        if ((base & (uintptr_t)(page - 1u)) != 0 || span < page) {
            return;
        }
        span &= ~(size_t)(page - 1u);   /* whole pages only */

    #if defined(_WIN32)
        {
            DWORD previous = 0;
            dispatch_table_sealed =
                VirtualProtect((LPVOID)base, (SIZE_T)span, PAGE_READONLY, &previous) ? 1 : 0;
        }
    #elif defined(__unix__) || defined(__APPLE__)
        dispatch_table_sealed = (mprotect((void *)base, span, PROT_READ) == 0) ? 1 : 0;
    #endif
    }
#endif
}

/* True when the dispatch table is currently read-only.  Test-visible so the
 * hardening can be asserted rather than assumed. */
AMA_API int ama_dispatch_table_is_sealed(void) {
    ama_dispatch_init();
    return dispatch_table_sealed;
}

/* AMA_DISPATCH_ONLY-resolved slot label (audit Issue 3 close-out).
 * Set to a string literal by apply_dispatch_only() when an AMA_DISPATCH_ONLY
 * request is honored; left at "all-default-dispatch" otherwise.  Read
 * by ama_dispatch_active_slot().  Storage duration is static; the
 * pointer always references a string literal in this TU. */
static const char *dispatch_active_slot_label = "all-default-dispatch";

#ifdef AMA_TESTING_MODE
/* Snapshot of dispatch_table immediately after dispatch_init_internal
 * completes. Used by ama_test_restore_*_avx2() so "restore" returns to
 * the dispatcher's actual post-init choice — including any opt-outs
 * applied via AMA_DISPATCH_NO_*_AVX2 env vars — rather than blindly
 * re-enabling the AVX2 pointer.  Test-only.
 */
static ama_dispatch_table_t dispatch_table_post_init;

/* The single-state Keccak kernel that held the slot when the auto-tune phase
 * began: after CPU-feature selection and the AMA_DISPATCH_NO_* opt-outs,
 * before the slot-1 bench gate reads the table and before any revert.
 * Recorded separately from that gate's own comparison so that a test can
 * hold the gate to it -- see ama_test_keccak_simd_before_autotune().
 * NULL until the phase runs.  Test-only. */
static ama_keccak_f1600_fn dispatch_keccak_pre_autotune = NULL;
#endif

/* ============================================================================
 * CPU feature detection helpers
 * ============================================================================ */

/* CPU-feature detection is consolidated in ama_cpuid.c — that layer
 * carries the OSXSAVE + XCR0 AVX-state gate (x86-64) and the
 * getauxval / sysctl HWCAP probes (AArch64) that the dispatcher must
 * honour before selecting any architecture-specific kernel.  Forward
 * to it from a single header so there is one source of truth for the
 * runtime feature contract and no duplicated CPUID/HWCAP emission. */
#include "ama_cpuid.h"

#if defined(__x86_64__) || defined(_M_X64)

/* x86-64 stays under the legacy comment block above. */

#elif defined(__aarch64__) || defined(_M_ARM64)

/* AArch64 detection lives in ama_cpuid.c, reached through the header included
 * above.  This file used to re-emit it: a `detect_neon()` that returned a
 * constant, a `detect_sve2()` that issued its own `getauxval(AT_HWCAP2)` with
 * its own `#define HWCAP2_SVE2 (1 << 1)`, and a third pair returning 0 on any
 * target that was neither Linux nor Apple.  Three problems, all of them the
 * kind the "one source of truth" note above exists to prevent:
 *
 *   - the duplicate probe skipped `arm_once`, so `getauxval` was re-issued on
 *     every call instead of being cached with the rest of the ARM feature set;
 *   - two copies of a HWCAP bit number can drift, and only one of them is
 *     covered by ama_cpuid.c's tests;
 *   - the non-Linux, non-Apple arm reported NEON as ABSENT, on an architecture
 *     where AdvSIMD is part of the base ABI — so on, say, FreeBSD/aarch64 the
 *     dispatcher would decline to wire kernels the CPU is required to have.
 *     ama_cpuid.c now answers 1 there (see detect_arm_features()'s `#else`),
 *     and deleting the copy here is what makes that answer the only one.
 *
 * The `_M_ARM64` (MSVC) case is covered by the same forwarding: ama_cpuid.c's
 * non-Linux/non-Apple arm is what answers, rather than a second stub here.
 */

#endif /* __x86_64__ / __aarch64__ */

/* ============================================================================
 * Generic fallback implementations (always available)
 * ============================================================================ */

/* Forward declaration: generic keccak_f1600 from ama_sha3.c */
extern void ama_keccak_f1600_generic(uint64_t state[25]);

#ifdef AMA_HAVE_KECCAK_BMI_IMPL
/* Forward declaration: BMI1/BMI2 build of the same permutation source
 * (src/c/x86/ama_keccak_f1600_bmi.c).  Gated by
 * ama_cpuid_has_keccak_bmi(). */
extern void ama_keccak_f1600_bmi(uint64_t state[25]);
#endif

/* The scalar Keccak kernel this host will actually run.
 *
 * Every other reference to "the generic Keccak permutation" in this
 * file must go through here rather than naming ama_keccak_f1600_generic
 * directly, because on a BMI host the honest scalar baseline is the BMI
 * build.  Three places depend on that:
 *
 *   - the initial dispatch_table wiring, and the AMA_DISPATCH_ONLY
 *     reset, which must not silently downgrade the host;
 *   - the auto-tune bench, whose whole job is "is the SIMD kernel
 *     faster than what we would otherwise run?" — measuring against a
 *     kernel the host would never execute answers a different question
 *     and can keep a SIMD kernel that is in fact the slower choice;
 *   - the auto-tune revert, which must land on the same kernel the
 *     bench used as its baseline.
 *
 * Resolved once, inside dispatch_init_internal(), before any of those
 * three read it. */
static ama_keccak_f1600_fn keccak_scalar_baseline = ama_keccak_f1600_generic;

/* Resolve the scalar baseline.  Called at the top of the kernel-wiring
 * block; safe to call more than once (idempotent, no allocation). */
static void resolve_keccak_scalar_baseline(void) {
    keccak_scalar_baseline = ama_keccak_f1600_generic;
#ifdef AMA_HAVE_KECCAK_BMI_IMPL
    if (ama_cpuid_has_keccak_bmi()) {
        keccak_scalar_baseline = ama_keccak_f1600_bmi;
    }
#endif
}

/* Forward declaration: generic 4-way keccak_f1600 from ama_sha3.c.
 * Invokes the single-state dispatch pointer four times, so it
 * automatically benefits from AVX2/NEON single-state acceleration
 * on builds where the interleaved x4 kernel is unavailable. */
extern void ama_keccak_f1600_x4_generic(uint64_t states[4][25]);

/* ============================================================================
 * SIMD implementations (conditionally available at link time)
 * ============================================================================ */

#if defined(AMA_HAVE_AVX2_IMPL) || defined(AMA_HAVE_X86_AESNI_IMPL)
#if defined(__x86_64__) || defined(_M_X64)
/* Single source of truth for the AVX2/VAES kernel prototypes.  This
 * header is private to src/c/avx2/ and this dispatch TU; it carries
 * the VAES/VPCLMULQDQ entry points (with the _MSC_VER guard), the
 * AES-NI reference, and every dispatch-registered SIMD helper.
 * Including it here — instead of re-declaring each extern inline —
 * eliminates signature-drift risk flagged in Copilot review
 * #3136110871.  The header pulls in <immintrin.h> transitively, so
 * it stays under the x86-64 guard even within AMA_HAVE_AVX2_IMPL. */
#include "../avx2/ama_avx2_internal.h"
#endif
#endif

/* AVX-512 4-way Keccak (PR C — 2026-04, opt-in via AMA_ENABLE_AVX512).
 *
 * Only the SHA3 slot is promoted past AMA_IMPL_AVX2 today: this is the
 * single in-house AVX-512 kernel.  The dispatcher gates the wiring on
 * ama_cpuid_has_avx512_keccak() (AVX-512F + AVX-512VL + XCR0 1+2+5+6+7)
 * AND on AMA_HAVE_AVX512_IMPL having been defined by CMake — the
 * AMA_ENABLE_AVX512 build option is the build-time half of that gate. */
#ifdef AMA_HAVE_AVX512_IMPL
#if defined(__x86_64__) || defined(_M_X64)
extern void ama_keccak_f1600_x4_avx512(uint64_t states[4][25]);
#endif
#endif

#ifdef AMA_HAVE_NEON_IMPL
/* Prototypes for the NEON kernels this dispatcher installs.
 *
 * These were transcribed by hand here, a second time in src/c/ama_sha256.c,
 * and a third time in tests/c/test_sha256_neon_kat.c, while the definitions
 * in src/c/neon/ carried no declaration at all (which is what
 * -Wmissing-prototypes reports, and what the strict-warnings gate makes
 * fatal — on the one architecture it builds, where these files are empty).
 * The signatures are raw buffer pointers whose addresses land in a function-
 * pointer table: drift between a transcription and the definition is not a
 * diagnostic, it is undefined behaviour at the indirect call.  One header,
 * included by the definitions and by every consumer, removes that class.
 *
 * The NEON AES-GCM kernel is gated at install time on the ARM Crypto
 * Extensions probe `ama_has_arm_aes()` (AES + PMULL); ChaCha20 and Argon2
 * need only baseline NEON, which is mandatory on AArch64.  All of them scrub
 * round-key / GHASH-key / mask material on every return path (INVARIANT-12). */
#include "../neon/ama_neon_internal.h"
#endif

#ifdef AMA_HAVE_SVE2_IMPL
/* Same single-source-of-truth treatment as the NEON block above; see
 * src/c/sve2/ama_sve2_internal.h for why the header carries two guards. */
#include "../sve2/ama_sve2_internal.h"
#endif


#if !defined(_WIN32)
/* Defined with the cache code below (inside the same !_WIN32 region). */
static int dispatch_env_is_safe(void);
#endif

/* Every AMA_DISPATCH_* environment knob goes through here, never through a
 * bare getenv().  In a secure-execution context (setuid/setgid binary,
 * AT_SECURE, issetugid) the environment belongs to an unprivileged caller,
 * and glibc's getenv() -- unlike secure_getenv() -- still returns it.  Until
 * this helper existed only AMA_DISPATCH_CACHE_FILE was gated; the other six
 * knobs were honoured in exactly the process class they must not be, so an
 * unprivileged caller could pin a privileged binary's AES-256-GCM to the
 * bitsliced software path with AMA_DISPATCH_ONLY (measured ~620x slower) or
 * switch off the auto-tune.  None of the knobs selects a non-constant-time
 * kernel, so the exposure was availability, not confidentiality -- but a
 * privileged process must not be steerable by its caller's environment at
 * all.  Returns NULL, i.e. "unset", whenever the environment is untrusted. */
static const char *dispatch_getenv(const char *name) {
#if !defined(_WIN32)
    if (!dispatch_env_is_safe()) return NULL;
#endif
    return getenv(name);
}

/* Check if AMA_DISPATCH_VERBOSE=1 is set at runtime. */
static int dispatch_verbose(void) {
    static int v = -1;
    if (v < 0) {
        const char *env = dispatch_getenv("AMA_DISPATCH_VERBOSE");
        v = (env && env[0] == '1') ? 1 : 0;
    }
    return v;
}

/* ============================================================================
 * AMA_DISPATCH_ONLY filtering (audit Issue 3 close-out)
 *
 * apply_dispatch_only() runs AFTER dispatch_init_internal() has wired
 * every available SIMD kernel and the auto-tune verdict has settled.
 * It scrubs every kernel pointer back to its scalar fallback EXCEPT
 * the one(s) belonging to the requested slot.  This isolates one
 * SIMD kernel for the dudect per-slot timing sweep so the t-value is
 * attributable to that kernel alone (rather than to whichever AVX2
 * paths happened to fire under the same dispatch invocation).
 *
 * Recognition strategy: compare the wired function pointer in
 * `saved` against the architecture-specific kernel symbol.  A
 * mismatch (the wired pointer is generic, a different SIMD tier, or
 * NULL) means the host does not satisfy the requested slot — return
 * AMA_DISPATCH_ONLY_UNSUPPORTED so the caller emits a clear error
 * and leaves the dispatch_table at scalar fallback.  An unknown
 * slot name returns AMA_DISPATCH_ONLY_UNRECOGNISED.  Either way the
 * test harness in tests/c/test_dispatch_only_env.c surfaces that
 * state as a CTest skip (exit 77) via the `"all-default-dispatch"`
 * sentinel from ama_dispatch_active_slot().
 *
 * The function itself emits NO stderr — every diagnostic is the
 * caller's responsibility.  This is deliberate (Copilot review #323
 * follow-up): when apply_dispatch_only() ALSO printed a stderr line
 * for the unrecognised-slot branch, the caller's own diagnostic
 * doubled it for that case while leaving the unsupported-slot case
 * silent under the verbose gate.  The status-enum return restores
 * the "exactly one diagnostic per failure" contract the header
 * promises.
 *
 * INVARIANT-15 is preserved: this function runs inside the
 * pthread_once / InitOnceExecuteOnce body, on the same once-init
 * code path as the rest of dispatch_init_internal().
 * ============================================================================ */
typedef enum {
    AMA_DISPATCH_ONLY_HONORED      = 0,
    AMA_DISPATCH_ONLY_UNRECOGNISED = 1,  /* slot name not in the inventory */
    AMA_DISPATCH_ONLY_UNSUPPORTED  = 2,  /* slot name known, but the CPU /
                                          * build does not satisfy it */
} apply_dispatch_only_result_t;

/* Canonical AMA_DISPATCH_ONLY slot inventory.
 *
 * Single source of truth for two things that used to be written out
 * separately: the membership test below, and the slot list the
 * UNRECOGNISED diagnostic prints.  It must stay in step with
 * KNOWN_SLOTS[] in tests/c/test_dispatch_only_env.c and the foreach in
 * tests/c/CMakeLists.txt, which is what the comment in that CMakeLists
 * already promises.
 *
 * The inventory is deliberately architecture-INDEPENDENT.  Every branch
 * in apply_dispatch_only() is wrapped in an #ifdef for the target that
 * can host it, so on an x86-64 build the `aes-gcm-neon`, `chacha20-neon`,
 * `sha3-neon`, `kyber-sve2` and `sha3-sve2` branches do not exist at all
 * and the name falls through to the tail return.  Reporting that as
 * UNRECOGNISED told the operator the name was wrong while the same
 * sentence listed it under "Known slots", and it contradicted the enum's
 * own definition — UNSUPPORTED is documented as covering exactly this
 * case ("or the build did not compile the kernel").  Checking the name
 * against this inventory before the tail return keeps the two outcomes
 * meaning what they say.
 */
static const char *const AMA_DISPATCH_ONLY_SLOTS[] = {
    "sha3-avx512x4",
    "sha3-avx2x4",
    "aes-gcm-aesni",
    "aes-gcm-vaes",
    "kyber-ntt-avx2",
    "dilithium-ntt-avx2",
    "chacha20-avx2x8",
    "argon2-g-avx2",
    "aes-gcm-neon",
    "chacha20-neon",
    "sha3-neon",
    "kyber-ntt-neon",
    "dilithium-ntt-neon",
    "argon2-g-neon",
    "kyber-sve2",
    "sha3-sve2",
    "dilithium-ntt-sve2",
    "x25519-avx2",
    NULL,
};

static int dispatch_only_slot_is_known(const char *slot) {
    for (const char *const *p = AMA_DISPATCH_ONLY_SLOTS; *p != NULL; ++p) {
        if (strcmp(slot, *p) == 0) return 1;
    }
    return 0;
}

#ifdef AMA_HAVE_NEON_IMPL
/* The NEON tier of ML-KEM and of ML-DSA, each wired in one place: the
 * default selection and the `kyber-ntt-neon` / `dilithium-ntt-neon` pins
 * call these, so a pin runs the published vectors through exactly the
 * kernels the default installs.
 *
 * The transforms came first and gave the pins their names.  The
 * whole-polynomial loops, the base multiplication and the samplers joined
 * them on 2026-12-05.  Until -mgeneral-regs-only (CMakeLists.txt) the
 * compiler made NEON of those loops where the slot was NULL, and this file
 * said so at each of them; with the option nothing did, and ML-KEM ran
 * 15-17% more instructions on AArch64 and ML-DSA signing 8.6%
 * (src/c/neon/ama_kyber_neon.c and ama_dilithium_neon.c have the
 * measurements).  The Phase-3 auto-tune times the two transforms only and
 * can revert those two slots; the loops stay wired, because what they
 * replace on this architecture is scalar code that cannot be vectorised. */
static void dispatch_wire_kyber_neon(void) {
    dispatch_table.kyber_ntt            = ama_kyber_ntt_neon;
    dispatch_table.kyber_invntt         = ama_kyber_invntt_neon;
    dispatch_table.kyber_pointwise      = ama_kyber_poly_pointwise_neon;
    dispatch_table.kyber_cbd2           = ama_kyber_cbd2_neon;
    dispatch_table.kyber_poly_add       = ama_kyber_poly_add_neon;
    dispatch_table.kyber_poly_sub       = ama_kyber_poly_sub_neon;
    dispatch_table.kyber_poly_reduce    = ama_kyber_poly_reduce_neon;
    dispatch_table.kyber_poly_tomont    = ama_kyber_poly_tomont_neon;
    dispatch_table.kyber_poly_normalize = ama_kyber_poly_normalize_neon;
}

static void dispatch_wire_dilithium_neon(void) {
    dispatch_table.dilithium_ntt              = ama_dilithium_ntt_neon;
    dispatch_table.dilithium_invntt           = ama_dilithium_invntt_neon;
    dispatch_table.dilithium_pointwise        = ama_dilithium_poly_pointwise_neon;
    dispatch_table.dilithium_poly_add         = ama_dilithium_poly_add_neon;
    dispatch_table.dilithium_poly_sub         = ama_dilithium_poly_sub_neon;
    dispatch_table.dilithium_poly_reduce      = ama_dilithium_poly_reduce_neon;
    dispatch_table.dilithium_poly_caddq       = ama_dilithium_poly_caddq_neon;
    dispatch_table.dilithium_poly_chknorm     = ama_dilithium_poly_chknorm_neon;
    dispatch_table.dilithium_poly_power2round = ama_dilithium_poly_power2round_neon;
    dispatch_table.dilithium_poly_decompose   = ama_dilithium_poly_decompose_neon;
    dispatch_table.dilithium_poly_use_hint    = ama_dilithium_poly_use_hint_neon;
}
#endif /* AMA_HAVE_NEON_IMPL */

static apply_dispatch_only_result_t apply_dispatch_only(
        const char *slot, const char **resolved_label_out) {
    /* Save the wired state so we can selectively restore the
     * requested slot's kernel pointer(s).  Then zero the table and
     * restore the two always-non-NULL slots (keccak_f1600 +
     * keccak_f1600_x4) to their generic fallbacks — those two are
     * the dispatch-table contract per include/ama_dispatch.h. */
    const ama_dispatch_table_t saved = dispatch_table;

    memset(&dispatch_table, 0, sizeof(dispatch_table));  // PUBLIC-DATA: dispatch_table — scrub dispatch state before AMA_DISPATCH_ONLY rewires it (PUBLIC global state — CPU feature info + function pointers, no secrets)
    dispatch_table.keccak_f1600    = keccak_scalar_baseline;
    dispatch_table.keccak_f1600_x4 = ama_keccak_f1600_x4_generic;

#ifdef AMA_HAVE_AVX512_IMPL
#if defined(__x86_64__) || defined(_M_X64)
    /* Resolved on the probed tier, not on `saved`: the auto-tune can revert
     * keccak_f1600_x4 before this runs (see the demotion doctrine at the
     * NEON NTT branches).  dispatch_info.sha3 carries the CPUID and XCR0
     * checks the default wiring uses, and the auto-tune never lowers it. */
    if (strcmp(slot, "sha3-avx512x4") == 0) {
        if (dispatch_info.sha3 >= AMA_IMPL_AVX512) {
            dispatch_table.keccak_f1600_x4 = ama_keccak_f1600_x4_avx512;
            *resolved_label_out = "sha3-avx512x4";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
#endif
#endif

#ifdef AMA_HAVE_AVX2_IMPL
    /* The AVX2 4-way Keccak had no pin of its own: every pin resets
     * keccak_f1600_x4 to the generic kernel (above), the only x4 name was the
     * AVX-512 one, and on hosts where the auto-tune reverts the AVX2 x4 slot
     * the default-dispatch KATs ran generic Keccak too — so the kernel that
     * expands every ML-KEM matrix and ML-DSA matrix in every x86-64 wheel
     * could go unverified against a published vector on a green run.  Same
     * feature-probe resolution as the NTT slots below: the kernel is compiled
     * whenever this branch is, and a pin exists to override the auto-tune. */
    if (strcmp(slot, "sha3-avx2x4") == 0) {
        if (ama_has_avx2()) {
            dispatch_table.keccak_f1600_x4 = ama_keccak_f1600_x4_avx2;
            *resolved_label_out = "sha3-avx2x4";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    /* These four resolve the way the NEON NTT branches do — on the FEATURE
     * question, wiring the kernels directly — not with the `saved ==` test
     * an earlier revision used.  The NEON block's doctrine (see the long
     * comment there) applies verbatim: this pin runs AFTER the auto-tune
     * microbench and the AMA_DISPATCH_NO_*_AVX2 env opt-outs, so on an AVX2
     * host whose slot was demoted or opted out, `saved.<slot>` no longer
     * holds the AVX2 kernel and the old test answered UNSUPPORTED — with a
     * "CPU feature not present" diagnostic that was false on both counts,
     * and a skipped dudect sweep as the visible cost (CI worked around it
     * with AMA_DISPATCH_NO_AUTOTUNE=1).  A pin exists precisely to override
     * the default selection.  The kernels are compiled whenever this branch
     * is, so ama_has_avx2() is the whole of the host condition. */
    if (strcmp(slot, "kyber-ntt-avx2") == 0) {
        if (ama_has_avx2()) {
            dispatch_table.kyber_ntt       = ama_kyber_ntt_avx2;
            dispatch_table.kyber_invntt    = ama_kyber_invntt_avx2;
            /* kyber_pointwise stays NULL, as in the default AVX2 wiring
             * below: no x86-64 kernel exists for it. */
            dispatch_table.kyber_cbd2      = ama_kyber_cbd2_avx2;
            *resolved_label_out = "kyber-ntt-avx2";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "dilithium-ntt-avx2") == 0) {
        if (ama_has_avx2()) {
            dispatch_table.dilithium_ntt         = ama_dilithium_ntt_avx2;
            dispatch_table.dilithium_invntt      = ama_dilithium_invntt_avx2;
            dispatch_table.dilithium_pointwise   = ama_dilithium_poly_pointwise_avx2;
            dispatch_table.dilithium_rej_uniform = ama_dilithium_rej_uniform_avx2;
            *resolved_label_out = "dilithium-ntt-avx2";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "chacha20-avx2x8") == 0) {
        if (ama_has_avx2()) {
            dispatch_table.chacha20_block_x8 = ama_chacha20_block_x8_avx2;
            *resolved_label_out = "chacha20-avx2x8";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "argon2-g-avx2") == 0) {
        if (ama_has_avx2()) {
            dispatch_table.argon2_g = ama_argon2_g_avx2;
            *resolved_label_out = "argon2-g-avx2";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "x25519-avx2") == 0) {
        /* x25519_x4 is opt-in via AMA_DISPATCH_USE_X25519_AVX2=1.
         * If saved.x25519_x4 is NULL here, either the host lacks AVX2
         * OR the caller forgot the use-opt-in flag.  Either way the
         * slot is unsatisfied — surface that as a CTest skip. */
        if (saved.x25519_x4 == ama_x25519_scalarmult_x4_avx2) {
            dispatch_table.x25519_x4 = saved.x25519_x4;
            *resolved_label_out = "x25519-avx2";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
#endif

#ifdef AMA_HAVE_X86_AESNI_IMPL
    /* The x86 AES-GCM kernels had no pin either, and every pin ZEROED them:
     * under any AMA_DISPATCH_ONLY the backend fell to bitsliced-software, so
     * no sweep cell could ever measure or KAT the AES-NI or VAES kernel, and
     * in C the SP 800-38D vectors were only ever run with the slots forced
     * scalar (tests/c/test_aes_gcm_scalar_kat.c).  The gates mirror the
     * default wiring exactly: AES-NI and PCLMULQDQ checked individually (a
     * hypervisor can mask one), VAES through the bundle probe. */
    if (strcmp(slot, "aes-gcm-aesni") == 0) {
        if (ama_has_aes_ni() && ama_has_pclmulqdq()) {
            dispatch_table.aes_gcm_encrypt = ama_aes256_gcm_encrypt_avx2;
            dispatch_table.aes_gcm_decrypt = ama_aes256_gcm_decrypt_avx2;
            *resolved_label_out = "aes-gcm-aesni";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "aes-gcm-vaes") == 0) {
        /* Same two build gates as the installer below: the YMM kernel
         * genuinely needs AVX2, and it is not built under MSVC. */
#ifdef AMA_HAVE_AVX2_IMPL
#if !defined(_MSC_VER)
        if (ama_has_aes_ni() && ama_has_pclmulqdq() && ama_cpuid_has_vaes_aesgcm()) {
            dispatch_table.aes_gcm_encrypt = ama_aes256_gcm_encrypt_vaes_avx2;
            dispatch_table.aes_gcm_decrypt = ama_aes256_gcm_decrypt_vaes_avx2;
            *resolved_label_out = "aes-gcm-vaes";
            return AMA_DISPATCH_ONLY_HONORED;
        }
#endif
#endif
        /* Known name, kernel not in this build or not on this host. */
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
#endif

#ifdef AMA_HAVE_NEON_IMPL
    if (strcmp(slot, "aes-gcm-neon") == 0) {
#ifdef AMA_HAVE_NEON_CRYPTO_EXT_IMPL
        if (saved.aes_gcm_encrypt == ama_aes256_gcm_encrypt_neon) {
            dispatch_table.aes_gcm_encrypt = saved.aes_gcm_encrypt;
            dispatch_table.aes_gcm_decrypt = saved.aes_gcm_decrypt;
            *resolved_label_out = "aes-gcm-neon";
            return AMA_DISPATCH_ONLY_HONORED;
        }
#endif
        /* Without the Crypto Extensions this build has no NEON AES kernel to
         * pin, which is UNSUPPORTED in exactly the sense this return means:
         * the name is real, this build did not compile it. */
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "chacha20-neon") == 0) {
        /* Not `saved ==`: AMA_DISPATCH_NO_CHACHA_AVX2 leaves this slot NULL
         * on AArch64 too, and a pin exists to override the default. */
        if (ama_has_arm_neon()) {
            dispatch_table.chacha20_block_x8 = ama_chacha20_block_x8_neon;
            *resolved_label_out = "chacha20-neon";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "sha3-neon") == 0) {
        if (saved.keccak_f1600 == ama_keccak_f1600_neon) {
            dispatch_table.keccak_f1600 = saved.keccak_f1600;
            *resolved_label_out = "sha3-neon";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        /* A HIGHER tier already owns the slot.
         *
         * Every other branch here resolves against `saved` — the wiring as it
         * stood before this function cleared the table — which is right when
         * the question is "did this build+host wire that kernel".  For
         * sha3-neon it asks the wrong question: on any build with
         * AMA_HAVE_SVE2_IMPL running on an SVE2 host, `keccak_f1600` has
         * already been overwritten with the SVE2 kernel, so the comparison
         * above can never match and the slot answered UNSUPPORTED — with a
         * diagnostic saying the CPU lacks the feature or the build did not
         * compile the kernel, both of which are false.  AdvSIMD is mandatory
         * on AArch64 and `ama_keccak_f1600_neon` is compiled whenever this
         * branch is.  The SVE2 configuration is precisely where pinning the
         * NEON kernel is most useful, since it is the only way to A/B the two
         * tiers on one host — and `tests/c/test_dispatch_only_env.c`'s
         * sha3-neon case skipped on exactly that build.
         *
         * There is no second slot to pin alongside it.  This paragraph used
         * to say "`sha3_256` is deliberately left NULL: no NEON sha3_256
         * wrapper exists (only the SVE2 block ever sets that slot)", and both
         * halves were false — this file wired `dispatch_table.sha3_256 =
         * ama_sha3_256_neon` below, and the wrapper was defined in
         * src/c/neon/ama_sha3_neon.c — so the pin was labelled identically
         * for two different configurations depending on the host.  The slot
         * itself is gone; see the removal note above ama_dispatch_init. */
        if (ama_has_arm_neon()) {
            dispatch_table.keccak_f1600 = ama_keccak_f1600_neon;
            *resolved_label_out = "sha3-neon";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    /* The ML-KEM NTT, ML-DSA NTT and Argon2-G NEON kernels.
     *
     * These three ship in every AArch64 build and every arm64 wheel, and until
     * these branches existed they could not be pinned — so the nightly dudect
     * SIMD sweep could not measure them even in principle, and
     * CONSTANT_TIME_VERIFICATION.md carried them as an open coverage gap.  The
     * gap was a missing dispatch name, not a hardware limit: the hosted
     * `ubuntu-24.04-arm` runners execute NEON natively and already run the
     * three NEON slots above.
     *
     * Each resolves the way `sha3-neon` does rather than with a `saved ==`
     * test, and the difference is not cosmetic.  A `saved.<slot> ==
     * <kernel>` test asks "did this build+host wire that kernel by default"
     * — which is the right question only where a FEATURE PROBE cannot
     * answer it (none of the current slots; the AVX2 NTT branches above
     * used it and were converted to `ama_has_avx2()` for exactly the
     * demotion/opt-out reason below, as were `sha3-avx512x4` and the SVE2
     * slots, which the auto-tune CAN demote, and `chacha20-neon`, which an
     * env opt-out clears; the remaining `saved ==` users are `aes-gcm-neon`,
     * which nothing demotes, and `x25519-avx2`, which is opt-in by design).
     * For
     * these three it is the wrong question, in two reachable
     * configurations:
     *
     *   - On an SVE2 build running on SVE2 silicon, `kyber_ntt` and
     *     `dilithium_ntt` have already been overwritten with the SVE2 kernels
     *     by the time apply_dispatch_only() runs, so a `saved ==` test can
     *     never match and the slot would answer UNSUPPORTED — with a
     *     diagnostic blaming the CPU or the build, both false.  That is
     *     exactly the defect recorded above this line for `sha3-neon`, and
     *     the SVE2 configuration is where pinning the NEON tier is *most*
     *     useful, since it is the only way to A/B the two tiers on one host.
     *   - `argon2_g` is left NULL when `AMA_DISPATCH_NO_ARGON2_AVX2=1` is set,
     *     and any of the three may be demoted by the auto-tune microbench on
     *     a noisy host.  A pin exists precisely to override the default
     *     selection, so neither is a reason to refuse it.
     *
     * AdvSIMD is architecturally mandatory on AArch64 (`ama_has_arm_neon()`
     * always returns 1 there) and these kernels are compiled whenever this
     * branch is, so the check is the honest one: the kernel exists, wire it.
     * The companion slots pinned alongside each NTT mirror the set the default
     * NEON wiring assigns together, so a pinned table is a subset of a real
     * one rather than a mixture no dispatch path produces. */
    if (strcmp(slot, "kyber-ntt-neon") == 0) {
        if (ama_has_arm_neon()) {
            dispatch_wire_kyber_neon();
            *resolved_label_out = "kyber-ntt-neon";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "dilithium-ntt-neon") == 0) {
        if (ama_has_arm_neon()) {
            dispatch_wire_dilithium_neon();
            *resolved_label_out = "dilithium-ntt-neon";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "argon2-g-neon") == 0) {
        if (ama_has_arm_neon()) {
            dispatch_table.argon2_g = ama_argon2_g_neon;
            *resolved_label_out = "argon2-g-neon";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
#endif

#ifdef AMA_HAVE_SVE2_IMPL
    /* All three SVE2 pins resolve on the probed tier and wire the kernels
     * the default SVE2 block wires together, for the same reason as
     * sha3-avx512x4 above: the auto-tune can revert keccak_f1600 (with the
     * kyber_poly_* helpers in lockstep), kyber_ntt and dilithium_ntt before
     * this function runs, and a `saved ==` test then refused a pin whose
     * whole purpose is to override that selection. */
    if (strcmp(slot, "kyber-sve2") == 0) {
        if (dispatch_info.kyber >= AMA_IMPL_SVE2) {
            dispatch_table.kyber_ntt         = ama_kyber_ntt_sve2;
            dispatch_table.kyber_invntt      = ama_kyber_invntt_sve2;
            /* kyber_pointwise stays NULL under this pin: there is no
             * SVE2 basemul kernel, and a pin leaves every slot it does
             * not name on the generic path.  (The default wiring keeps
             * the NEON kernel there; "kyber-ntt-neon" is the pin that
             * runs it.) */
            dispatch_table.kyber_poly_add    = ama_kyber_poly_add_sve2;
            dispatch_table.kyber_poly_sub    = ama_kyber_poly_sub_sve2;
            dispatch_table.kyber_poly_reduce = ama_kyber_poly_reduce_sve2;
            *resolved_label_out = "kyber-sve2";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    if (strcmp(slot, "sha3-sve2") == 0) {
        if (dispatch_info.sha3 >= AMA_IMPL_SVE2) {
            dispatch_table.keccak_f1600 = ama_keccak_f1600_sve2;
            *resolved_label_out = "sha3-sve2";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
    /* The SVE2 ML-DSA NTT was wired by the default SVE2 block below but had
     * no pin name, so neither the dudect sweep nor the KAT sweep could
     * isolate it. */
    if (strcmp(slot, "dilithium-ntt-sve2") == 0) {
        if (dispatch_info.dilithium >= AMA_IMPL_SVE2) {
            dispatch_table.dilithium_ntt       = ama_dilithium_ntt_sve2;
            dispatch_table.dilithium_invntt    = ama_dilithium_invntt_sve2;
            dispatch_table.dilithium_pointwise = ama_dilithium_poly_pointwise_sve2;
            *resolved_label_out = "dilithium-ntt-sve2";
            return AMA_DISPATCH_ONLY_HONORED;
        }
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }
#endif

    /* Suppress unused-variable warnings on builds where every branch
     * above is compiled out (e.g., -DAMA_ENABLE_AVX2=OFF on x86-64,
     * or non-ARM hosts where AMA_HAVE_NEON_IMPL / AMA_HAVE_SVE2_IMPL
     * are undefined).  `saved` is read by every conditional branch,
     * so its address is observably used at the language level — but
     * if all branches are #ifdef'd out, the compiler can't see that.
     *
     * `resolved_label_out` is in exactly the same position — every one of the
     * twelve HONORED returns writes through it, and all twelve live inside
     * those #ifdefs — and it was left out, so the configuration this line
     * exists to keep clean still warned: `unused parameter
     * 'resolved_label_out' [-Wunused-parameter]`, on the build
     * tools/constant_time/Makefile performs for the dudect harnesses. */
    (void)saved;
    (void)resolved_label_out;

    /* Reached only when no #ifdef'd branch above claimed the name.  A
     * name that IS in the inventory therefore belongs to a kernel this
     * build did not compile — an AArch64 slot on an x86-64 build, say —
     * which is the UNSUPPORTED case, not the unknown-name case.  See the
     * note on AMA_DISPATCH_ONLY_SLOTS above. */
    if (dispatch_only_slot_is_known(slot)) {
        return AMA_DISPATCH_ONLY_UNSUPPORTED;
    }

    /* Slot name doesn't match any of our recognised entries (the slot
     * inventory that include/ama_dispatch.h documents).  No stderr here — the caller's diagnostic in
     * dispatch_init_internal() carries the inventory list for the
     * unrecognised case (single line of stderr, no duplication). */
    return AMA_DISPATCH_ONLY_UNRECOGNISED;
}

/* ============================================================================
 * Auto-tune verdict struct, bench helpers, and cross-process cache
 * (Phase 3 of dispatch_init_internal — see the long comment below
 * the kernel-wiring block for the design rationale).
 *
 * Verdict layout: one `<slot>_regressed` flag per benched slot plus
 * the raw best-of-N nanosecond readings (for verbose diagnostics and
 * cache-file round-trip).  Cache hit applies the flags; cache miss
 * populates them from the benches.
 * ============================================================================ */
typedef struct {
    int     keccak_regressed;
    /* The single-state keccak revert can land on an INTERMEDIATE tier rather
     * than on the scalar baseline: on a host that compiled and selected SVE2,
     * `pre_sve2_keccak` is the NEON kernel, and reverting to it installs a
     * kernel this phase never measured.  Phase 3's stated contract is that
     * each slot is "benched independently against its scalar reference and
     * reverted alone on a >10 % regression"; installing an unbenched kernel
     * as the REMEDY does not meet it, and the configuration where it happens
     * (SVE2 present) is exactly the one no CI job used to build.  This flag
     * carries the second verdict: did the fallback tier ALSO regress against
     * the scalar baseline?  On a NEON-only host there is no intermediate tier
     * and it is never measured (the ns fields stay at the -1 "not measured"
     * sentinel this struct uses everywhere).  Since 2026-12-05 the NEON
     * kernel is no default at all, so `pre_sve2_keccak` is the scalar
     * baseline on every build and this verdict is measured on none; it is
     * reached through the testing hooks only. */
    int     keccak_fallback_regressed;
    int     keccak_x4_regressed;
    int     kyber_ntt_regressed;
    int     kyber_invntt_regressed;
    int     dilithium_ntt_regressed;
    int     dilithium_invntt_regressed;
    int64_t keccak_simd_ns,        keccak_generic_ns;
    int64_t keccak_fallback_ns,    keccak_fallback_generic_ns;
    int64_t keccak_x4_simd_ns,     keccak_x4_generic_ns;
    int64_t kyber_ntt_simd_ns,     kyber_ntt_generic_ns;
    int64_t kyber_invntt_simd_ns,  kyber_invntt_generic_ns;
    int64_t dilithium_ntt_simd_ns, dilithium_ntt_generic_ns;
    int64_t dilithium_invntt_simd_ns, dilithium_invntt_generic_ns;
} dispatch_autotune_verdicts_t;

#if !defined(_WIN32) /* the auto-tune is the only caller, and is not built on Windows */
/* 10 % hysteresis band — same threshold as the original keccak
 * auto-tune.  Within-band results keep the SIMD pointer (SIMD has
 * lower peak latency even when averages overlap on noisy hosts);
 * outside-band results revert to scalar.  Negative inputs (bench
 * never ran) yield "not regressed" so the surrounding code can leave
 * the dispatched pointer alone. */
static int bench_slot_regressed(int64_t simd_best_ns, int64_t generic_best_ns) {
    if (simd_best_ns < 0 || generic_best_ns < 0) return 0;
    return simd_best_ns > (generic_best_ns + generic_best_ns / 10);
}

/* A demotion must REPRODUCE before it is applied.
 *
 * Every bench above measures the scalar loop first and the SIMD loop second
 * in each trial, and takes the best of five.  Best-of-N is robust against a
 * single preemption, but not against sustained contention: measured on this
 * host with a concurrent CPU-bound load, 7 of 12 process starts demoted an
 * NTT slot that 12 of 12 idle starts kept -- and with AMA_DISPATCH_CACHE_FILE
 * set, the first such start writes that load-time verdict for every later
 * process to replay.  A wrong "kept" costs nothing (the slot is measured
 * again next start); a wrong "demoted" costs 30-40 % on every NTT for the
 * life of the process, silently.
 *
 * So the asymmetric outcome gets an asymmetric burden of proof: a slot whose
 * first round reads "regressed" is benched a second time with the two loops
 * in the OPPOSITE order, and is demoted only if the second round agrees.
 * Independent rounds halve a transient's chance of sticking; the swapped
 * order removes any systematic disadvantage of running second (turbo
 * ramp, the other tenant's timeslice).  A slot that really is slower reads
 * slower in both orders and is still demoted; the extra cost is paid only on
 * the path that was about to demote. */
static int bench_confirms_regression(int64_t simd_first_ns, int64_t generic_first_ns,
                                     int64_t simd_second_ns, int64_t generic_second_ns) {
    return bench_slot_regressed(simd_first_ns, generic_first_ns)
        && bench_slot_regressed(simd_second_ns, generic_second_ns);
}

/* The verdict record with nothing measured: every regression flag 0 ("SIMD
 * kept") and every timing -1, this file's "not measured" sentinel (see the
 * comment where dispatch_init_internal() calls this).  One statement of that
 * state, used both by the initialiser and by the cache loader, because the
 * loader used to start from a bare memset instead: a cache file lacking a
 * timing line — hand-edited, truncated, or written by a build that did not
 * know the key — then read that timing as 0 ns, a "measurement", and for
 * keccak_fallback_ns the value is load-bearing (`>= 0` is part of the test
 * that installs the intermediate Keccak tier after a top-tier regression). */
static void dispatch_verdicts_reset(dispatch_autotune_verdicts_t *v) {
    memset(v, 0, sizeof(*v));  // PUBLIC-DATA: v — verdict record: regression flags and bench timings, no secret material
    v->keccak_simd_ns = v->keccak_generic_ns = -1;
    v->keccak_fallback_ns = v->keccak_fallback_generic_ns = -1;
    v->keccak_x4_simd_ns = v->keccak_x4_generic_ns = -1;
    v->kyber_ntt_simd_ns = v->kyber_ntt_generic_ns = -1;
    v->kyber_invntt_simd_ns = v->kyber_invntt_generic_ns = -1;
    v->dilithium_ntt_simd_ns = v->dilithium_ntt_generic_ns = -1;
    v->dilithium_invntt_simd_ns = v->dilithium_invntt_generic_ns = -1;
}

static int64_t timespec_delta_ns(struct timespec a, struct timespec b) {
    return (int64_t)(b.tv_sec - a.tv_sec) * INT64_C(1000000000)
         + (int64_t)(b.tv_nsec - a.tv_nsec);
}

/* Per-signature bench helpers.  Avoid the function-pointer-cast UB
 * (C11 §6.3.2.3 / §6.5.2.2 — calling a function through a pointer of
 * the wrong type is UB even when the ABIs match) by typing each
 * helper to the kernel signature it benches. */
static void dispatch_bench_keccak_single(ama_keccak_f1600_fn generic_fn,
                                          ama_keccak_f1600_fn simd_fn,
                                          uint64_t state[25],
                                          int warmup, int trials, int iters,
                                          int64_t *generic_best,
                                          int64_t *simd_best) {
    for (int w = 0; w < warmup; w++) generic_fn(state);
    for (int w = 0; w < warmup; w++) simd_fn(state);

    *generic_best = -1;
    *simd_best    = -1;
    for (int trial = 0; trial < trials; trial++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < iters; i++) generic_fn(state);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t g = timespec_delta_ns(t0, t1);
        if (*generic_best < 0 || g < *generic_best) *generic_best = g;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < iters; i++) simd_fn(state);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t s = timespec_delta_ns(t0, t1);
        if (*simd_best < 0 || s < *simd_best) *simd_best = s;
    }
}

/* x4 bench helper.  The "generic 4-way" reference here is INLINED as
 * four sequential calls to the host's already-wired single-state
 * keccak kernel rather than the public `ama_keccak_f1600_x4_generic`
 * symbol.  The public symbol calls `ama_get_dispatch_table()` to
 * resolve `keccak_f1600`, which would deadlock the pthread_once
 * currently running this dispatch_init_internal — re-entering a
 * once-init under the same thread is implementation-defined on
 * POSIX and is undefined behaviour on Windows InitOnceExecuteOnce.
 * Inlining the 4× scalar fold here uses the kernel pointer the
 * dispatcher has already wired and stays inside the active once
 * call, removing the re-entrancy hazard while preserving the
 * apples-to-apples comparison (the public symbol does the same 4×
 * fold via the same kernel pointer once init completes). */
static void dispatch_bench_keccak_x4(ama_keccak_f1600_x4_fn simd_x4_fn,
                                      ama_keccak_f1600_fn single_state_fn,
                                      uint64_t states[4][25],
                                      int warmup, int trials, int iters,
                                      int64_t *generic_best,
                                      int64_t *simd_best) {
    for (int w = 0; w < warmup; w++) {
        single_state_fn(states[0]);
        single_state_fn(states[1]);
        single_state_fn(states[2]);
        single_state_fn(states[3]);
    }
    for (int w = 0; w < warmup; w++) simd_x4_fn(states);

    *generic_best = -1;
    *simd_best    = -1;
    for (int trial = 0; trial < trials; trial++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < iters; i++) {
            single_state_fn(states[0]);
            single_state_fn(states[1]);
            single_state_fn(states[2]);
            single_state_fn(states[3]);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t g = timespec_delta_ns(t0, t1);
        if (*generic_best < 0 || g < *generic_best) *generic_best = g;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < iters; i++) simd_x4_fn(states);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t s = timespec_delta_ns(t0, t1);
        if (*simd_best < 0 || s < *simd_best) *simd_best = s;
    }
}

/* The single-state Keccak kernel the slot-1 revert installs under verdict
 * `v`, given the kernel slot 1 benched (`top`, the SIMD pointer wired before
 * the verdict) and the tier below it (`fallback`, `pre_sve2_keccak` in
 * dispatch_init_internal): the fallback tier when it is a distinct kernel
 * that was measured and did not itself regress, otherwise the scalar
 * baseline — the BMI1/BMI2 build where the CPU has it, the portable kernel
 * elsewhere.  It is the ONE place that decision is made: the revert applies
 * it, and slot 2 benches against it, so the two cannot disagree again.  They
 * did: slot 2 used to take `ama_keccak_f1600_generic` as its baseline
 * whenever slot 1 regressed, while the revert installed
 * keccak_scalar_baseline or the NEON tier, so the x4 kernel was compared
 * against a fallback the process would never run. */
static ama_keccak_f1600_fn keccak_single_revert_target(const dispatch_autotune_verdicts_t *v,
                                                       ama_keccak_f1600_fn top,
                                                       ama_keccak_f1600_fn fallback) {
    if (fallback != top && fallback != keccak_scalar_baseline
        && !v->keccak_fallback_regressed && v->keccak_fallback_ns >= 0) {
        return fallback;
    }
    return keccak_scalar_baseline;
}

/* Slot 2: bench the 4-way kernel `x4` against what the process would run
 * without it.  `ama_keccak_f1600_x4_generic` is NOT "4 x
 * ama_keccak_f1600_generic by definition" (an earlier revision of the comment
 * at the call site said so): per its own definition in ama_sha3.c and the
 * extern note at the top of this file, it calls the WIRED single-state
 * pointer four times.  So the baseline is four calls to the single-state
 * kernel that will be wired once slot 1's verdict is applied: `top` if slot 1
 * held, keccak_single_revert_target() if it regressed.  Benching against the
 * live SIMD pointer when slot 1 regressed would inflate the baseline and could
 * mask an x4 regression (Copilot review #326 r3276471155); benching against
 * the portable kernel when the real fallback is faster (the BMI build, the
 * NEON tier) would understate the fallback and could keep an x4 kernel that
 * is slower than it.  Fewer iterations than slot 1 because each call permutes 4x the
 * state.  Writes the slot-2 fields of `v`. */
static void dispatch_autotune_keccak_x4(dispatch_autotune_verdicts_t *v,
                                        ama_keccak_f1600_x4_fn x4,
                                        ama_keccak_f1600_fn top,
                                        ama_keccak_f1600_fn fallback) {
    uint64_t states[4][25];
    const ama_keccak_f1600_fn x4_fallback_single =
        v->keccak_regressed ? keccak_single_revert_target(v, top, fallback) : top;
    int64_t generic_best = -1, simd_best = -1;

    memset(states, 0x42, sizeof(states));  // PUBLIC-DATA: states — bench scratch (PUBLIC)
    dispatch_bench_keccak_x4(x4, x4_fallback_single, states,
                             /*warmup=*/100, /*trials=*/5, /*iters=*/500,
                             &generic_best, &simd_best);
    v->keccak_x4_regressed = bench_slot_regressed(simd_best, generic_best);
    if (v->keccak_x4_regressed) {
        /* Confirmation round.  The x4 bench compares a 4-way kernel
         * against four single-state calls, so the loop order cannot
         * be swapped; an independent second round still has to
         * agree before the slot is demoted. */
        int64_t simd_second = -1, generic_second = -1;
        memset(states, 0x42, sizeof(states));  // PUBLIC-DATA: states — bench scratch (PUBLIC)
        dispatch_bench_keccak_x4(x4, x4_fallback_single, states,
                                 /*warmup=*/100, /*trials=*/5, /*iters=*/500,
                                 &generic_second, &simd_second);
        v->keccak_x4_regressed = bench_confirms_regression(
            simd_best, generic_best, simd_second, generic_second);
        if (!v->keccak_x4_regressed) {
            simd_best = simd_second;
            generic_best = generic_second;
        }
    }
    v->keccak_x4_simd_ns    = simd_best;
    v->keccak_x4_generic_ns = generic_best;
}

/* Kyber / Dilithium NTT bench helpers.
 *
 * Compiled only under AMA_USE_NATIVE_PQC, because that is the only
 * configuration with call sites: the two callers below sit inside
 * `#ifdef AMA_USE_NATIVE_PQC` blocks.  Without the guard the PQC-off build
 * carried two ~50-line static functions that nothing referenced —
 * -Wunused-function reported it and nothing acted on the report, because the
 * job named "Strict Compiler Warnings (Werror)" did not pass -Werror.
 *
 * The NTT kernels are in-place — repeated application to the same
 * buffer would accumulate coefficient magnitude past int16/int32 range,
 * which is undefined behaviour and would silently bias the regression
 * verdict (Copilot review #325).  Each timed call therefore restores
 * the input from a const seed buffer via memcpy before invocation.
 *
 * The memcpy is on the SAME memory range each iteration (well inside
 * L1) and identical between the SIMD and generic loops, so the per-
 * iteration overhead is symmetric and cannot bias the comparison —
 * `simd_best - generic_best` cancels the memcpy term.  Net effect: a
 * fixed additive ns offset on every measurement that doesn't move the
 * regression decision (which is a >10 % ratio threshold). */
#ifdef AMA_USE_NATIVE_PQC
static void dispatch_bench_kyber_ntt(ama_kyber_ntt_fn generic_fn,
                                      ama_kyber_ntt_fn simd_fn,
                                      const int16_t poly_seed[256],
                                      int16_t poly_scratch[256],
                                      const int16_t zetas_bench[128],
                                      int64_t *generic_best,
                                      int64_t *simd_best) {
    /* Smaller workload than keccak — Kyber NTT is ~30× faster per
     * call (8 layers × 128 butterflies, all in L1), so we crank ITERS
     * up to keep the total runtime above the clock_gettime resolution
     * floor (~50 ns on modern Linux). */
    const int WARMUP = 100;
    const int TRIALS = 5;
    const int ITERS  = 2000;

    for (int w = 0; w < WARMUP; w++) {
        memcpy(poly_scratch, poly_seed, 256 * sizeof(int16_t));
        generic_fn(poly_scratch, zetas_bench);
    }
    for (int w = 0; w < WARMUP; w++) {
        memcpy(poly_scratch, poly_seed, 256 * sizeof(int16_t));
        simd_fn(poly_scratch, zetas_bench);
    }

    *generic_best = -1;
    *simd_best    = -1;
    for (int trial = 0; trial < TRIALS; trial++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < ITERS; i++) {
            memcpy(poly_scratch, poly_seed, 256 * sizeof(int16_t));
            generic_fn(poly_scratch, zetas_bench);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t g = timespec_delta_ns(t0, t1);
        if (*generic_best < 0 || g < *generic_best) *generic_best = g;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < ITERS; i++) {
            memcpy(poly_scratch, poly_seed, 256 * sizeof(int16_t));
            simd_fn(poly_scratch, zetas_bench);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t s = timespec_delta_ns(t0, t1);
        if (*simd_best < 0 || s < *simd_best) *simd_best = s;
    }
}

static void dispatch_bench_dilithium_ntt(ama_dilithium_ntt_fn generic_fn,
                                          ama_dilithium_ntt_fn simd_fn,
                                          const int32_t poly_seed[256],
                                          int32_t poly_scratch[256],
                                          const int32_t zetas_bench[256],
                                          int64_t *generic_best,
                                          int64_t *simd_best) {
    const int WARMUP = 100;
    const int TRIALS = 5;
    const int ITERS  = 2000;

    for (int w = 0; w < WARMUP; w++) {
        memcpy(poly_scratch, poly_seed, 256 * sizeof(int32_t));
        generic_fn(poly_scratch, zetas_bench);
    }
    for (int w = 0; w < WARMUP; w++) {
        memcpy(poly_scratch, poly_seed, 256 * sizeof(int32_t));
        simd_fn(poly_scratch, zetas_bench);
    }

    *generic_best = -1;
    *simd_best    = -1;
    for (int trial = 0; trial < TRIALS; trial++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < ITERS; i++) {
            memcpy(poly_scratch, poly_seed, 256 * sizeof(int32_t));
            generic_fn(poly_scratch, zetas_bench);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t g = timespec_delta_ns(t0, t1);
        if (*generic_best < 0 || g < *generic_best) *generic_best = g;

        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < ITERS; i++) {
            memcpy(poly_scratch, poly_seed, 256 * sizeof(int32_t));
            simd_fn(poly_scratch, zetas_bench);
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t s = timespec_delta_ns(t0, t1);
        if (*simd_best < 0 || s < *simd_best) *simd_best = s;
    }
}
#endif /* AMA_USE_NATIVE_PQC — NTT bench helpers */

/* ===== Cross-process auto-tune cache =====================================
 *
 * Opt-in via `AMA_DISPATCH_CACHE_FILE=<path>`.  When set:
 *   - Load:  if <path> exists and the cached `fingerprint=` line matches
 *            the current host's fingerprint, populate the verdict
 *            struct from the file and skip the microbench entirely.
 *   - Save:  after a successful microbench, write the verdict struct
 *            to <path> using a tmp-file + rename for atomicity.
 *
 * Security model — the env var is honoured ONLY for non-tainted
 * processes (see dispatch_env_is_safe).  When a setuid / setgid
 * binary launches with `AMA_DISPATCH_CACHE_FILE` set, the env var is
 * ignored entirely (no read, no write) so a lower-privileged caller
 * cannot point a privileged process at an attacker-controlled path.
 * The cache file is created with mode 0600 (user-only read/write) via
 * `open(O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC, 0600)` + `fdopen` to close
 * the default-umask 0666 risk that `fopen("we")` would otherwise leave
 * on a host with `umask 0`.
 *
 * The fingerprint is a deterministic string built from arch_name +
 * per-slot impl level (so a dispatch-wiring change invalidates the
 * cache even when the underlying CPU features are unchanged) + the
 * runtime CPU feature probes already exposed by ama_cpuid.h.  Any
 * change to the host CPU's detected features (kernel upgrade,
 * microcode change, hypervisor masking) or to the per-slot wiring
 * (library upgrade) invalidates the cache automatically — no manual
 * flush.
 *
 * Format (text, one key=value per line, leading `#` are comments):
 *
 *     # AMA Cryptography dispatch auto-tune cache v3
 *     fingerprint=<deterministic-string>
 *     keccak_regressed=<0|1>
 *     keccak_fallback_regressed=<0|1>
 *     keccak_x4_regressed=<0|1>
 *     kyber_ntt_regressed=<0|1>
 *     kyber_invntt_regressed=<0|1>
 *     dilithium_ntt_regressed=<0|1>
 *     dilithium_invntt_regressed=<0|1>
 *     keccak_simd_ns=<int64>
 *     keccak_generic_ns=<int64>
 *     ...
 *
 * The verdict timings are written for diagnostic value AND parsed on
 * load so a verbose cache-hit log shows the cached `simd / generic`
 * ns readings instead of zeros.  Only the per-slot `regressed` flags
 * drive kernel revert decisions either way.  Unknown lines are skipped
 * so old binaries reading a newer cache file degrade gracefully.
 *
 * The fingerprint check is a strict string equality — if any feature
 * differs between the cached header and the current host, the cache
 * is treated as a miss and the bench runs.  This is the conservative
 * choice: a false-positive cache hit could install a regressed kernel
 * pointer that the bench would have caught.
 */

/* Returns 1 iff the current process is "safe" to honour the
 * AMA_DISPATCH_CACHE_FILE env var.  A setuid / setgid process must
 * NOT trust environment-controlled paths — opening or writing an
 * attacker-controlled file under elevated privileges is the canonical
 * setuid env-var escalation primitive.
 *
 * - issetugid()        — BSD / Apple / musl, returns 1 if the process
 *                        was started setuid/setgid OR if the auxiliary
 *                        vector indicates a tainted exec.  Strictly
 *                        the right gate where available.
 * - getauxval(AT_SECURE) — glibc fallback that mirrors the same
 *                        secure-exec bit the dynamic linker uses to
 *                        scrub LD_LIBRARY_PATH; 1 iff the kernel
 *                        marked the exec as secure.
 * - getuid()/geteuid() comparison — last-resort fallback for libcs
 *                        that expose neither of the above.  Same
 *                        check for the gid pair.
 *
 * On platforms exposing none of these the gate degrades open.  Windows is
 * not one of those platforms, it is no platform at all here: this whole
 * function sits inside the `#if !defined(_WIN32)` region opened above and
 * closed by the `#else` stub near the end of the file, so it does not exist
 * in a Windows build.  It used to open with `#if defined(_WIN32) return 1;`,
 * which no configuration could ever select, and the paragraph above said
 * "MSVC builds" while that guard said Windows.  Both are gone; the arms
 * below are the only ones that were ever reachable. */
static int dispatch_env_is_safe(void) {
    /* Prefer issetugid() where available (BSDs / Apple / musl). */
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
    defined(__NetBSD__) || defined(__DragonFly__)
    if (issetugid()) return 0;
    return 1;
#elif defined(AT_SECURE)
    /* glibc / Bionic / recent musl. */
    if (getauxval(AT_SECURE) != 0) return 0;
    return 1;
#else
    /* Last-resort fallback. */
    if (getuid()  != geteuid()) return 0;
    if (getgid()  != getegid()) return 0;
    return 1;
#endif
}

/* Validate an opt-in AMA_DISPATCH_CACHE_FILE path string.  Returns 0
 * and populates `dir_out` + `base_out` on success, non-zero on rejection.
 * The raw environment string never reaches a file-access syscall:
 * call sites open the already-canonicalized parent directory first and
 * then use openat() / fdopen() by basename.
 *
 * Layered sanitization:
 *   1. non-empty + bounded byte length (<= 4000)
 *   2. ASCII-control rejection (prevents verbose-log injection)
 *   3. basename-only `..` / `.` rejection and no slash inside basename
 *   4. realpath() canonicalization of the parent directory
 *
 * The parent-directory descriptor is the authority boundary: once the
 * directory has been opened, the only attacker-controlled component left
 * is a single filename segment passed to *at() APIs relative to that fd.
 */
static int dispatch_cache_path_split(const char *path,
                                     char *dir_out, size_t dir_outlen,
                                     char *base_out, size_t base_outlen) {
    if (!path || !dir_out || !base_out || dir_outlen == 0 || base_outlen == 0) {
        return -1;
    }

    size_t len = 0;
    while (len < 4001 && path[len] != '\0') {
        unsigned char c = (unsigned char)path[len];
        if (c < 0x20 || c == 0x7F) return -1;
        len++;
    }
    if (len == 0 || len > 4000) return -1;

    const char *last_slash = strrchr(path, '/');
    const char *basename = last_slash ? last_slash + 1 : path;
    if (basename[0] == '\0') return -1;
    if (strcmp(basename, ".") == 0 || strcmp(basename, "..") == 0) return -1;
    if (strchr(basename, '/') != NULL) return -1;
    if (strlen(basename) >= base_outlen) return -1;

    char dir[AMA_DISPATCH_PATH_MAX];
    if (!last_slash) {
        dir[0] = '.';
        dir[1] = '\0';
    } else {
        size_t dlen = (size_t)(last_slash - path);
        if (dlen == 0) {
            dir[0] = '/';
            dir[1] = '\0';
        } else {
            if (dlen >= sizeof(dir)) return -1;
            memcpy(dir, path, dlen);
            dir[dlen] = '\0';
        }
    }

    char resolved[AMA_DISPATCH_PATH_MAX];
    if (realpath(dir, resolved) == NULL) return -1;
    size_t rlen = strlen(resolved);
    if (rlen == 0 || rlen >= dir_outlen) return -1;

    memcpy(dir_out, resolved, rlen + 1);
    memcpy(base_out, basename, strlen(basename) + 1);
    return 0;
}

/* Museum-platform shim, the ama_platform_rand.c pattern: without it, the
 * unconditional O_CLOEXEC references below fail COMPILATION on a platform
 * that lacks the flag, so the `#if` fcntl fallbacks that followed each
 * open() were compile-error-masked — never buildable on the one platform
 * class they were written for.  The shim makes such a platform build with
 * flag 0, and AMA_DISPATCH_NEED_FD_CLOEXEC_FALLBACK marks it so the
 * fcntl(FD_CLOEXEC) arm actually compiles there. */
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#define AMA_DISPATCH_NEED_FD_CLOEXEC_FALLBACK 1
#endif

static int dispatch_cache_open_dir(const char *dirpath) {
    int dfd = open(dirpath, O_RDONLY | O_CLOEXEC);
    if (dfd < 0) return -1;
#if defined(AMA_DISPATCH_NEED_FD_CLOEXEC_FALLBACK)
    int flags = fcntl(dfd, F_GETFD, 0);
    if (flags >= 0) (void)fcntl(dfd, F_SETFD, flags | FD_CLOEXEC);
#endif
    struct stat st;
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(dfd);
        return -1;
    }
    return dfd;
}

static void dispatch_cache_fingerprint(char *out, size_t outlen) {
    int avx2 = 0, avx512f = 0, avx512kc = 0, aesni = 0, pclmul = 0;
    int vaes = 0, arm_aes = 0, arm_pmull = 0, kbmi = 0;
#if defined(__x86_64__) || defined(_M_X64)
    avx2     = ama_has_avx2();
    avx512f  = ama_has_avx512f();
    avx512kc = ama_cpuid_has_avx512_keccak();
    aesni    = ama_has_aes_ni();
    pclmul   = ama_has_pclmulqdq();
    /* Part of the key because it selects the scalar Keccak baseline the
     * keccak auto-tune verdict was measured against.  A verdict cached
     * on a host without BMI compared the SIMD kernel to the portable
     * permutation; replaying it on a BMI host would answer the wrong
     * question, and vice versa. */
    kbmi     = ama_cpuid_has_keccak_bmi();
#if !defined(_MSC_VER)
    vaes     = ama_cpuid_has_vaes_aesgcm();
#endif
#elif defined(__aarch64__) || defined(_M_ARM64)
    arm_aes   = ama_has_arm_aes();
    arm_pmull = ama_has_arm_pmull();
#endif
    /* `dispatch_info` already set by the architecture detection block
     * above; this helper runs strictly after that.  Per-slot impl
     * level included so a release that re-wires which tier owns a
     * slot (e.g., promoting a new AVX-512 kernel) automatically
     * invalidates caches written by the previous release — the cache
     * key matches CHANGELOG / include/ama_dispatch.h verbatim. */
    snprintf(out, outlen,
        /* v3 (2026-12-05): the kernels a verdict was measured on changed and
         * no level in the key did.  The NEON ML-KEM and ML-DSA transforms
         * were rewritten, and the single-state NEON Keccak stopped being a
         * default, so a v2 file holds verdicts about kernels this library
         * does not run: a transform it once found slower than scalar code
         * would stay reverted here, where the kernel in its place is six
         * times shorter.  The header promises that a release which changes
         * what owns a slot invalidates the file; the version is how a
         * release that changes the kernel itself keeps that promise.  Every
         * v2 file misses and is re-measured once.
         * tests/c/test_dispatch_cache_file.c plants the previous version's
         * file for the very host it runs on and requires it replaced.
         *
         * v2: the verdict record gained `keccak_fallback_regressed`, which
         * decides whether a regressed top tier falls to the intermediate
         * kernel or to the scalar baseline.  A v1 cache file does not carry
         * it, and an absent key parses as 0 = "did not regress" = "install
         * the intermediate tier" — the exact fail-open the field was added to
         * close.  Bumping the version makes every v1 file miss and re-bench
         * instead of replaying a verdict that is silently incomplete. */
        "v3|%s|sha3=%d|kyber=%d|dilithium=%d|aes_gcm=%d|chacha20=%d|argon2=%d|"
        "x25519=%d|ed25519=%d|sphincs=%d|"
        "avx2=%d|avx512f=%d|avx512kc=%d|aesni=%d|pclmul=%d|vaes=%d|"
        "kbmi=%d|arm_aes=%d|arm_pmull=%d",
        dispatch_info.arch_name ? dispatch_info.arch_name : "unknown",
        (int)dispatch_info.sha3, (int)dispatch_info.kyber,
        (int)dispatch_info.dilithium, (int)dispatch_info.aes_gcm,
        (int)dispatch_info.chacha20poly1305, (int)dispatch_info.argon2,
        (int)dispatch_info.x25519, (int)dispatch_info.ed25519,
        (int)dispatch_info.sphincs,
        avx2, avx512f, avx512kc, aesni, pclmul, vaes,
        kbmi, arm_aes, arm_pmull);
}

/* Strip trailing newline / CR.  No allocation. */
static void rstrip(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) {
        s[--n] = '\0';
    }
}

/* A cache-file timing value: an integer >= -1 (a best-of-N reading in ns, or
 * the -1 "not measured" sentinel), with nothing after it.  Anything else
 * leaves *out as it was — which, from dispatch_verdicts_reset(), is -1 — so a
 * malformed line can never become a 0 ns "measurement".  Same endpoint and
 * errno discipline as the regression flags (CERT ERR34-C). */
static void dispatch_parse_ns(const char *val, int64_t *out) {
    char *endptr = NULL;
    errno = 0;
    long long parsed = strtoll(val, &endptr, 10);
    if (endptr != NULL && endptr != val && *endptr == '\0' && errno == 0
        && parsed >= -1) {
        *out = (int64_t)parsed;
    }
}

static int dispatch_cache_load_at(int dfd, const char *basename,
                                  const char *fingerprint,
                                  dispatch_autotune_verdicts_t *v) {
    /* This runs inside the one-time dispatch initialisation, under the
     * once-lock every thread's first cryptographic call waits on.  The
     * previous open(O_RDONLY) + fdopen/fgets loop had no bound of any kind:
     * a FIFO at the named path blocked in open(2) until a writer appeared,
     * and an endless file (/dev/zero) made fgets() return 511 NULs forever --
     * both measured to hang the process, and a Python `import
     * ama_cryptography` with it, indefinitely.  The path sanitizer cannot
     * see either (both are syntactically ordinary paths), and must not have
     * to: the descriptor is what carries the facts.
     *
     *   O_NONBLOCK  open(2) on a FIFO returns immediately instead of waiting
     *               for a writer; on a regular file it is a no-op.
     *   O_NOFOLLOW  the cache file itself is never a symlink (the writer
     *               creates a regular file and renames it into place).
     *   fstat       only a regular file of a bounded size is parsed.
     *   read(2)     into a fixed buffer with a hard cap -- no stdio, no
     *               unbounded line loop, so the time spent here is bounded
     *               by the buffer size whatever the file does.
     *
     * A refusal costs only the cache: the process re-benches. */
    int fd = openat(dfd, basename, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
#if defined(AMA_DISPATCH_NEED_FD_CLOEXEC_FALLBACK)
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
#endif
    enum { AMA_DISPATCH_CACHE_MAX_BYTES = 8192 };
    {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)
            || st.st_size < 0 || st.st_size > (off_t)AMA_DISPATCH_CACHE_MAX_BYTES) {
            close(fd);
            return -1;
        }
    }
    static char cache_buf[AMA_DISPATCH_CACHE_MAX_BYTES + 1];
    size_t total = 0;
    for (;;) {
        ssize_t n = read(fd, cache_buf + total, AMA_DISPATCH_CACHE_MAX_BYTES - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
        if (total >= AMA_DISPATCH_CACHE_MAX_BYTES) break;  /* cap reached: parse what we have */
    }
    close(fd);
    cache_buf[total] = '\0';

    /* Per-slot regression flags are written as literal "0" or "1";
     * parse via strtol with full endpoint + errno validation rather
     * than atoi() (CERT ERR34-C).  Timing fields round-trip for the
     * verbose log, and one of them is also read by the verdict: the
     * intermediate Keccak tier is installed after a top-tier regression only
     * when keccak_fallback_ns >= 0 (it was measured).  So a timing line that
     * is ABSENT, or does not parse as an integer >= -1, must leave that field
     * at the -1 "not measured" sentinel dispatch_verdicts_reset() seeds —
     * never at 0, which is a reading.  Until 2026-09-24 this started from a
     * bare memset and parsed with strtoll(val, NULL, 10), so both an absent
     * key and a value like "garbage" read as a 0 ns measurement. */
    int fp_matched = 0;
    dispatch_autotune_verdicts_t tmp;
    dispatch_verdicts_reset(&tmp);

    char *cursor = cache_buf;
    while (*cursor != '\0') {
        char *line = cursor;
        char *nl = strchr(cursor, '\n');
        if (nl) {
            *nl = '\0';
            cursor = nl + 1;
        } else {
            cursor = line + strlen(line);
        }
        rstrip(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *key = line;
        const char *val = eq + 1;

        if (strcmp(key, "fingerprint") == 0) {
            fp_matched = (strcmp(val, fingerprint) == 0);
        } else if (strcmp(key, "keccak_regressed") == 0
                   || strcmp(key, "keccak_fallback_regressed") == 0
                   || strcmp(key, "keccak_x4_regressed") == 0
                   || strcmp(key, "kyber_ntt_regressed") == 0
                   || strcmp(key, "kyber_invntt_regressed") == 0
                   || strcmp(key, "dilithium_ntt_regressed") == 0
                   || strcmp(key, "dilithium_invntt_regressed") == 0) {
            char *endptr = NULL;
            errno = 0;
            long parsed = strtol(val, &endptr, 10);
            int flag = 0;
            if (endptr != NULL && endptr != val && *endptr == '\0'
                && errno == 0 && (parsed == 0 || parsed == 1)) {
                flag = (int)parsed;
            }
            if      (strcmp(key, "keccak_regressed")            == 0) tmp.keccak_regressed            = flag;
            else if (strcmp(key, "keccak_fallback_regressed")   == 0) tmp.keccak_fallback_regressed   = flag;
            else if (strcmp(key, "keccak_x4_regressed")         == 0) tmp.keccak_x4_regressed         = flag;
            else if (strcmp(key, "kyber_ntt_regressed")         == 0) tmp.kyber_ntt_regressed         = flag;
            else if (strcmp(key, "kyber_invntt_regressed")      == 0) tmp.kyber_invntt_regressed      = flag;
            else if (strcmp(key, "dilithium_ntt_regressed")     == 0) tmp.dilithium_ntt_regressed     = flag;
            else if (strcmp(key, "dilithium_invntt_regressed")  == 0) tmp.dilithium_invntt_regressed  = flag;
        } else if (strcmp(key, "keccak_simd_ns") == 0) {
            dispatch_parse_ns(val, &tmp.keccak_simd_ns);
        } else if (strcmp(key, "keccak_generic_ns") == 0) {
            dispatch_parse_ns(val, &tmp.keccak_generic_ns);
        } else if (strcmp(key, "keccak_fallback_ns") == 0) {
            dispatch_parse_ns(val, &tmp.keccak_fallback_ns);
        } else if (strcmp(key, "keccak_fallback_generic_ns") == 0) {
            dispatch_parse_ns(val, &tmp.keccak_fallback_generic_ns);
        } else if (strcmp(key, "keccak_x4_simd_ns") == 0) {
            dispatch_parse_ns(val, &tmp.keccak_x4_simd_ns);
        } else if (strcmp(key, "keccak_x4_generic_ns") == 0) {
            dispatch_parse_ns(val, &tmp.keccak_x4_generic_ns);
        } else if (strcmp(key, "kyber_ntt_simd_ns") == 0) {
            dispatch_parse_ns(val, &tmp.kyber_ntt_simd_ns);
        } else if (strcmp(key, "kyber_ntt_generic_ns") == 0) {
            dispatch_parse_ns(val, &tmp.kyber_ntt_generic_ns);
        } else if (strcmp(key, "kyber_invntt_simd_ns") == 0) {
            dispatch_parse_ns(val, &tmp.kyber_invntt_simd_ns);
        } else if (strcmp(key, "kyber_invntt_generic_ns") == 0) {
            dispatch_parse_ns(val, &tmp.kyber_invntt_generic_ns);
        } else if (strcmp(key, "dilithium_ntt_simd_ns") == 0) {
            dispatch_parse_ns(val, &tmp.dilithium_ntt_simd_ns);
        } else if (strcmp(key, "dilithium_ntt_generic_ns") == 0) {
            dispatch_parse_ns(val, &tmp.dilithium_ntt_generic_ns);
        } else if (strcmp(key, "dilithium_invntt_simd_ns") == 0) {
            dispatch_parse_ns(val, &tmp.dilithium_invntt_simd_ns);
        } else if (strcmp(key, "dilithium_invntt_generic_ns") == 0) {
            dispatch_parse_ns(val, &tmp.dilithium_invntt_generic_ns);
        }
    }

    if (!fp_matched) return -2;
    memcpy(v, &tmp, sizeof(*v));
    return 0;
}

/* Returns 0 when the verdict file is in place, -1 when it is not (every
 * refusal above is deliberate and quiet; the caller only decides what the
 * verbose log says, so "cached to" is never printed for a write that did not
 * happen). */
static int dispatch_cache_save_at(int dfd, const char *basename,
                                  const char *fingerprint,
                                  const dispatch_autotune_verdicts_t *v) {
    char tmpbase[256];
    int wrote = snprintf(tmpbase, sizeof(tmpbase), "%s.tmp.%ld",
                         basename, (long)getpid());
    if (wrote < 0 || (size_t)wrote >= sizeof(tmpbase)) {
        if (dispatch_verbose()) {
            fprintf(stderr,
                "[AMA Dispatch] cache write SKIPPED: tmp basename would "
                "exceed %zu bytes\n", sizeof(tmpbase));
        }
        return -1;
    }

    /* The DESTINATION must be absent, or a regular file.
     *
     * renameat() replaces whatever name is already there, and the reader
     * refuses every non-regular object -- so a FIFO, a device or a symlink
     * at the cache name is a guaranteed miss, and each miss lands here.
     * Measured before this check, as root: AMA_DISPATCH_CACHE_FILE=/dev/zero
     * made the process re-bench and then rename its verdict text over the
     * /dev/zero device node, so every later reader of /dev/zero on the host
     * read cache text; a FIFO at the cache name was likewise silently
     * replaced, for any user.  The reader's refusal and the writer's must
     * agree: an object the reader will not load is not one the writer may
     * replace.  Any fstatat() failure other than "no such name" refuses too
     * (fail closed; a refusal only costs the cache).
     *
     * This is a check, not an atomic guarantee -- the name can change
     * between the fstatat() and the renameat() -- but only through a write
     * to this directory, and a party that can write to it can already
     * replace or remove its entries directly; the check stops the process
     * itself from being the tool that does it. */
    {
        struct stat dst;
        const int dst_rc = fstatat(dfd, basename, &dst, AT_SYMLINK_NOFOLLOW);
        if (dst_rc == 0 ? !S_ISREG(dst.st_mode) : errno != ENOENT) {
            if (dispatch_verbose()) {
                fprintf(stderr,
                    "[AMA Dispatch] cache write REFUSED ('%s' is neither "
                    "absent nor a regular file)\n", basename);
            }
            return -1;
        }
    }

    /* O_EXCL|O_NOFOLLOW, and a post-open fstat, not O_TRUNC.
     *
     * The temp name is predictable (`<base>.tmp.<pid>`), and this directory
     * is one the environment named, so an attacker who can write to it can
     * pre-plant a symlink at that name.  O_CREAT|O_TRUNC follows the link:
     * the target is truncated, the verdict text is written into it, and the
     * symlink is then renamed over the cache name.  Measured against this
     * function before the change: a planted `cache.tmp.<pid> -> victim.txt`
     * left victim.txt replaced by the cache text.  With O_EXCL the open fails
     * (EEXIST) on any pre-existing name, symlink or not; O_NOFOLLOW is
     * belt-and-braces for a kernel that does not honour O_EXCL on symlinks;
     * and the fstat proves the descriptor is a fresh regular file of ours
     * before a byte is written.  A refusal here only costs the cache -- the
     * next process re-benches -- so every branch fails quietly closed. */
    int fd = openat(dfd, tmpbase,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    S_IRUSR | S_IWUSR);
    if (fd < 0) {
        if (dispatch_verbose()) {
            fprintf(stderr,
                "[AMA Dispatch] cache write FAILED (openat '%s' errno=%d)\n",
                tmpbase, errno);
        }
        return -1;
    }
    {
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1
            || st.st_uid != geteuid()) {
            if (dispatch_verbose()) {
                fprintf(stderr,
                    "[AMA Dispatch] cache write REFUSED ('%s' is not a fresh "
                    "regular file owned by this process)\n", tmpbase);
            }
            close(fd);
            (void)unlinkat(dfd, tmpbase, 0);
            return -1;
        }
    }
    FILE *fp = fdopen(fd, "w");
    if (!fp) {
        if (dispatch_verbose()) {
            fprintf(stderr,
                "[AMA Dispatch] cache write FAILED (fdopen '%s' errno=%d)\n",
                tmpbase, errno);
        }
        close(fd);
        (void)unlinkat(dfd, tmpbase, 0);
        return -1;
    }
    fprintf(fp, "# AMA Cryptography dispatch auto-tune cache v3\n");
    fprintf(fp, "# Generated automatically; safe to delete (a future "
                "process will re-bench).\n");
    fprintf(fp, "fingerprint=%s\n", fingerprint);
    fprintf(fp, "keccak_regressed=%d\n",            v->keccak_regressed);
    fprintf(fp, "keccak_fallback_regressed=%d\n",   v->keccak_fallback_regressed);
    fprintf(fp, "keccak_x4_regressed=%d\n",         v->keccak_x4_regressed);
    fprintf(fp, "kyber_ntt_regressed=%d\n",         v->kyber_ntt_regressed);
    fprintf(fp, "kyber_invntt_regressed=%d\n",      v->kyber_invntt_regressed);
    fprintf(fp, "dilithium_ntt_regressed=%d\n",     v->dilithium_ntt_regressed);
    fprintf(fp, "dilithium_invntt_regressed=%d\n",  v->dilithium_invntt_regressed);
    fprintf(fp, "keccak_simd_ns=%lld\n",            (long long)v->keccak_simd_ns);
    fprintf(fp, "keccak_generic_ns=%lld\n",         (long long)v->keccak_generic_ns);
    fprintf(fp, "keccak_fallback_ns=%lld\n",        (long long)v->keccak_fallback_ns);
    fprintf(fp, "keccak_fallback_generic_ns=%lld\n", (long long)v->keccak_fallback_generic_ns);
    fprintf(fp, "keccak_x4_simd_ns=%lld\n",         (long long)v->keccak_x4_simd_ns);
    fprintf(fp, "keccak_x4_generic_ns=%lld\n",      (long long)v->keccak_x4_generic_ns);
    fprintf(fp, "kyber_ntt_simd_ns=%lld\n",         (long long)v->kyber_ntt_simd_ns);
    fprintf(fp, "kyber_ntt_generic_ns=%lld\n",      (long long)v->kyber_ntt_generic_ns);
    fprintf(fp, "kyber_invntt_simd_ns=%lld\n",      (long long)v->kyber_invntt_simd_ns);
    fprintf(fp, "kyber_invntt_generic_ns=%lld\n",   (long long)v->kyber_invntt_generic_ns);
    fprintf(fp, "dilithium_ntt_simd_ns=%lld\n",     (long long)v->dilithium_ntt_simd_ns);
    fprintf(fp, "dilithium_ntt_generic_ns=%lld\n",  (long long)v->dilithium_ntt_generic_ns);
    fprintf(fp, "dilithium_invntt_simd_ns=%lld\n",  (long long)v->dilithium_invntt_simd_ns);
    fprintf(fp, "dilithium_invntt_generic_ns=%lld\n", (long long)v->dilithium_invntt_generic_ns);
    if (fclose(fp) != 0) {
        (void)unlinkat(dfd, tmpbase, 0);
        return -1;
    }
    if (renameat(dfd, tmpbase, dfd, basename) != 0) {
        if (dispatch_verbose()) {
            fprintf(stderr,
                "[AMA Dispatch] cache write FAILED (renameat '%s' -> '%s' errno=%d)\n",
                tmpbase, basename, errno);
        }
        (void)unlinkat(dfd, tmpbase, 0);
        return -1;
    }
    return 0;
}
#else  /* _WIN32 — no POSIX *at family, no microbench, no cache. */
/* Nothing on this side calls the cache: its three entry points had stubs
 * here that no Windows build referenced (the callers are inside the
 * `!defined(_WIN32)` region of dispatch_init_internal), each an unused
 * function to MinGW.  Removed 2026-12-05. */
#ifdef AMA_TESTING_MODE
/* dispatch_cache_path_sanitize_for_tests() below is compiled on every target
 * and calls this.  There is no cache file here, so every path is refused.
 * Until 2026-11-10 nothing on this side declared it: the call was an
 * implicit declaration (an error from GCC 14 on), and the test archive
 * linked only where -flto discarded the caller (MinGW gcc 13.2 with
 * AMA_ENABLE_LTO=OFF: "undefined reference to `dispatch_cache_path_split'").
 * Test builds only, so that a production build carries no unused function. */
static int dispatch_cache_path_split(const char *path,
                                     char *dir_out, size_t dir_outlen,
                                     char *base_out, size_t base_outlen) {
    (void)path; (void)dir_out; (void)dir_outlen; (void)base_out; (void)base_outlen;
    return -1;
}
#endif
#endif /* !_WIN32 */

/* ============================================================================
 * Dispatch initialization
 *
 * Sets the implementation level for each algorithm based on detected
 * CPU features.  Called once via ama_dispatch_init().
 * ============================================================================ */
static void dispatch_init_internal(void) {
    memset(&dispatch_info, 0, sizeof(dispatch_info));  // PUBLIC-DATA: dispatch_info — init global dispatch_info (PUBLIC — CPU arch label + per-slot impl level)

#if defined(__x86_64__) || defined(_M_X64)
    dispatch_info.arch_name = "x86-64";

    int has_avx2 = ama_has_avx2();       /* CPUID + OSXSAVE + XCR0 AVX state */
    int has_avx512f = ama_has_avx512f(); /* CPUID + OSXSAVE AVX state; no ZMM XCR0 yet */

    ama_impl_level_t best = AMA_IMPL_GENERIC;
    if (has_avx2)   best = AMA_IMPL_AVX2;
    /* Belt-and-suspenders: AVX-512F is a strict superset of AVX2.
     * Never promote past AVX2 unless AVX2 itself passed its XCR0
     * gate, preventing the effective→AVX2 fallback below from
     * wiring VEX-encoded function pointers on a host whose OS has
     * not enabled AVX state (Devin Review #3136221784). */
    if (has_avx512f && has_avx2) best = AMA_IMPL_AVX512;

    /* Default per-slot effective level.  Until each non-SHA3 slot
     * grows its own ZMM/EVEX kernel, AMA_IMPL_AVX512 is downgraded
     * to AMA_IMPL_AVX2 here; PR C carved out the SHA3 slot only,
     * via the explicit promotion below. */
    ama_impl_level_t effective = (best == AMA_IMPL_AVX512)
                                 ? AMA_IMPL_AVX2
                                 : best;

    /* PR C — SHA3 slot promotion to AMA_IMPL_AVX512.
     *
     * The in-house AVX-512 4-way Keccak kernel
     * (src/c/avx512/ama_sha3_x4_avx512.c) is the only AVX-512 path
     * wired today.  Promote the SHA3 slot past the per-slot
     * effective→AVX2 downgrade if and only if:
     *   1. CMake compiled the kernel in (AMA_HAVE_AVX512_IMPL), and
     *   2. the runtime CPUID bundle gate
     *      (ama_cpuid_has_avx512_keccak() — AVX-512F + AVX-512VL
     *      + XCR0 1+2+5+6+7) passes on this host.
     * All other slots keep `effective` until they grow ZMM/EVEX
     * kernels of their own — explicit non-goal of PR C. */
    ama_impl_level_t effective_sha3 = effective;
#ifdef AMA_HAVE_AVX512_IMPL
    if (best == AMA_IMPL_AVX512 && ama_cpuid_has_avx512_keccak()) {
        effective_sha3 = AMA_IMPL_AVX512;
    }
#endif

    dispatch_info.sha3             = effective_sha3;
    dispatch_info.kyber            = effective;
    dispatch_info.dilithium        = effective;
    dispatch_info.sphincs          = effective;
    dispatch_info.aes_gcm          = effective;
    /* Ed25519: no vector-wide AVX2/AVX-512 path is wired in this
     * dispatcher. Report as GENERIC; the in-house backend chooses its
     * field instantiation inside src/c/ama_ed25519.c, not here. */
    dispatch_info.ed25519          = AMA_IMPL_GENERIC;
    dispatch_info.chacha20poly1305 = effective;
    dispatch_info.argon2           = effective;
    dispatch_info.x25519           = effective;

    if (dispatch_verbose())
        fprintf(stderr,
            "[AMA Dispatch] x86-64: AVX2=%d AVX-512F=%d AVX-512-Keccak=%d "
            "=> level=%d (sha3=%d)\n",
            has_avx2, has_avx512f,
            ama_cpuid_has_avx512_keccak(),
            (int)effective, (int)effective_sha3);

#elif defined(__aarch64__) || defined(_M_ARM64)
    dispatch_info.arch_name = "AArch64";

    int has_neon = ama_has_arm_neon();
    int has_sve2 = ama_has_arm_sve2();

    ama_impl_level_t best = AMA_IMPL_GENERIC;
    if (has_neon) best = AMA_IMPL_NEON;
    if (has_sve2) best = AMA_IMPL_SVE2;

    dispatch_info.sha3             = best;
    dispatch_info.kyber            = best;
    dispatch_info.dilithium        = best;
    dispatch_info.sphincs          = best;
    dispatch_info.aes_gcm          = has_neon ? AMA_IMPL_NEON : AMA_IMPL_GENERIC;
    /* Ed25519: no vector-wide NEON/SVE2 path is wired in this
     * dispatcher. Report as GENERIC; the concrete backend (fe51
     * scalar) is selected at build time. */
    dispatch_info.ed25519          = AMA_IMPL_GENERIC;
    dispatch_info.chacha20poly1305 = best;
    dispatch_info.argon2           = best;
    /* X25519 4-way ladder: AVX2-only kernel ships in this PR; NEON
     * and SVE2 tiers fall through to GENERIC and the public batch
     * API uses the scalar fe51 ladder per lane. */
    dispatch_info.x25519           = AMA_IMPL_GENERIC;

    if (dispatch_verbose())
        fprintf(stderr,
            "[AMA Dispatch] AArch64: NEON=%d SVE2=%d => level=%d\n",
            has_neon, has_sve2, (int)best);

#else
    dispatch_info.arch_name = "generic";
    if (dispatch_verbose())
        fprintf(stderr, "[AMA Dispatch] Unknown architecture — using generic C\n");
#endif

    /* ====================================================================
     * Phase 2: Wire function pointers to optimal implementations.
     *
     * Start with generic fallbacks, then override with SIMD where
     * detected.  NULL entries mean "caller uses its own inline generic"
     * (used for Kyber/Dilithium NTT where the generic path uses a
     * different internal zetas layout).
     * ==================================================================== */

    resolve_keccak_scalar_baseline();
    /* There is no `sha3_256` slot, and its removal is a measurement rather
     * than a tidy-up.
     *
     * The table carried one, three tiers wired it (AVX2, NEON, SVE2), and
     * NOTHING outside this file ever read it: the public `ama_sha3_256`
     * (src/c/ama_sha3.c) absorbs inline and dispatches solely through
     * `dt->keccak_f1600`.  Three comments -- here, in
     * src/c/sve2/ama_sha3_sve2.c, and in include/ama_dispatch.h -- asserted
     * that the FIPS 202 SHA3-256 KATs "flow through
     * `dispatch_table.sha3_256`", which they structurally could not.  The
     * `AMA_DISPATCH_ONLY=sha3-neon` branch above additionally claimed no NEON
     * wrapper existed while this function wired one, so the same pin was
     * labelled identically for two different configurations.
     *
     * Wiring it for real was measured on an AVX2 host (Xeon @ 2.10GHz,
     * gcc 13 -O2) against the entry point that already dispatches its
     * permutation:
     *
     *   len=  64   ama_sha3_256   281.0 ns   ama_sha3_256_avx2   1293.4 ns
     *   len= 512   ama_sha3_256  1109.6 ns   ama_sha3_256_avx2   4891.0 ns
     *   len=4096   ama_sha3_256  7967.3 ns   ama_sha3_256_avx2  37239.8 ns
     *
     * 4.4x-4.7x SLOWER -- and the reason is NOT what this note first said.
     * It claimed the wrappers "duplicate the same scalar absorb and then
     * drive a permutation built for 4-way batching down a single lane".
     * Both halves were wrong: `ama_sha3_256_avx2` called
     * `ama_keccak_f1600_avx2`, the SINGLE-state permutation (since deleted
     * as well -- see the AVX2 block below), and never referenced the 4-way
     * `ama_keccak_f1600_x4_avx2`; and the absorb is not
     * duplicated work either, since the public `ama_sha3_256` performs the
     * identical scalar 17-lane XOR.
     *
     * The whole gap is the Phase-3 auto-tune.  On the measurement host it
     * reverts `dispatch_table.keccak_f1600` OFF the AVX2 kernel, so
     * `ama_sha3_256` ran the fast scalar/BMI baseline while the wrapper --
     * which hard-linked `ama_keccak_f1600_avx2` -- did not.  Measured here
     * with AMA_DISPATCH_VERBOSE=1:
     *
     *   Auto-tune verdicts (regressed=1 reverted):
     *     keccak=1 (simd=2382407 ns vs generic=496411 ns)   -> 4.80x
     *   keccak_f1600 -> scalar (BMI1/BMI2)
     *
     * and with AMA_DISPATCH_NO_AUTOTUNE=1: `keccak_f1600 -> SIMD`.  4.80x is
     * the same ratio the wrapper timings show, so the wrapper was REDUNDANT,
     * not slow: it bypassed a revert the public entry point benefits from.
     * That is a property of the AVX2 Keccak kernel, which the auto-tune
     * already handles.
     *
     * The AVX2 and NEON wrappers also disagreed with the public contract:
     * `ama_sha3_256(NULL, 0, out)` returns AMA_SUCCESS and those two returned
     * AMA_ERROR_INVALID_PARAM, so wiring them would have made a public API's
     * NULL handling depend on the host CPU -- the same class of defect as two
     * verifiers disagreeing on one signature.  Not "every wrapper": the SVE2
     * one guarded `if (!input && input_len > 0)`, byte-for-byte the public
     * rule, and accepted (NULL, 0).
     *
     * The slot could not be made true by wiring it, and leaving it wired but
     * unread kept three false claims alive.  It is gone, with
     * ama_sha3_256_{avx2,neon,sve2}: this table was their only caller. */
    dispatch_table.keccak_f1600      = keccak_scalar_baseline;
    dispatch_table.keccak_f1600_x4   = ama_keccak_f1600_x4_generic;
    dispatch_table.kyber_ntt         = NULL;  /* NULL = caller uses inline generic */
    dispatch_table.kyber_invntt      = NULL;
    dispatch_table.kyber_pointwise   = NULL;
    dispatch_table.kyber_poly_add    = NULL;  /* NULL = caller uses inline scalar; the NEON and SVE2 init below wire this */
    dispatch_table.kyber_poly_sub    = NULL;
    dispatch_table.kyber_poly_reduce = NULL;
    dispatch_table.kyber_poly_tomont = NULL;
    dispatch_table.kyber_poly_normalize = NULL;
    dispatch_table.kyber_cbd2        = NULL;  /* NULL = caller uses inline generic */
    dispatch_table.dilithium_ntt     = NULL;
    dispatch_table.dilithium_invntt  = NULL;
    dispatch_table.dilithium_pointwise = NULL;
    dispatch_table.dilithium_poly_add  = NULL;  /* NULL = caller uses its inline loop; the NEON init below wires these eight */
    dispatch_table.dilithium_poly_sub  = NULL;
    dispatch_table.dilithium_poly_reduce = NULL;
    dispatch_table.dilithium_poly_caddq  = NULL;
    dispatch_table.dilithium_poly_chknorm = NULL;
    dispatch_table.dilithium_poly_power2round = NULL;
    dispatch_table.dilithium_poly_decompose = NULL;
    dispatch_table.dilithium_poly_use_hint = NULL;
    dispatch_table.dilithium_rej_uniform = NULL;  /* NULL = caller uses 3-byte scalar loop */
    dispatch_table.aes_gcm_encrypt     = NULL;  /* NULL = caller uses schoolbook GHASH */
    dispatch_table.aes_gcm_decrypt     = NULL;
    dispatch_table.chacha20_block_x8   = NULL;  /* NULL = caller uses scalar 1-block loop */
    dispatch_table.argon2_g            = NULL;  /* NULL = caller uses scalar BlaMka G */
    dispatch_table.x25519_x4           = NULL;  /* NULL = caller uses 4 sequential scalar ladders */

#ifdef AMA_HAVE_AVX2_IMPL
    if (dispatch_info.sha3 >= AMA_IMPL_AVX2) {
        /* The single-state slot deliberately STAYS on the scalar baseline:
         * there is no AVX2 single-state Keccak kernel any more.
         *
         * `ama_keccak_f1600_avx2` (formerly in src/c/avx2/ama_sha3_avx2.c)
         * was a single-state permutation held in YMM lanes, and on every
         * x86-64 host it was measured on it was slower than the BMI1/BMI2
         * scalar kernel by a wide margin: 4.4-4.8x wall-clock on three
         * different hosts (see the note above ama_dispatch_init and the
         * dispatch_bench_keccak_single verdicts recorded in CHANGELOG.md),
         * and 2.9x in retired instructions under callgrind (111,778 vs
         * 38,097 per SHA3-256 of 1 KiB).  Wiring it here and relying on the
         * Phase-3 auto-tune to take it back out again cost every process a
         * ~20 ms wall-clock benchmark at its first cryptographic call, made
         * the answer depend on that benchmark's noise, and -- because the
         * deterministic constant-time gates pin the auto-tune off to keep
         * their counts reproducible -- left those gates measuring a Keccak
         * that no shipped x86-64 process ever ran.  For a while it stayed
         * compiled into the production binaries with one lane of
         * tests/c/test_keccak_equiv.c as its only caller; a kernel that is
         * never dispatched is not a kernel, so it was deleted together with
         * that lane.  The 4-way kernel below is a different implementation
         * with its own verdict and is unaffected. */
        dispatch_table.keccak_f1600_x4 = ama_keccak_f1600_x4_avx2;
    }
#endif

    /* PR C — AVX-512 4-way Keccak upgrade.  Layered on top of the
     * AVX2 wiring so that:
     *   - When AMA_ENABLE_AVX512 is OFF (default), this block is
     *     compiled out entirely and the AVX2 4-way pointer stands.
     *   - When AMA_ENABLE_AVX512 is ON but the runtime gate fails
     *     (no AVX-512F/VL CPUID, or OS hasn't enabled the AVX-512
     *     save area in XCR0), dispatch_info.sha3 < AMA_IMPL_AVX512
     *     and this branch is skipped — AVX2 4-way remains.
     *   - When both the build flag and the runtime gate pass, the
     *     in-house AVX-512 kernel takes over the keccak_f1600_x4
     *     pointer.  The single-state keccak_f1600 pointer is not
     *     touched here: on x86-64 it stays on keccak_scalar_baseline
     *     (the BMI1/BMI2 scalar build where the CPU has it, the
     *     portable kernel otherwise), because there is no AVX2 or
     *     AVX-512 single-state kernel to install.
     * The hand-written kernel preserves the same uint64_t[4][25]
     * ABI as the AVX2 4-way path, so the SHAKE128/SHAKE256 absorb +
     * squeeze wrappers in src/c/ama_sha3.c need no changes. */
#ifdef AMA_HAVE_AVX512_IMPL
#if defined(__x86_64__) || defined(_M_X64)
    if (dispatch_info.sha3 >= AMA_IMPL_AVX512) {
        dispatch_table.keccak_f1600_x4 = ama_keccak_f1600_x4_avx512;
        if (dispatch_verbose())
            fprintf(stderr,
                "[AMA Dispatch] keccak_f1600_x4: AVX-512 (vprolq + vpternlogq) selected\n");
    }
#endif
#endif

#ifdef AMA_HAVE_X86_AESNI_IMPL
    /* AES-GCM's hardware kernel, gated on AES-NI + PCLMULQDQ + SSSE3 + SSE4.1.
     * It needs no ISA WIDER than 128-bit: src/c/avx2/ama_aes_gcm_avx2.c emits
     * AESENC / AESENCLAST / AESKEYGENASSIST, PCLMULQDQ, SSSE3 pshufb
     * (_mm_shuffle_epi8, for the GCM<->PCLMULQDQ byte-swap) and the SSE4.1 the
     * compiler chooses under the TU's -msse4.1 (pinsrb in the shipped object),
     * and no _mm256_* intrinsic — so requiring AVX2 was a coupling the ISA does
     * not have.  SSSE3 and SSE4.1 ARE CPUID-gated, inside the two calls below:
     * ama_has_aes_ni() and ama_has_pclmulqdq() (src/c/ama_cpuid.c) each return
     * their headline bit AND SSSE3 AND SSE4.1.  Every real part that reports
     * AES-NI (Westmere, 2010) also reports SSSE3 (2006) and SSE4.1 (2007), but
     * a hypervisor can mask any CPUID bit independently, so the implication is
     * not relied on; tests/test_cpuid_gates_cover_kernel_flags.py derives the
     * required bits from this TU's per-file flags in CMakeLists.txt and fails
     * if the two gates stop testing any of them.  Until 5.0.0 it was compiled
     * only inside `if(AMA_ENABLE_SIMD AND AMA_ENABLE_AVX2)` and installed only
     * when
     * `dispatch_info.aes_gcm >= AMA_IMPL_AVX2`, which cost hardware AES-GCM on
     * every AES-NI CPU without AVX2 and in every build with SIMD or AVX2
     * turned off — the dispatcher quietly kept the constant-time bitsliced
     * software path, and CMakeLists.txt asserted the opposite in a comment.
     *
     * The feature bits are still checked individually rather than inferred: a
     * hypervisor (or chicken-bit MSR) may advertise one of
     * CPUID.(EAX=1):ECX[25] (AES-NI) and CPUID.(EAX=1):ECX[1] (PCLMULQDQ)
     * while masking the other, and installing these pointers on such a host
     * would SIGILL on the first AESENC — Copilot review #3140228457 /
     * #3140228489. */
    if (ama_has_aes_ni() && ama_has_pclmulqdq()) {
        dispatch_table.aes_gcm_encrypt = ama_aes256_gcm_encrypt_avx2;
        dispatch_table.aes_gcm_decrypt = ama_aes256_gcm_decrypt_avx2;
#ifdef AMA_HAVE_AVX2_IMPL
        /* PR A — VAES + VPCLMULQDQ YMM upgrade.  This one genuinely needs
         * AVX2, so it stays inside the AVX2 build gate.  CPUID-gated; falls
         * through to the AES-NI pointers above when the bundle (AVX2 + VAES +
         * VPCLMULQDQ + AES-NI + AVX-OSXSAVE) is not present.
         * ama_cpuid_has_vaes_aesgcm() also explicitly checks PCLMULQDQ since
         * Devin Review #3140732664 (the kernel uses _mm_clmulepi64_si128 on
         * single-block edge paths; baseline PCLMULQDQ —
         * CPUID.(EAX=1):ECX[1] — is architecturally independent of
         * VPCLMULQDQ — CPUID.(EAX=7,ECX=0):ECX[10] — even though every
         * shipped CPU has both).  No reordering of dispatch_init_internal()
         * calls — INVARIANT-15 unchanged. */
#if !defined(_MSC_VER)
        if (ama_cpuid_has_vaes_aesgcm()) {
            dispatch_table.aes_gcm_encrypt = ama_aes256_gcm_encrypt_vaes_avx2;
            dispatch_table.aes_gcm_decrypt = ama_aes256_gcm_decrypt_vaes_avx2;
            if (dispatch_verbose())
                fprintf(stderr, "[AMA Dispatch] AES-GCM: VAES+VPCLMULQDQ YMM path selected\n");
        }
#endif
#endif
    } else if (dispatch_verbose()) {
        fprintf(stderr,
            "[AMA Dispatch] AES-GCM: AES-NI=%d PCLMULQDQ=%d"
            " — falling back to the constant-time software path\n",
            ama_has_aes_ni(), ama_has_pclmulqdq());
    }
#endif

#ifdef AMA_HAVE_AVX2_IMPL
    if (dispatch_info.kyber >= AMA_IMPL_AVX2) {
        dispatch_table.kyber_ntt       = ama_kyber_ntt_avx2;
        dispatch_table.kyber_invntt    = ama_kyber_invntt_avx2;
        /* kyber_pointwise is deliberately NOT wired on this tier.  The
         * former "AVX2" / NEON / SVE2 basemul kernels were scalar code (no
         * vector instruction in their object code), the Phase-3 auto-tune
         * never benchmarks the slot, and under callgrind the AVX2 one
         * retired about 35% more instructions per call than the inline
         * scalar basemul it displaced — which the compiler auto-vectorises
         * to SSE2 when the slot is NULL.  Wiring it was a regression that
         * the per-kernel gate could not see.  Left unwired, the three
         * kernels had no caller and no test, so they were deleted rather
         * than shipped dead.
         *
         * (Corrected per AGENTS.md section 6.6 on 2026-12-05.  This comment
         * said "(SSE2 / NEON)" and that the slot stays NULL on any tier.
         * On AArch64 the portable source has been compiled without the SIMD
         * register file since 2026-11-08, so there the compiler vectorises
         * nothing and the inline basemul ran three times the instructions;
         * the NEON tier now has the real one this comment asked for --
         * interleaved even and odd coefficients, five Montgomery products
         * a step, an equivalence test -- in dispatch_wire_kyber_neon().) */
        dispatch_table.kyber_cbd2      = ama_kyber_cbd2_avx2;
    }
    if (dispatch_info.dilithium >= AMA_IMPL_AVX2) {
        dispatch_table.dilithium_ntt         = ama_dilithium_ntt_avx2;
        dispatch_table.dilithium_invntt      = ama_dilithium_invntt_avx2;
        dispatch_table.dilithium_pointwise   = ama_dilithium_poly_pointwise_avx2;
        dispatch_table.dilithium_rej_uniform = ama_dilithium_rej_uniform_avx2;
    }
    if (dispatch_info.chacha20poly1305 >= AMA_IMPL_AVX2) {
        /* Env override honored for A/B benchmarking and smoke-testing
         * the scalar fallback in production builds without a rebuild. */
        const char *no_chacha = dispatch_getenv("AMA_DISPATCH_NO_CHACHA_AVX2");
        if (!(no_chacha && no_chacha[0] == '1'))
            dispatch_table.chacha20_block_x8 = ama_chacha20_block_x8_avx2;
    }
    if (dispatch_info.argon2 >= AMA_IMPL_AVX2) {
        const char *no_argon = dispatch_getenv("AMA_DISPATCH_NO_ARGON2_AVX2");
        if (!(no_argon && no_argon[0] == '1'))
            dispatch_table.argon2_g = ama_argon2_g_avx2;
    }
    if (dispatch_info.x25519 >= AMA_IMPL_AVX2) {
        /* X25519 4-way AVX2 kernel is **opt-in**, not opt-out.
         *
         * Rationale: on hosts where the scalar X25519 path is fe64
         * (radix-2^64, x86-64 GCC/Clang with MULX/ADX), four
         * sequential scalar ladders are *faster* than four lanes of
         * the AVX2 32-bit-limb ladder.  The 4-way kernel uses 32-bit
         * limbs because AVX2 lacks a 64×64→128 lane-wise multiply
         * (that arrived with AVX-512 IFMA); the 32-bit schedule's larger
         * cross-product count outpaces the 4× SIMD width on
         * Skylake-Cascade-class cores.  Measured locally:
         *   scalar fe64    : ~78 µs / op
         *   AVX2 4-way     : ~234 µs / op
         * — a ~3× regression per op.
         *
         * The kernel is still wired in for: (a) the `_x4` constant-
         * time test lane, (b) CI matrix coverage of the SIMD path,
         * (c) future hosts where the scalar path falls back to fe51
         * or gf16 and the 4-way may break even, (d) eventual port
         * to AVX-512 IFMA / VPMADD52 which closes the gap.  Opt in
         * with `AMA_DISPATCH_USE_X25519_AVX2=1` to exercise it. */
        const char *use_x25519 = dispatch_getenv("AMA_DISPATCH_USE_X25519_AVX2");
        if (use_x25519 && use_x25519[0] == '1')
            dispatch_table.x25519_x4 = ama_x25519_scalarmult_x4_avx2;
    }
#endif

#ifdef AMA_HAVE_NEON_IMPL
    /* keccak_f1600 deliberately STAYS on the scalar baseline on AArch64,
     * as it does on x86-64 (see the AVX2 block above).
     *
     * Until 2026-12-05 this block installed ama_keccak_f1600_neon and left
     * it to the Phase-3 auto-tune to take it out again.  The auto-tune did,
     * on every AArch64 host CI has a reading from -- its own verdict lines,
     * best of five runs of 2000 permutations, NEON against the portable
     * permutation:
     *
     *   Neoverse-N2  1,167,685 ns vs 488,757 ns  2.39x  (job 128658559911)
     *   Neoverse-V3  1,015,117 ns vs 317,006 ns  3.20x  (job 145495866875)
     *   Neoverse-V3  1,011,488 ns vs 326,467 ns  3.10x  (job 145792650611)
     *
     * -- and the instruction counts agree: SHA3-256 of 1024 octets retires
     * 66,562 instructions through the NEON kernel and 29,924 through the
     * portable one (gcc 13.3, counted under qemu-aarch64 -cpu neoverse-n1).
     * The kernel does theta's column parity two lanes at a time and
     * everything else in general registers, so each round moves five
     * parities out of the SIMD file and five differences back in; a
     * permutation that never leaves the general registers does less work.
     *
     * So the default was the slower kernel, and what a process ran depended
     * on a timing measurement taken at its first call:
     *   - with AMA_DISPATCH_NO_AUTOTUNE=1, the documented way to avoid the
     *     start-up cost, every SHA-3, SHAKE, HMAC-SHA3, HKDF, ML-KEM and
     *     ML-DSA call ran the NEON kernel;
     *   - the lanes that measure this library on AArch64 with the
     *     auto-tune off (the secret-operand gate, dudect, the instruction
     *     counts) measured a kernel a default process does not run;
     *   - and every other process paid for two Keccak benches to learn
     *     what is written here.
     *
     * The kernel is still built, still pinned by test_keccak_equiv.c and
     * still selectable: AMA_DISPATCH_ONLY=sha3-neon installs it, and the
     * KAT and stack sweeps run under that pin (INVARIANT-45).  What it is
     * not is anyone's default.  tests/c/test_dispatch_keccak_default.c
     * holds that. */
    if (dispatch_info.kyber >= AMA_IMPL_NEON) {
        dispatch_wire_kyber_neon();
    }
    if (dispatch_info.dilithium >= AMA_IMPL_NEON) {
        dispatch_wire_dilithium_neon();
    }
    /* NEON AES-GCM, ChaCha20, Argon2 wiring (2026-05).
     *
     * AES-GCM is gated on `ama_cpuid_has_arm_aes()` — the AES + PMULL
     * bundle.  The kernel emits both vaeseq_u8/vaesmcq_u8 (FEAT_AES)
     * and vmull_p64/vmull_high_p64 (FEAT_PMULL) for GHASH; a host that
     * reports AES but masks PMULL would SIGILL on the first GHASH
     * multiply.  Gating on the bundle gate — rather than `ama_has_arm_aes()`
     * alone — closes that hazard (Copilot review #3249188230).
     *
     * The encrypt kernel existed before this PR; the decrypt kernel
     * and these wiring lines are new.  ChaCha20 and Argon2 only need
     * baseline NEON, which is mandatory on AArch64 (`ama_has_arm_neon()`
     * always returns 1), so they wire unconditionally under
     * AMA_HAVE_NEON_IMPL.  Each kernel scrubs sensitive intermediate
     * state on every return path (INVARIANT-12). */
    if (dispatch_info.aes_gcm >= AMA_IMPL_NEON && ama_cpuid_has_arm_aes()) {
        /* The diagnostic goes INSIDE the same #ifdef as the assignments.
         * With only the assignments guarded, a build without the Crypto
         * Extension kernels running on a host that reports ARM AES still took
         * this branch, wired nothing, and announced "NEON + ARMv8 Crypto Ext
         * (AES + PMULL) selected" -- exactly the defect class the sha3-neon
         * pin above records: one label for two different configurations. */
#ifdef AMA_HAVE_NEON_CRYPTO_EXT_IMPL
        dispatch_table.aes_gcm_encrypt = ama_aes256_gcm_encrypt_neon;
        dispatch_table.aes_gcm_decrypt = ama_aes256_gcm_decrypt_neon;
        if (dispatch_verbose())
            fprintf(stderr, "[AMA Dispatch] AES-GCM: NEON + ARMv8 Crypto Ext (AES + PMULL) selected\n");
#else
        if (dispatch_verbose())
            fprintf(stderr,
                "[AMA Dispatch] AES-GCM: ARM AES reported by the CPU but this"
                " build has no Crypto Extension kernel (AMA_HAVE_NEON_CRYPTO_EXT_IMPL"
                " undefined) — portable path, slots stay NULL\n");
#endif
    } else if (dispatch_verbose() && dispatch_info.aes_gcm >= AMA_IMPL_NEON) {
        fprintf(stderr,
            "[AMA Dispatch] AES-GCM: NEON present but ARM-AES=%d ARM-PMULL=%d"
            " — falling back to generic C path\n",
            ama_has_arm_aes(), ama_has_arm_pmull());
    }
    if (dispatch_info.chacha20poly1305 >= AMA_IMPL_NEON) {
        /* Match the AVX2 env opt-out for parity across architectures. */
        const char *no_chacha = dispatch_getenv("AMA_DISPATCH_NO_CHACHA_AVX2");
        if (!(no_chacha && no_chacha[0] == '1'))
            dispatch_table.chacha20_block_x8 = ama_chacha20_block_x8_neon;
    }
    if (dispatch_info.argon2 >= AMA_IMPL_NEON) {
        const char *no_argon = dispatch_getenv("AMA_DISPATCH_NO_ARGON2_AVX2");
        if (!(no_argon && no_argon[0] == '1'))
            dispatch_table.argon2_g = ama_argon2_g_neon;
    }
#endif

    /* Save the pre-SVE2 keccak pointer so the auto-tuning fallback
     * reverts to the tier below SVE2 rather than assuming what it is.
     * Since 2026-12-05 that tier is the scalar baseline on every build
     * (the NEON kernel is no longer a default, see above), so no host has
     * a distinct intermediate tier today and the fallback bench below does
     * not run; the machinery is kept general, and
     * tests/c/test_dispatch_keccak_revert_target.c drives it through the
     * testing hooks with a tier that is distinct. */
#if !defined(_WIN32) /* read by the auto-tune's reverts, which Windows does not build */
    ama_keccak_f1600_fn pre_sve2_keccak = dispatch_table.keccak_f1600;
    /* Save the pre-SVE2 kyber_poly_{add,sub,reduce} slots for the same
     * lockstep revert reason: they hold the NEON kernels where NEON is
     * wired (since 2026-12-05) and NULL otherwise, and the SVE2
     * auto-tune fallback demotes to what is saved here rather than all
     * the way to scalar.  Mirrors the pre_sve2_keccak pattern above.
     * (Corrected per AGENTS.md section 6.6: this said no other tier
     * wires these because NEON lets the compiler vectorise the loop,
     * and that the saved values are NULL on every host.  The portable
     * source is compiled without the SIMD register file on AArch64,
     * so nothing vectorised it there.) */
    ama_kyber_poly_add_fn    pre_sve2_kyber_poly_add    = dispatch_table.kyber_poly_add;
    ama_kyber_poly_sub_fn    pre_sve2_kyber_poly_sub    = dispatch_table.kyber_poly_sub;
    ama_kyber_poly_reduce_fn pre_sve2_kyber_poly_reduce = dispatch_table.kyber_poly_reduce;
#endif

#ifdef AMA_HAVE_SVE2_IMPL
    if (dispatch_info.sha3 >= AMA_IMPL_SVE2) {
        dispatch_table.keccak_f1600 = ama_keccak_f1600_sve2;
    }
    if (dispatch_info.kyber >= AMA_IMPL_SVE2) {
        dispatch_table.kyber_ntt        = ama_kyber_ntt_sve2;
        dispatch_table.kyber_invntt     = ama_kyber_invntt_sve2;
        /* kyber_pointwise is not an SVE2 kernel: where the NEON tier wired
         * one above, it stays. */
        /* Promoted from compiled-but-unwired in this PR.  All three
         * are algorithmically straightforward (svadd_s16_x,
         * svsub_s16_x, and the Barrett reduction reused from the
         * wired SVE2 NTT path), reuse the same VL-agnostic predicated
         * loop scaffold as kyber_ntt_sve2, and are pinned by
         * test_kyber_poly_equiv.c.  See the file header in
         * src/c/sve2/ama_kyber_sve2.c for the historical wiring
         * checklist; every item is now resolved.
         *
         * NOTE on benchmarking: the tier below this one is the NEON
         * kernels, so the SVE2 win over it may be marginal or absent on
         * real ARMv9 hardware at a 128-bit vector length.  If a future
         * measurement on a real ARMv9 host shows SVE2 regressing past
         * the 10% hysteresis band, the auto-tune lockstep revert
         * below (the SVE2 keccak proxy) will demote these three slots
         * back to what the tier below installed (pre_sve2_kyber_poly_*:
         * the NEON kernels where NEON is wired, NULL and the inline scalar
         * loop otherwise).  kyber_ntt / kyber_invntt are NOT
         * reverted in lockstep today (their
         * arithmetic intensity is high enough that the auto-tune
         * proxy is a worse fit for them than the empirical reality
         * on real silicon); only the three thin int16 helpers ride
         * the keccak proxy.  qemu's SVE2 emulation is ~47x slower
         * than scalar and is not a real-hardware finding; benchmark
         * on an actual core. */
        dispatch_table.kyber_poly_add    = ama_kyber_poly_add_sve2;
        dispatch_table.kyber_poly_sub    = ama_kyber_poly_sub_sve2;
        dispatch_table.kyber_poly_reduce = ama_kyber_poly_reduce_sve2;
    }
    if (dispatch_info.dilithium >= AMA_IMPL_SVE2) {
        dispatch_table.dilithium_ntt       = ama_dilithium_ntt_sve2;
        dispatch_table.dilithium_invntt    = ama_dilithium_invntt_sve2;
        dispatch_table.dilithium_pointwise = ama_dilithium_poly_pointwise_sve2;
    }
    /* SVE2 wired surface (canonical as of this PR):
     *   - keccak_f1600  (single-state Keccak permutation)
     *   - kyber_ntt / kyber_invntt  (no SVE2 basemul kernel exists;
     *                                kyber_pointwise keeps the NEON one)
     *   - kyber_poly_add / kyber_poly_sub / kyber_poly_reduce
     *                   (promoted from compiled-but-unwired in this
     *                    PR; pinned by test_kyber_poly_equiv.c)
     *   - dilithium_ntt / dilithium_invntt / dilithium_pointwise
     *
     * Every other SVE2 TU has been reduced to a documentation
     * placeholder (mirroring `ama_aes_gcm_sve2.c` from PR #308) for
     * one of three concrete reasons, all enumerated in the per-file
     * headers under `src/c/sve2/`:
     *
     *   - ChaCha20 (`ama_chacha20poly1305_sve2.c`): prior kernel had a
     *     VL-dependent block-count signature that could not match the
     *     fixed `ama_chacha20_block_x8_fn` dispatch contract, and no
     *     SVE-aware CI lane existed to KAT-validate it across
     *     VL=128/256/512.  AArch64 hosts continue to dispatch to the
     *     validated NEON kernel wired above.
     *   - Argon2 (`ama_argon2_sve2.c`): prior kernel implemented
     *     plain Blake2b G — not RFC 9106 §3.5 BlaMka G — and was
     *     missing the column-pass entirely.  Wiring it would have
     *     broken Argon2id KATs.  AArch64 hosts continue to dispatch
     *     to the validated NEON BlaMka kernel wired above.
     *   - SPHINCS+ / SLH-DSA (`ama_sphincs_sve2.c`): the dispatch
     *     table intentionally exposes no SPHINCS+ function-pointer
     *     slots; the SLH-DSA inner loop accelerates indirectly via
     *     the `keccak_f1600` slot above (which on SVE2 routes to the
     *     SVE2 Keccak kernel).  A standalone SLH-DSA SVE2 surface
     *     would be speculative API.
     *   - Ed25519 (`ama_ed25519_sve2.c`): the dispatcher reports
     *     `ed25519 = AMA_IMPL_GENERIC` on every AArch64 host (see
     *     the `dispatch_info.ed25519` assignment in the AArch64 branch
     *     of `dispatch_init_internal` above; the line numbers this
     *     note used to cite had drifted onto unrelated code).  A
     *     vector-wide Ed25519 path only pays off in a batched API
     *     which AMA Cryptography intentionally does not expose.
     *   - AES-GCM (`ama_aes_gcm_sve2.c`): PR #308 precedent.  AES-GCM
     *     on SVE2 dispatches through the NEON PMULL kernel above,
     *     which carries the ARMv8 Crypto Extensions.
     *
     * Each placeholder TU documents the preconditions (correct
     * algorithmic shape, byte-identity KAT lane under SVE-aware CI,
     * conforming dispatch signature, real production caller) that
     * a future SVE2 kernel must meet before wiring.  The current
     * wired tier is the strict superset of every previous release. */
#endif

    /* ====================================================================
     * Phase 3: per-slot SIMD auto-tune.
     *
     * Each SIMD slot is benched independently against its scalar
     * reference and reverted alone on a >10 % regression.  Where a slot
     * has an INTERMEDIATE tier to fall to — only `keccak_f1600` does
     * today, when an SVE2 build displaced a NEON kernel — that tier is
     * benched against the same scalar reference before it is installed,
     * so the remedy for a regression cannot itself be one.  (It was:
     * the revert took `pre_sve2_keccak` unmeasured, which meant the
     * ">10 %" guarantee did not hold in the single configuration where
     * a fallback tier exists at all.)  Only the
     * single-state `keccak_f1600` verdict carries a lockstep tie —
     * to `kyber_poly_{add,sub,reduce}` — because those three slots
     * share the SVE2 codegen tier with no independent kernel.  Every
     * other slot stands alone.
     *
     * `AMA_DISPATCH_CACHE_FILE=<path>` (opt-in): write the verdict
     * after a successful bench; subsequent processes with the same
     * env var and matching CPU-feature fingerprint load the verdict
     * and skip the bench.  Default does no file I/O.
     *
     * `AMA_DISPATCH_NO_AUTOTUNE=1` bypasses every bench AND the cache.
     * Every Windows build skips the whole phase — the guard below is
     * `!defined(_WIN32)`, so MinGW as well as MSVC: the cache layer is
     * built on the POSIX *at family (openat / unlinkat / renameat), which
     * the `_WIN32` branch above stubs out, and the benches on
     * clock_gettime.
     * ==================================================================== */
#if !defined(_WIN32)
    const char *no_autotune = dispatch_getenv("AMA_DISPATCH_NO_AUTOTUNE");
    int autotune_disabled = (no_autotune && no_autotune[0] == '1');
#ifdef AMA_TESTING_MODE
    dispatch_keccak_pre_autotune = dispatch_table.keccak_f1600;
#endif

    /* Per-slot regression verdicts.  Default = "SIMD kept".  Each bench
     * below sets its own field; the cache layer can also populate them
     * before the benches run, in which case the benches are skipped. */
    dispatch_autotune_verdicts_t v;
    /* The regression flags default to 0 ("SIMD kept"), which
     * dispatch_verdicts_reset() gives them.  The TIMINGS must not be 0: 0 ns
     * is a real reading that would mean
     * "the bench ran and the clock returned nothing", and it is
     * indistinguishable from "the bench never ran" once the struct is zeroed.
     *
     * That ambiguity was a live defect, not a hypothetical one.  A slot is
     * benched only when a SIMD kernel is actually installed
     * (`dispatch_table.keccak_f1600 != keccak_scalar_baseline`), while
     * `ama_get_dispatch_info()->sha3` reports the *level*, which the BMI1/BMI2
     * scalar Keccak also raises above GENERIC.  On any build that selects the
     * BMI path without a SIMD one — every `-DAMA_ENABLE_SIMD=OFF` build, which
     * is how the MSan and Valgrind lanes are configured — the two disagree, and
     * tests/c/test_dispatch_cache_file.c's positivity check read the zeroed
     * field as a failed measurement and failed.  It was worked around by
     * skipping that test under MSan rather than by making the states
     * distinguishable.
     *
     * -1 is already this file's "not measured" sentinel: it is what
     * dispatch_bench_* initialise their locals to, and bench_slot_regressed()
     * documents negative inputs as "bench never ran".  Using it here makes the
     * cache file say the same thing, so 0 means only what it should — a
     * measurement that came back zero, which is always a bug.  The cache
     * loader starts from the same state (dispatch_verdicts_reset), so a
     * cache file that omits a timing says "not measured" too. */
    dispatch_verdicts_reset(&v);

    /* Suppress AMA_DISPATCH_CACHE_FILE in setuid/setgid (or otherwise
     * "tainted") processes — environment-controlled file writes are a
     * classic privilege-escalation primitive (Copilot review #325 /
     * CodeQL #535 / #537).  A privileged process must not be
     * steerable by env into reading or writing an attacker-supplied
     * path; an unprivileged process must not be steered via path
     * traversal or control-character injection.  Two sanitizers
     * compose:
     *   1. dispatch_getenv() returns NULL in tainted-exec contexts
     *      (dispatch_env_is_safe(): issetugid / AT_SECURE / uid-gid
     *      compare), so the variable reads as unset there.
     *   2. dispatch_cache_path_split() rejects empty / oversized /
     *      ASCII-control path strings and a `.` / `..` BASENAME, and
     *      canonicalises the directory part through realpath() -- a `..`
     *      inside the directory part is resolved, not rejected, which is
     *      the correct behaviour for a user-owned opt-in path (the
     *      authority boundary is the directory descriptor opened from the
     *      canonical form).  That terminates the tainted-data flow CodeQL
     *      tracks from getenv to openat.
     * Either rejection leaves `cache_dfd < 0`, which the surrounding logic treats as "env var unset". */
    /* dispatch_getenv() already returns NULL in a secure-exec context, so a
     * non-empty value here is always from a trusted environment. */
    const char *cache_path_env = dispatch_getenv("AMA_DISPATCH_CACHE_FILE");
    char cache_dir[AMA_DISPATCH_PATH_MAX];
    char cache_base[AMA_DISPATCH_PATH_MAX];
    char cache_display[AMA_DISPATCH_PATH_MAX];
    cache_dir[0] = '\0';
    cache_base[0] = '\0';
    cache_display[0] = '\0';
    int cache_dfd = -1;
    int path_ok = 0;
    if (cache_path_env && cache_path_env[0]
        && dispatch_cache_path_split(cache_path_env,
                                     cache_dir, sizeof(cache_dir),
                                     cache_base, sizeof(cache_base)) == 0) {
        int wrote;
        if (strcmp(cache_dir, "/") == 0) {
            wrote = snprintf(cache_display, sizeof(cache_display), "/%s", cache_base);
        } else {
            wrote = snprintf(cache_display, sizeof(cache_display), "%s/%s", cache_dir, cache_base);
        }
        if (wrote >= 0 && (size_t)wrote < sizeof(cache_display)) {
            path_ok = 1;
            cache_dfd = dispatch_cache_open_dir(cache_dir);
        }
    }
    if (cache_path_env && cache_path_env[0] && (!path_ok || cache_dfd < 0) && dispatch_verbose()) {
        fprintf(stderr,
            "[AMA Dispatch] Auto-tune: AMA_DISPATCH_CACHE_FILE ignored — "
            "path rejected by sanitizer or parent directory could not be opened\n");
    }

    char fingerprint[512];
    dispatch_cache_fingerprint(fingerprint, sizeof(fingerprint));
    int cache_hit = 0;

    if (!autotune_disabled && cache_dfd >= 0) {
        if (dispatch_cache_load_at(cache_dfd, cache_base, fingerprint, &v) == 0) {
            cache_hit = 1;
            if (dispatch_verbose())
                fprintf(stderr,
                    "[AMA Dispatch] Auto-tune: cache HIT from '%s' "
                    "(fingerprint=%s) — skipping microbench\n",
                    cache_display, fingerprint);
        } else if (dispatch_verbose()) {
            fprintf(stderr,
                "[AMA Dispatch] Auto-tune: cache MISS for '%s' "
                "(fingerprint=%s) — running microbench\n",
                cache_display, fingerprint);
        }
    }

    if (!autotune_disabled && !cache_hit) {
        /* ----- Slot 1: keccak_f1600 (single-state permutation) ------- */
        if (dispatch_table.keccak_f1600 != keccak_scalar_baseline) {
            uint64_t state[25];
            memset(state, 0x42, sizeof(state));  // PUBLIC-DATA: state — bench scratch buffer (PUBLIC; KAT-irrelevant 0x42 fill)

            int64_t generic_best = -1, simd_best = -1;
            dispatch_bench_keccak_single(
                keccak_scalar_baseline, dispatch_table.keccak_f1600,
                state,
                /*warmup=*/200, /*trials=*/5, /*iters=*/2000,
                &generic_best, &simd_best);
            v.keccak_regressed = bench_slot_regressed(simd_best, generic_best);
            if (v.keccak_regressed) {
                /* Confirmation round, SIMD loop first (see
                 * bench_confirms_regression). */
                int64_t simd_second = -1, generic_second = -1;
                memset(state, 0x42, sizeof(state));  // PUBLIC-DATA: state — bench scratch (PUBLIC)
                dispatch_bench_keccak_single(
                    dispatch_table.keccak_f1600, keccak_scalar_baseline,
                    state,
                    /*warmup=*/200, /*trials=*/5, /*iters=*/2000,
                    &simd_second, &generic_second);
                v.keccak_regressed = bench_confirms_regression(
                    simd_best, generic_best, simd_second, generic_second);
                if (!v.keccak_regressed) {
                    simd_best = simd_second;
                    generic_best = generic_second;
                }
            }
            v.keccak_simd_ns    = simd_best;
            v.keccak_generic_ns = generic_best;

            /* Bench the FALLBACK tier too, when there is a distinct one.
             *
             * `pre_sve2_keccak` is what the revert below installs if the top
             * tier regresses, and on an SVE2 host that is the NEON kernel —
             * a different implementation, never compared against anything.
             * Measuring it here (against the same scalar baseline, with the
             * same warmup/trials/iters, so the two verdicts are commensurable)
             * is what lets the revert choose between it and the scalar
             * baseline instead of assuming it.
             *
             * Unconditional on there being a distinct tier, not on the top
             * tier having regressed: the verdict is cached and replayed by
             * later processes, and a cache entry that only sometimes carries
             * the second measurement would make the replay depend on which
             * process wrote it. */
            if (pre_sve2_keccak != dispatch_table.keccak_f1600
                && pre_sve2_keccak != keccak_scalar_baseline) {
                int64_t fb_generic_best = -1, fb_best = -1;
                memset(state, 0x42, sizeof(state));  // PUBLIC-DATA: state — bench scratch (PUBLIC)
                dispatch_bench_keccak_single(
                    keccak_scalar_baseline, pre_sve2_keccak,
                    state,
                    /*warmup=*/200, /*trials=*/5, /*iters=*/2000,
                    &fb_generic_best, &fb_best);
                v.keccak_fallback_regressed = bench_slot_regressed(fb_best, fb_generic_best);
                v.keccak_fallback_ns         = fb_best;
                v.keccak_fallback_generic_ns = fb_generic_best;
            }
        }

        /* ----- Slot 2: keccak_f1600_x4 (batched 4-way permutation) ----
         * Benched independently — the 4-way kernels (AVX2, AVX-512) have
         * no single-state counterpart on x86-64, so no other verdict can
         * proxy for them.  The baseline is four calls to the single-state
         * kernel the process will actually wire once slot 1's verdict is
         * applied, which dispatch_autotune_keccak_x4 takes from the same
         * helper the slot-1 revert below uses (see its comment). */
        if (dispatch_table.keccak_f1600_x4 != ama_keccak_f1600_x4_generic) {
            dispatch_autotune_keccak_x4(&v, dispatch_table.keccak_f1600_x4,
                                        dispatch_table.keccak_f1600, pre_sve2_keccak);
        }

#ifdef AMA_USE_NATIVE_PQC
        /* Slots 3-6 benchmark the Kyber/Dilithium NTT kernels against the
         * scalar references in ama_kyber.c / ama_dilithium.c.  Those TUs are
         * only linked when AMA_USE_NATIVE_PQC is on, so the whole group is
         * gated — see the extern block at the top of this file. */

        /* ----- Slot 3: kyber_ntt (forward NTT) ------------------------
         * `poly_seed` is the immutable input domain; `poly_scratch` is
         * memcpy-restored before each NTT call so 4000 in-place
         * applications can't accumulate coefficients past int16
         * range — see dispatch_bench_kyber_ntt header for the
         * memcpy-symmetry argument. */
        if (dispatch_table.kyber_ntt != NULL) {
            int16_t poly_seed[256];
            int16_t poly_scratch[256];
            int16_t zetas_bench[128];
            for (int i = 0; i < 256; i++) poly_seed[i] = (int16_t)((i * 37) & 0x7FF);
            for (int i = 0; i < 128; i++) zetas_bench[i] = (int16_t)((i * 91) & 0x7FF);

            int64_t generic_best = -1, simd_best = -1;
            dispatch_bench_kyber_ntt(
                ama_kyber_ntt_generic_ref, dispatch_table.kyber_ntt,
                poly_seed, poly_scratch, zetas_bench, &generic_best, &simd_best);
            v.kyber_ntt_regressed = bench_slot_regressed(simd_best, generic_best);
            if (v.kyber_ntt_regressed) {
                /* Confirmation round, SIMD loop first. */
                int64_t simd_second = -1, generic_second = -1;
                dispatch_bench_kyber_ntt(
                    dispatch_table.kyber_ntt, ama_kyber_ntt_generic_ref,
                    poly_seed, poly_scratch, zetas_bench, &simd_second, &generic_second);
                v.kyber_ntt_regressed = bench_confirms_regression(
                    simd_best, generic_best, simd_second, generic_second);
                if (!v.kyber_ntt_regressed) {
                    simd_best = simd_second;
                    generic_best = generic_second;
                }
            }
            v.kyber_ntt_simd_ns    = simd_best;
            v.kyber_ntt_generic_ns = generic_best;
        }

        /* ----- Slot 4: kyber_invntt (inverse NTT) --------------------- */
        if (dispatch_table.kyber_invntt != NULL) {
            int16_t poly_seed[256];
            int16_t poly_scratch[256];
            int16_t zetas_bench[128];
            for (int i = 0; i < 256; i++) poly_seed[i] = (int16_t)((i * 53) & 0x7FF);
            for (int i = 0; i < 128; i++) zetas_bench[i] = (int16_t)((i * 67) & 0x7FF);

            int64_t generic_best = -1, simd_best = -1;
            dispatch_bench_kyber_ntt(
                ama_kyber_invntt_generic_ref, dispatch_table.kyber_invntt,
                poly_seed, poly_scratch, zetas_bench, &generic_best, &simd_best);
            v.kyber_invntt_regressed = bench_slot_regressed(simd_best, generic_best);
            if (v.kyber_invntt_regressed) {
                /* Confirmation round, SIMD loop first. */
                int64_t simd_second = -1, generic_second = -1;
                dispatch_bench_kyber_ntt(
                    dispatch_table.kyber_invntt, ama_kyber_invntt_generic_ref,
                    poly_seed, poly_scratch, zetas_bench, &simd_second, &generic_second);
                v.kyber_invntt_regressed = bench_confirms_regression(
                    simd_best, generic_best, simd_second, generic_second);
                if (!v.kyber_invntt_regressed) {
                    simd_best = simd_second;
                    generic_best = generic_second;
                }
            }
            v.kyber_invntt_simd_ns    = simd_best;
            v.kyber_invntt_generic_ns = generic_best;
        }

        /* ----- Slot 5: dilithium_ntt (forward NTT) -------------------- */
        if (dispatch_table.dilithium_ntt != NULL) {
            int32_t poly_seed[256];
            int32_t poly_scratch[256];
            int32_t zetas_bench[256];
            for (int i = 0; i < 256; i++) {
                poly_seed[i]   = (int32_t)((i * 1337) & 0x7FFFFF);
                zetas_bench[i] = (int32_t)((i * 4093) & 0x7FFFFF);
            }

            int64_t generic_best = -1, simd_best = -1;
            dispatch_bench_dilithium_ntt(
                ama_dilithium_ntt_generic_ref, dispatch_table.dilithium_ntt,
                poly_seed, poly_scratch, zetas_bench, &generic_best, &simd_best);
            v.dilithium_ntt_regressed = bench_slot_regressed(simd_best, generic_best);
            if (v.dilithium_ntt_regressed) {
                /* Confirmation round, SIMD loop first. */
                int64_t simd_second = -1, generic_second = -1;
                dispatch_bench_dilithium_ntt(
                    dispatch_table.dilithium_ntt, ama_dilithium_ntt_generic_ref,
                    poly_seed, poly_scratch, zetas_bench, &simd_second, &generic_second);
                v.dilithium_ntt_regressed = bench_confirms_regression(
                    simd_best, generic_best, simd_second, generic_second);
                if (!v.dilithium_ntt_regressed) {
                    simd_best = simd_second;
                    generic_best = generic_second;
                }
            }
            v.dilithium_ntt_simd_ns    = simd_best;
            v.dilithium_ntt_generic_ns = generic_best;
        }

        /* ----- Slot 6: dilithium_invntt (inverse NTT) ----------------- */
        if (dispatch_table.dilithium_invntt != NULL) {
            int32_t poly_seed[256];
            int32_t poly_scratch[256];
            int32_t zetas_bench[256];
            for (int i = 0; i < 256; i++) {
                poly_seed[i]   = (int32_t)((i * 5119) & 0x7FFFFF);
                zetas_bench[i] = (int32_t)((i * 7919) & 0x7FFFFF);
            }

            int64_t generic_best = -1, simd_best = -1;
            dispatch_bench_dilithium_ntt(
                ama_dilithium_invntt_generic_ref, dispatch_table.dilithium_invntt,
                poly_seed, poly_scratch, zetas_bench, &generic_best, &simd_best);
            v.dilithium_invntt_regressed = bench_slot_regressed(simd_best, generic_best);
            if (v.dilithium_invntt_regressed) {
                /* Confirmation round, SIMD loop first. */
                int64_t simd_second = -1, generic_second = -1;
                dispatch_bench_dilithium_ntt(
                    dispatch_table.dilithium_invntt, ama_dilithium_invntt_generic_ref,
                    poly_seed, poly_scratch, zetas_bench, &simd_second, &generic_second);
                v.dilithium_invntt_regressed = bench_confirms_regression(
                    simd_best, generic_best, simd_second, generic_second);
                if (!v.dilithium_invntt_regressed) {
                    simd_best = simd_second;
                    generic_best = generic_second;
                }
            }
            v.dilithium_invntt_simd_ns    = simd_best;
            v.dilithium_invntt_generic_ns = generic_best;
        }
#endif /* AMA_USE_NATIVE_PQC */
    } /* end of bench block (cache miss + autotune enabled) */

    if (!autotune_disabled) {
        /* Apply per-slot verdicts.  Each block reverts at most one slot
         * group; the keccak group carries the carved-out lockstep tie
         * for kyber_poly_{add,sub,reduce} described above. */
        if (v.keccak_regressed) {
            /* Fall to the intermediate tier ONLY if it was measured and did
             * not itself regress.  Without this the revert installed
             * `pre_sve2_keccak` unmeasured, so on an SVE2 host the remedy for
             * a regression could be a larger regression — and the ">10 %"
             * guarantee this phase advertises did not hold in the one
             * configuration where a fallback tier exists at all.  On a
             * NEON-only host there is no distinct intermediate tier and this
             * reduces to the previous behaviour: straight to the scalar
             * baseline.  The decision is keccak_single_revert_target(), the
             * helper slot 2's bench baseline is taken from as well. */
            dispatch_table.keccak_f1600 = keccak_single_revert_target(
                &v, dispatch_table.keccak_f1600, pre_sve2_keccak);
            /* kyber_poly_{add,sub,reduce} — share the SVE2 codegen tier */
            if (pre_sve2_kyber_poly_add != dispatch_table.kyber_poly_add) {
                dispatch_table.kyber_poly_add = pre_sve2_kyber_poly_add;
            }
            if (pre_sve2_kyber_poly_sub != dispatch_table.kyber_poly_sub) {
                dispatch_table.kyber_poly_sub = pre_sve2_kyber_poly_sub;
            }
            if (pre_sve2_kyber_poly_reduce != dispatch_table.kyber_poly_reduce) {
                dispatch_table.kyber_poly_reduce = pre_sve2_kyber_poly_reduce;
            }
        }

        if (v.keccak_x4_regressed) {
            dispatch_table.keccak_f1600_x4 = ama_keccak_f1600_x4_generic;
        }

        if (v.kyber_ntt_regressed)        dispatch_table.kyber_ntt        = NULL;
        if (v.kyber_invntt_regressed)     dispatch_table.kyber_invntt     = NULL;
        if (v.dilithium_ntt_regressed)    dispatch_table.dilithium_ntt    = NULL;
        if (v.dilithium_invntt_regressed) dispatch_table.dilithium_invntt = NULL;

        if (dispatch_verbose()) {
            fprintf(stderr,
                "[AMA Dispatch] Auto-tune verdicts (regressed=1 reverted): "
                "keccak=%d (simd=%lld ns vs generic=%lld ns), "
                "keccak_fallback=%d (tier=%lld ns vs generic=%lld ns; "
                "-1 = no distinct intermediate tier on this host), "
                "keccak_x4=%d (simd=%lld ns vs generic=%lld ns), "
                "kyber_ntt=%d (simd=%lld ns vs generic=%lld ns), "
                "kyber_invntt=%d (simd=%lld ns vs generic=%lld ns), "
                "dilithium_ntt=%d (simd=%lld ns vs generic=%lld ns), "
                "dilithium_invntt=%d (simd=%lld ns vs generic=%lld ns)%s\n",
                v.keccak_regressed,        (long long)v.keccak_simd_ns,        (long long)v.keccak_generic_ns,
                v.keccak_fallback_regressed, (long long)v.keccak_fallback_ns,  (long long)v.keccak_fallback_generic_ns,
                v.keccak_x4_regressed,     (long long)v.keccak_x4_simd_ns,     (long long)v.keccak_x4_generic_ns,
                v.kyber_ntt_regressed,     (long long)v.kyber_ntt_simd_ns,     (long long)v.kyber_ntt_generic_ns,
                v.kyber_invntt_regressed,  (long long)v.kyber_invntt_simd_ns,  (long long)v.kyber_invntt_generic_ns,
                v.dilithium_ntt_regressed, (long long)v.dilithium_ntt_simd_ns, (long long)v.dilithium_ntt_generic_ns,
                v.dilithium_invntt_regressed, (long long)v.dilithium_invntt_simd_ns, (long long)v.dilithium_invntt_generic_ns,
                cache_hit ? " (from cache)" : "");
        }

        /* Save the verdict to the cache file (opt-in, miss-only).  Skip
         * on cache hit so a re-init doesn't keep rewriting the same
         * bytes; skip if AMA_DISPATCH_CACHE_FILE is unset or refused
         * by dispatch_env_is_safe() (privileged process);
         * `cache_dfd >= 0` already encodes both checks. */
        if (!cache_hit && cache_dfd >= 0) {
            if (dispatch_cache_save_at(cache_dfd, cache_base, fingerprint, &v) == 0) {
                if (dispatch_verbose())
                    fprintf(stderr, "[AMA Dispatch] Auto-tune verdict cached to '%s'\n",
                            cache_display);
            } else if (dispatch_verbose()) {
                fprintf(stderr, "[AMA Dispatch] Auto-tune verdict NOT cached to '%s' "
                                "(refused or failed; the next process re-benches)\n",
                        cache_display);
            }
        }
    } else if (autotune_disabled && dispatch_verbose()) {
        fprintf(stderr,
            "[AMA Dispatch] Auto-tune: disabled via AMA_DISPATCH_NO_AUTOTUNE=1\n");
    }
    if (cache_dfd >= 0) close(cache_dfd);
#endif /* !_WIN32 */

    if (dispatch_verbose()) {
        fprintf(stderr, "[AMA Dispatch] keccak_f1600 -> %s\n",
                dispatch_table.keccak_f1600 == ama_keccak_f1600_generic
                    ? "generic (portable scalar)"
                    : (dispatch_table.keccak_f1600 == keccak_scalar_baseline
                        ? "scalar (BMI1/BMI2)"
                        : "SIMD"));
        fprintf(stderr, "[AMA Dispatch] kyber_ntt    -> %s\n",
                dispatch_table.kyber_ntt ? "SIMD" : "generic (inline)");
        fprintf(stderr, "[AMA Dispatch] kyber_poly_* -> %s\n",
                (dispatch_table.kyber_poly_add &&
                 dispatch_table.kyber_poly_sub &&
                 dispatch_table.kyber_poly_reduce)
                    ? "SIMD (add/sub/reduce)"
                    : "scalar (inline)");
        fprintf(stderr, "[AMA Dispatch] dil_ntt      -> %s\n",
                dispatch_table.dilithium_ntt ? "SIMD" : "generic (inline)");
        fprintf(stderr, "[AMA Dispatch] chacha20_x8 -> %s\n",
                dispatch_table.chacha20_block_x8 ? "SIMD" : "scalar");
        fprintf(stderr, "[AMA Dispatch] argon2_g     -> %s\n",
                dispatch_table.argon2_g ? "SIMD" : "scalar");
        fprintf(stderr, "[AMA Dispatch] x25519_x4    -> %s\n",
                dispatch_table.x25519_x4 ? "SIMD (AVX2 4-way)" : "scalar (4× sequential)");
        /* Ed25519 is not a dispatch-table slot: the field backend is a
         * build/override choice and the Niels-select fold is decided in
         * the group code from the CPU.  Report what those two say, so the
         * wiring line is true rather than "no SIMD" while the AVX2 fold
         * runs on every AVX2 host. */
        fprintf(stderr, "[AMA Dispatch] ed25519      -> %s field backend, %s niels-select fold\n",
                ama_ed25519_active_backend(), ama_ed25519_active_fold());
    }

    /* AMA_DISPATCH_ONLY filtering (audit Issue 3 close-out).  Runs
     * AFTER the auto-tune verdict and BEFORE the test snapshot, so:
     *   - dudect sees the requested slot in isolation (every other
     *     SIMD kernel is back at scalar fallback).
     *   - the test snapshot below captures the post-filter state, so
     *     ama_test_force_*_scalar / ama_test_restore_* round-trip
     *     to the actually-active slot rather than to a pre-filter
     *     state the test process never observed. */
    {
        const char *only = dispatch_getenv("AMA_DISPATCH_ONLY");
        if (only && only[0]) {
            /* Status-enum return + out-parameter for the resolved
             * label.  Lets the caller emit exactly one diagnostic
             * per outcome (Copilot review #323 round 2 follow-up):
             * HONORED       — verbose-gated info line only.
             * UNRECOGNISED  — one stderr ERROR with the slot inventory.
             * UNSUPPORTED   — one stderr ERROR naming the slot.
             * No outcome produces two stderr lines, satisfying the
             * "single clear error" contract in
             * include/ama_dispatch.h. */
            const char *resolved = NULL;
            apply_dispatch_only_result_t r = apply_dispatch_only(only, &resolved);
            switch (r) {
            case AMA_DISPATCH_ONLY_HONORED:
                dispatch_active_slot_label = resolved;
                if (dispatch_verbose())
                    fprintf(stderr,
                        "[AMA Dispatch] AMA_DISPATCH_ONLY='%s' honored — "
                        "every other slot is scalar fallback.\n", resolved);
                break;
            case AMA_DISPATCH_ONLY_UNRECOGNISED:
                /* Built from AMA_DISPATCH_ONLY_SLOTS rather than a
                 * hand-written string so the advertised inventory and the
                 * one apply_dispatch_only() tests against cannot disagree.
                 * Still one diagnostic: no newline until the tail. */
                fprintf(stderr,
                    "[AMA Dispatch] ERROR: AMA_DISPATCH_ONLY='%s' is not a "
                    "recognised slot name.  Known slots: ", only);
                for (const char *const *p = AMA_DISPATCH_ONLY_SLOTS;
                     *p != NULL; ++p) {
                    fprintf(stderr, "%s%s", (p == AMA_DISPATCH_ONLY_SLOTS)
                                            ? "" : ", ", *p);
                }
                fprintf(stderr,
                    ".  Dispatch left at scalar fallback; "
                    "ama_dispatch_active_slot() will report "
                    "\"all-default-dispatch\".\n");
                break;
            case AMA_DISPATCH_ONLY_UNSUPPORTED:
                fprintf(stderr,
                    "[AMA Dispatch] ERROR: AMA_DISPATCH_ONLY='%s' is "
                    "recognised, but the required CPU feature is not "
                    "present on this host (or the build did not compile "
                    "the kernel).  Dispatch left at scalar fallback; "
                    "ama_dispatch_active_slot() will report "
                    "\"all-default-dispatch\".\n", only);
                break;
            }
        }
    }

#ifdef AMA_TESTING_MODE
    /* Snapshot post-init dispatch state for ama_test_restore_*_avx2().
     * Captures the actual choices the dispatcher made — including any
     * env-var opt-outs (AMA_DISPATCH_NO_*_AVX2 / AMA_DISPATCH_ONLY)
     * and the auto-tune verdict — so that "restore" returns to that
     * state rather than blindly re-enabling AVX2. */
    dispatch_table_post_init = dispatch_table;
#endif

    dispatch_seal();
}

/* ============================================================================
 * Public API
 * ============================================================================ */

void ama_dispatch_init(void) {
    AMA_DISPATCH_CALL_ONCE(dispatch_once_flag, dispatch_init_internal);
}

const char *ama_impl_level_name(ama_impl_level_t level) {
    switch (level) {
        case AMA_IMPL_GENERIC: return "Generic C";
        case AMA_IMPL_AVX2:    return "AVX2";
        case AMA_IMPL_AVX512:  return "AVX-512";
        case AMA_IMPL_NEON:    return "ARM NEON";
        case AMA_IMPL_SVE2:    return "ARM SVE2";
        default:               return "Unknown";
    }
}

/**
 * Returns dispatch info for logging and benchmarking.
 * Caller must call ama_dispatch_init() first (or this does it lazily).
 */
const ama_dispatch_info_t *ama_get_dispatch_info(void) {
    ama_dispatch_init();
    return &dispatch_info;
}

/**
 * Returns the dispatch function pointer table.
 * Calls ama_dispatch_init() internally if not already initialized.
 */
const ama_dispatch_table_t *ama_get_dispatch_table(void) {
    ama_dispatch_init();
    return &dispatch_table;
}

#ifdef AMA_TESTING_MODE
#include "../internal/ama_testing_exports.h"

/* Test-only canonical surface for tests/c/test_dispatch_cache_file.c. */
const char *dispatch_cache_path_sanitize_for_tests(const char *path);
const char *dispatch_cache_path_sanitize_for_tests(const char *path) {
    static char canonical[AMA_DISPATCH_PATH_MAX];
    char dir[AMA_DISPATCH_PATH_MAX];
    char base[AMA_DISPATCH_PATH_MAX];
    if (dispatch_cache_path_split(path, dir, sizeof(dir), base, sizeof(base)) != 0) {
        return NULL;
    }
    int wrote;
    if (strcmp(dir, "/") == 0) {
        wrote = snprintf(canonical, sizeof(canonical), "/%s", base);
    } else {
        wrote = snprintf(canonical, sizeof(canonical), "%s/%s", dir, base);
    }
    if (wrote < 0 || (size_t)wrote >= sizeof(canonical)) return NULL;
    return canonical;
}

/* 1 iff a kernel other than the scalar baseline held the single-state Keccak
 * slot when the auto-tune phase began -- i.e. iff the slot-1 bench had a SIMD
 * kernel to judge, and so, with auto-tune enabled and no cache hit, iff it
 * must have run and written positive keccak_simd_ns / keccak_generic_ns.
 *
 * tests/c/test_dispatch_cache_file.c reads it to decide which of the two
 * admissible timing states applies instead of accepting either on every host.
 * Without it that test passed with the bench gate forced shut on a NEON host
 * (both timings -1, the "not measured" sentinel) and with it forced open on
 * an x86-64 host that has no SIMD single-state Keccak (both positive).
 * Declared in src/c/internal/ama_testing_exports.h. */
int ama_test_keccak_simd_before_autotune(void) {
    ama_dispatch_init();
    return dispatch_keccak_pre_autotune != NULL
        && dispatch_keccak_pre_autotune != keccak_scalar_baseline;
}

/* ============================================================================
 * Test-only dispatch overrides.
 *
 * These symbols are compiled ONLY for the ama_cryptography_test library
 * (see CMakeLists.txt). They allow the C test harness to force the
 * scalar fallback path for a specific algorithm, enabling byte-for-byte
 * cross-verification between the SIMD and scalar implementations in a
 * single test process.
 *
 * NEVER expose these in the installable shared/static library — they
 * would be a dispatch-correctness footgun in production.
 *
 * Prototypes declared here (rather than in a public header) so the
 * symbols are visible only to the AMA_TESTING_MODE compilation unit
 * and to test C files that forward-declare them inline.
 * ============================================================================ */

void ama_test_force_argon2_g_scalar(void);
void ama_test_force_x25519_x4_scalar(void);
void ama_test_force_aes_gcm_scalar(void);
void ama_test_force_keccak_f1600_scalar(void);
void ama_test_force_kyber_ntt_scalar(void);
void ama_test_force_dilithium_ntt_scalar(void);
void ama_test_restore_argon2_g_avx2(void);
void ama_test_restore_x25519_x4_avx2(void);
void ama_test_restore_aes_gcm(void);
void ama_test_restore_keccak_f1600(void);
void ama_test_restore_kyber_ntt(void);
void ama_test_restore_dilithium_ntt(void);

void ama_test_force_argon2_g_scalar(void) {
    ama_dispatch_init();
    dispatch_table.argon2_g = NULL;
}

void ama_test_force_x25519_x4_scalar(void) {
    ama_dispatch_init();
    dispatch_table.x25519_x4 = NULL;
}

/* Force the generic-C AES-GCM scalar reference (src/c/ama_aes_gcm.c)
 * by NULLing the dispatch slot.  When the public
 * ama_aes256_gcm_encrypt / ama_aes256_gcm_decrypt are called with the
 * slot NULL, the generic implementation in ama_aes_gcm.c runs inline
 * instead of forwarding to the SIMD kernel.  Used by
 * test_aes_gcm_neon_equiv.c and test_aes_gcm_scalar_kat.c to obtain a
 * NON-DISPATCHED scalar ground truth, which is what makes the
 * byte-identity comparison meaningful — Copilot review #3249188280.
 * (This comment previously also credited "the VAES/AVX2 equivalence
 * tests"; test_aes_gcm_vaes_equiv.c does not reference this hook and
 * compares the VAES kernel against the AVX2 AES-NI reference, so it
 * never exercises the scalar tier.)  Restore via ama_test_restore_aes_gcm(). */
void ama_test_force_aes_gcm_scalar(void) {
    ama_dispatch_init();
    dispatch_table.aes_gcm_encrypt = NULL;
    dispatch_table.aes_gcm_decrypt = NULL;
}

/* Force the generic-C Keccak-f[1600] scalar reference by reverting the
 * single-state pointer to ama_keccak_f1600_generic.  The x4 pointer
 * is kept on the (typically faster) installed kernel because the x4
 * scalar fallback simply invokes the single-state pointer 4 times —
 * NULLing the single-state pointer already routes the x4 call to the
 * generic path via the dispatch contract documented in
 * include/ama_dispatch.h. */
void ama_test_force_keccak_f1600_scalar(void) {
    ama_dispatch_init();
    dispatch_table.keccak_f1600 = ama_keccak_f1600_generic;
}

/* Force the generic-C Kyber NTT path by NULLing the SIMD pointers.
 * ama_kyber.c's NULL-check then dispatches to its inline scalar
 * NTT/inverse-NTT/pointwise implementations.  Also NULLs the
 * kyber_poly_{add,sub,reduce} slots: after this hook fires, the
 * scalar inline fallbacks inside `poly_add` / `poly_sub` /
 * `poly_reduce` are exercised end-to-end by every Kyber test that
 * subsequently runs, which is the production behaviour on any host
 * that lacks an SVE2 wiring for these slots.  Paired with
 * `ama_test_restore_kyber_ntt()` below. */
void ama_test_force_kyber_ntt_scalar(void) {
    ama_dispatch_init();
    dispatch_table.kyber_ntt = NULL;
    dispatch_table.kyber_invntt = NULL;
    dispatch_table.kyber_pointwise = NULL;
    dispatch_table.kyber_poly_add = NULL;
    dispatch_table.kyber_poly_sub = NULL;
    dispatch_table.kyber_poly_reduce = NULL;
    dispatch_table.kyber_poly_tomont = NULL;
    dispatch_table.kyber_poly_normalize = NULL;
}

/* Force the generic-C Dilithium NTT path by NULLing the SIMD
 * pointers.  ama_dilithium.c's NULL-check then dispatches to its
 * inline scalar NTT/inverse-NTT/pointwise implementations. */
void ama_test_force_dilithium_ntt_scalar(void) {
    ama_dispatch_init();
    dispatch_table.dilithium_ntt = NULL;
    dispatch_table.dilithium_invntt = NULL;
    dispatch_table.dilithium_pointwise = NULL;
    dispatch_table.dilithium_poly_add = NULL;
    dispatch_table.dilithium_poly_sub = NULL;
    dispatch_table.dilithium_poly_reduce = NULL;
    dispatch_table.dilithium_poly_caddq = NULL;
    dispatch_table.dilithium_poly_chknorm = NULL;
    dispatch_table.dilithium_poly_power2round = NULL;
    dispatch_table.dilithium_poly_decompose = NULL;
    dispatch_table.dilithium_poly_use_hint = NULL;
}

void ama_test_force_x25519_x4_avx2(void);
void ama_test_force_x25519_x4_avx2(void) {
    /* Test-only: wires the AVX2 4-way kernel into the dispatch table
     * unconditionally so tests can verify the SIMD path even when
     * `AMA_DISPATCH_USE_X25519_AVX2` is not set in the environment.
     * Safe to call only when the host actually supports AVX2 — which
     * is what `dispatch_info.x25519 >= AMA_IMPL_AVX2` gates on.  No-op
     * on hosts without AVX2 (the kernel symbol still exists but
     * `ama_x25519_scalarmult_x4_avx2` would crash on a non-AVX2 CPU,
     * so the dispatch level guard is mandatory).
     *
     * On builds without `AMA_HAVE_AVX2_IMPL` (non-x86-64 hosts,
     * `-DAMA_ENABLE_AVX2=OFF`, MSVC builds where the AVX2 sources
     * aren't compiled in), the symbol `ama_x25519_scalarmult_x4_avx2`
     * is neither declared nor defined, so referencing it would fail
     * to compile.  Keep this hook available on every build as a
     * compile-clean no-op — non-AVX2 test binaries can still call
     * `ama_test_force_x25519_x4_scalar()` / restore counterparts
     * without conditional compilation at the call site. */
    ama_dispatch_init();
#ifdef AMA_HAVE_AVX2_IMPL
    if (dispatch_info.x25519 >= AMA_IMPL_AVX2)
        dispatch_table.x25519_x4 = ama_x25519_scalarmult_x4_avx2;
#endif
}

/* Restore the function pointer to its post-dispatch_init value (which
 * reflects: detected ISA support, AMA_DISPATCH_NO_*_AVX2 env opt-outs,
 * and the SHA-3 auto-tune verdict). This makes the test hooks
 * round-trip cleanly with the env opt-outs the production library
 * already exposes — a test that does:
 *
 *     setenv("AMA_DISPATCH_NO_ARGON2_AVX2", "1", 1);
 *     ama_argon2id(...);            // scalar (env opt-out)
 *     ama_test_force_argon2_g_scalar();
 *     ama_argon2id(...);            // scalar (test hook)
 *     ama_test_restore_argon2_g_avx2();
 *     ama_argon2id(...);            // STILL scalar (env opt-out
 *                                   // remembered from init snapshot)
 *
 * gets predictable behavior, which is what the reviewer asked for. */
void ama_test_restore_argon2_g_avx2(void) {
    ama_dispatch_init();
    dispatch_table.argon2_g = dispatch_table_post_init.argon2_g;
}

void ama_test_restore_x25519_x4_avx2(void) {
    ama_dispatch_init();
    dispatch_table.x25519_x4 = dispatch_table_post_init.x25519_x4;
}

/* Restore the post-init dispatch state for the families forced to
 * scalar by the new test hooks above.  Snapshot semantics mirror the
 * argon2 / chacha20 / x25519 restores: returns to the choices the
 * dispatcher actually made at init (respecting env opt-outs and the
 * auto-tune verdict). */
void ama_test_restore_aes_gcm(void) {
    ama_dispatch_init();
    dispatch_table.aes_gcm_encrypt = dispatch_table_post_init.aes_gcm_encrypt;
    dispatch_table.aes_gcm_decrypt = dispatch_table_post_init.aes_gcm_decrypt;
}

void ama_test_restore_keccak_f1600(void) {
    ama_dispatch_init();
    dispatch_table.keccak_f1600 = dispatch_table_post_init.keccak_f1600;
}

void ama_test_restore_kyber_ntt(void) {
    ama_dispatch_init();
    dispatch_table.kyber_ntt = dispatch_table_post_init.kyber_ntt;
    dispatch_table.kyber_invntt = dispatch_table_post_init.kyber_invntt;
    dispatch_table.kyber_pointwise = dispatch_table_post_init.kyber_pointwise;
    dispatch_table.kyber_poly_add = dispatch_table_post_init.kyber_poly_add;
    dispatch_table.kyber_poly_sub = dispatch_table_post_init.kyber_poly_sub;
    dispatch_table.kyber_poly_reduce = dispatch_table_post_init.kyber_poly_reduce;
    dispatch_table.kyber_poly_tomont = dispatch_table_post_init.kyber_poly_tomont;
    dispatch_table.kyber_poly_normalize = dispatch_table_post_init.kyber_poly_normalize;
}

void ama_test_restore_dilithium_ntt(void) {
    ama_dispatch_init();
    dispatch_table.dilithium_ntt = dispatch_table_post_init.dilithium_ntt;
    dispatch_table.dilithium_invntt = dispatch_table_post_init.dilithium_invntt;
    dispatch_table.dilithium_pointwise = dispatch_table_post_init.dilithium_pointwise;
    dispatch_table.dilithium_poly_add = dispatch_table_post_init.dilithium_poly_add;
    dispatch_table.dilithium_poly_sub = dispatch_table_post_init.dilithium_poly_sub;
    dispatch_table.dilithium_poly_reduce = dispatch_table_post_init.dilithium_poly_reduce;
    dispatch_table.dilithium_poly_caddq = dispatch_table_post_init.dilithium_poly_caddq;
    dispatch_table.dilithium_poly_chknorm = dispatch_table_post_init.dilithium_poly_chknorm;
    dispatch_table.dilithium_poly_power2round = dispatch_table_post_init.dilithium_poly_power2round;
    dispatch_table.dilithium_poly_decompose = dispatch_table_post_init.dilithium_poly_decompose;
    dispatch_table.dilithium_poly_use_hint = dispatch_table_post_init.dilithium_poly_use_hint;
}

/* Test-only access to the Keccak auto-tune decisions for
 * tests/c/test_dispatch_keccak_revert_target.c.  The configuration they
 * serve — slot 1 benched and regressed while a 4-way SIMD kernel is wired —
 * exists on no shipped host (x86-64 has no single-state SIMD Keccak, so slot
 * 1 is never benched there; AArch64 has no 4-way kernel, so slot 2 is never
 * benched there), so the decisions are driven here with a synthesised
 * verdict and caller-supplied kernels instead of by a real init.  Neither
 * hook touches the dispatch table.  Each returns 0 on Windows, where the
 * auto-tune phase is compiled out. */
int ama_test_keccak_scalar_baseline(ama_keccak_f1600_fn *out);
int ama_test_keccak_single_revert_target(int keccak_regressed, int fallback_regressed,
                                         long long fallback_ns, ama_keccak_f1600_fn top,
                                         ama_keccak_f1600_fn fallback,
                                         ama_keccak_f1600_fn *out);
int ama_test_keccak_x4_autotune(int keccak_regressed, int fallback_regressed,
                                long long fallback_ns, ama_keccak_f1600_x4_fn x4,
                                ama_keccak_f1600_fn top, ama_keccak_f1600_fn fallback);

int ama_test_keccak_scalar_baseline(ama_keccak_f1600_fn *out) {
    ama_dispatch_init();
    *out = keccak_scalar_baseline;
    return 1;
}

#if !defined(_WIN32)
static void dispatch_test_verdict(dispatch_autotune_verdicts_t *v, int keccak_regressed,
                                  int fallback_regressed, long long fallback_ns) {
    memset(v, 0, sizeof(*v));  // PUBLIC-DATA: v — synthesised test verdict (PUBLIC; no secret material)
    v->keccak_regressed = keccak_regressed;
    v->keccak_fallback_regressed = fallback_regressed;
    v->keccak_fallback_ns = (int64_t)fallback_ns;
    v->keccak_x4_simd_ns = -1;
    v->keccak_x4_generic_ns = -1;
}
#endif

int ama_test_keccak_single_revert_target(int keccak_regressed, int fallback_regressed,
                                         long long fallback_ns, ama_keccak_f1600_fn top,
                                         ama_keccak_f1600_fn fallback,
                                         ama_keccak_f1600_fn *out) {
#if !defined(_WIN32)
    dispatch_autotune_verdicts_t v;
    ama_dispatch_init();
    dispatch_test_verdict(&v, keccak_regressed, fallback_regressed, fallback_ns);
    *out = keccak_single_revert_target(&v, top, fallback);
    return 1;
#else
    (void)keccak_regressed; (void)fallback_regressed; (void)fallback_ns;
    (void)top; (void)fallback; (void)out;
    return 0;
#endif
}

/* Runs the real slot-2 bench (dispatch_autotune_keccak_x4) with the given
 * kernels; the test observes which single-state kernel it used as the
 * baseline by counting calls in its own stand-ins. */
int ama_test_keccak_x4_autotune(int keccak_regressed, int fallback_regressed,
                                long long fallback_ns, ama_keccak_f1600_x4_fn x4,
                                ama_keccak_f1600_fn top, ama_keccak_f1600_fn fallback) {
#if !defined(_WIN32)
    dispatch_autotune_verdicts_t v;
    ama_dispatch_init();
    dispatch_test_verdict(&v, keccak_regressed, fallback_regressed, fallback_ns);
    dispatch_autotune_keccak_x4(&v, x4, top, fallback);
    return 1;
#else
    (void)keccak_regressed; (void)fallback_regressed; (void)fallback_ns;
    (void)x4; (void)top; (void)fallback;
    return 0;
#endif
}
#endif /* AMA_TESTING_MODE */

/**
 * Prints dispatch info to stderr (for diagnostics / benchmark output).
 */
/* Defined below, next to ama_aes_gcm_active_backend which shares it. */
static const char *aes_gcm_installed_backend(void);

void ama_print_dispatch_info(void) {
    const ama_dispatch_info_t *info = ama_get_dispatch_info();

    /* The rows below are the DETECTED tiers, which is what
     * ama_dispatch_info_t holds — not the kernels that ended up wired.  The
     * banner says so, because a diagnostic that reads as "what ran" and is
     * not is worse than no diagnostic: on a host where an ISA-bundle gate
     * fails, or under AMA_DISPATCH_ONLY, or after an auto-tune revert, a row
     * here can say AVX2 while the table holds the portable path.  See
     * include/ama_dispatch.h for the five divergences and for the accessors
     * that report the wiring. */
    fprintf(stderr, "\n");
    fprintf(stderr, "╔══════════════════════════════════════════════╗\n");
    fprintf(stderr, "║  AMA Cryptography SIMD Dispatch — DETECTED   ║\n");
    fprintf(stderr, "║  capability tiers, not the wired kernels     ║\n");
    fprintf(stderr, "╠══════════════════════════════════════════════╣\n");
    fprintf(stderr, "║  Architecture:       %-24s║\n", info->arch_name);
    fprintf(stderr, "║  SHA-3/Keccak:       %-24s║\n", ama_impl_level_name(info->sha3));
    fprintf(stderr, "║  ML-KEM-1024:        %-24s║\n", ama_impl_level_name(info->kyber));
    fprintf(stderr, "║  ML-DSA-65:          %-24s║\n", ama_impl_level_name(info->dilithium));
    fprintf(stderr, "║  SPHINCS+-256f:      %-24s║\n", ama_impl_level_name(info->sphincs));
    fprintf(stderr, "║  AES-256-GCM:        %-24s║\n", ama_impl_level_name(info->aes_gcm));
    /* ...and, for this row only, the kernel that is actually WIRED.
     *
     * The banner above is accurate — every row here is a detected capability
     * tier — but for AES-GCM the gap between the tier and the wiring is the
     * one an operator most often needs to close, and it is the widest.
     * Measured on the tree as it stood before the AES-NI gating fix, built at
     * -DAMA_ENABLE_AVX2=OFF: this row read "AVX2" (correctly, as a CPU tier)
     * while AES-256-GCM ran the portable bitsliced path at 2.9 MB/s, against
     * 2204.5 MB/s once the hardware kernel was installed — 760x, invisible
     * from the report because the tier had not changed.
     *
     * `ama_aes_gcm_active_backend()` has always been able to answer this by
     * comparing the installed function pointer; the report simply never asked
     * it.  Its own line, rather than sharing this one, so the row above keeps
     * meaning exactly what its neighbours mean and the frame stays aligned for
     * the longest label ("bitsliced-software", 18 characters). */
    fprintf(stderr, "║    wired backend:    %-24s║\n", aes_gcm_installed_backend());
    fprintf(stderr, "║  Ed25519:            %-24s║\n", ama_impl_level_name(info->ed25519));
    fprintf(stderr, "║  ChaCha20-Poly1305:  %-24s║\n", ama_impl_level_name(info->chacha20poly1305));
    fprintf(stderr, "║  Argon2:             %-24s║\n", ama_impl_level_name(info->argon2));
    /* Annotate the X25519 4-way row when capability is detected but the
     * kernel pointer is NULL — i.e., the dispatcher saw AVX2+ but the
     * `AMA_DISPATCH_USE_X25519_AVX2=1` opt-in wasn't tripped, so the
     * batch path falls back to four sequential scalar ladders.  Without
     * this annotation an external reader sees "AVX2" here and concludes
     * the SIMD kernel is on, which is the obvious confused-bug-report
     * source. */
    {
        const char *x25519_label;
        char x25519_buf[24];
#ifdef AMA_HAVE_AVX2_IMPL
        /* On builds where the AVX2 4-way kernel TU was actually
         * compiled in, the `(opt-in, off)` suffix is meaningful: the
         * symbol exists, the dispatcher can wire it via
         * `AMA_DISPATCH_USE_X25519_AVX2=1`, and the user has a
         * concrete path to enable the kernel.  Annotate the row so
         * external readers don't conclude the SIMD path is on by
         * default (Copilot Review 2026-04 — the obvious
         * confused-bug-report source).  On non-AMA_HAVE_AVX2_IMPL
         * builds (-DAMA_ENABLE_AVX2=OFF, non-x86-64 hosts, MSVC
         * without the AVX2 sources), `dispatch_table.x25519_x4` is
         * also NULL, but for a different reason — the kernel TU was
         * never compiled — so the opt-in is not actually available
         * and the annotation would mislead the reader into thinking
         * a build-time-decided absence is a runtime-toggleable one.
         * Drop the suffix in that case (the bare `AMA_IMPL_GENERIC`
         * label `info->x25519` will hold matches reality: there's no
         * AVX2 kernel for X25519 in this binary, period). */
        if (info->x25519 >= AMA_IMPL_AVX2 && dispatch_table.x25519_x4 == NULL) {
            snprintf(x25519_buf, sizeof(x25519_buf), "%s (opt-in, off)",
                     ama_impl_level_name(info->x25519));
            x25519_label = x25519_buf;
        } else {
            x25519_label = ama_impl_level_name(info->x25519);
        }
#else
        (void)x25519_buf;
        x25519_label = ama_impl_level_name(info->x25519);
#endif
        fprintf(stderr, "║  X25519 4-way:       %-24s║\n", x25519_label);
    }
    fprintf(stderr, "╚══════════════════════════════════════════════╝\n");
    fprintf(stderr, "\n");
}

/* ============================================================================
 * AES-GCM backend introspection (audit Issue 5 / INVARIANT-20)
 *
 * Identifies which AES-GCM kernel the runtime dispatcher actually
 * selected on the current host.  Recognition order matches the
 * dispatch_init_internal() selection order above:
 *
 *   1. VAES + VPCLMULQDQ YMM kernel  -> "vaes-avx2"
 *   2. AVX2 AES-NI + PCLMULQDQ       -> "aes-ni-pclmul"
 *   3. NEON + ARMv8 crypto AES+PMULL -> "arm-aes-pmull"
 *   4. compile-time bitsliced S-box  -> "bitsliced-software"
 *   5. compile-time table S-box      -> "table-insecure"
 *
 * 4 and 5 are mutually exclusive at compile time: AMA_AES_CONSTTIME
 * gates ama_aes_bitsliced.c into the build via CMakeLists.txt, and
 * the macro is checked in ama_aes_gcm.c::aes256_encrypt_block.  The
 * runtime check below derives the active path from the dispatcher's
 * function pointers when SIMD is wired in; otherwise it returns the
 * compile-time selection.
 *
 * The kernel pointer comparisons cross translation units, so the
 * compared symbol must have external linkage with the same name on
 * both sides — which it does (these are declared `extern` near the
 * top of this TU and defined as global functions in the AVX2 / NEON
 * source files).  No type-punning / dlsym is required. ============= */
/* The pointer comparison, with no ama_dispatch_init() call, so a caller that
 * is ITSELF inside the initialised path (ama_print_dispatch_info) can ask the
 * same question without re-entering init. */
static const char *aes_gcm_installed_backend(void) {
#ifdef AMA_HAVE_AVX2_IMPL
#if !defined(_MSC_VER)
    if (dispatch_table.aes_gcm_encrypt == ama_aes256_gcm_encrypt_vaes_avx2)
        return "vaes-avx2";
#endif
#endif
#ifdef AMA_HAVE_X86_AESNI_IMPL
    /* Under its own macro, not AVX2's: the AES-NI kernel now ships on every
     * x86 build, including ones with SIMD or AVX2 disabled, and a reporter
     * that could not see it would answer "bitsliced-software" while the
     * hardware path was installed. */
    if (dispatch_table.aes_gcm_encrypt == ama_aes256_gcm_encrypt_avx2)
        return "aes-ni-pclmul";
#endif
#ifdef AMA_HAVE_NEON_IMPL
#ifdef AMA_HAVE_NEON_CRYPTO_EXT_IMPL
    if (dispatch_table.aes_gcm_encrypt == ama_aes256_gcm_encrypt_neon)
#else
    if (0)
#endif
        return "arm-aes-pmull";
#endif
    /* Compile-time S-box selection — the SIMD dispatch table left
     * aes_gcm_encrypt at NULL because no hardware AES kernel was
     * detected, so the generic schoolbook GHASH + S-box path will
     * run.  Which S-box flavour that is, is fixed at compile time. */
#ifdef AMA_AES_CONSTTIME
    return "bitsliced-software";
#else
    /* INVARIANT-20: this path is only reachable when the build was
     * explicitly opted in via -DAMA_AES_TABLE_INSECURE=ON; the CMake
     * guardrail above fails configuration otherwise.  The returned
     * label is intentionally loud so an integration test that just
     * does `assert(strcmp(backend, "table-insecure") != 0)` will
     * catch a regression. */
    return "table-insecure";
#endif
}


const char *ama_aes_gcm_active_backend(void) {
    ama_dispatch_init();
    return aes_gcm_installed_backend();
}

/* ============================================================================
 * AMA_DISPATCH_ONLY introspection (audit Issue 3 close-out)
 *
 * Returns the slot label honored by `AMA_DISPATCH_ONLY=<slot>` at
 * init time, or `"all-default-dispatch"` if the env var was unset
 * OR set to a slot this host could not satisfy.  See the header
 * comment in include/ama_dispatch.h for the full slot inventory.
 * ============================================================================ */
const char *ama_dispatch_active_slot(void) {
    ama_dispatch_init();
    return dispatch_active_slot_label;
}
