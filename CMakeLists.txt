# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.15)

project(AmaCryptography
    VERSION 5.0.0
    DESCRIPTION "Quantum-Resistant Cryptographic Protection System"
    LANGUAGES C CXX
)

# GNU install-directory conventions: gives CMAKE_INSTALL_LIBDIR (lib vs lib64
# vs lib/<triplet>) and CMAKE_INSTALL_INCLUDEDIR so install destinations and
# the generated .pc track the host's multilib layout instead of a hardcoded
# `lib` a distro packager would otherwise have to patch (audit Low).
include(GNUInstallDirs)

# Build options
option(AMA_BUILD_SHARED "Build shared library" ON)
option(AMA_BUILD_STATIC "Build static library" ON)
option(AMA_BUILD_TESTS "Build test suite" ON)
option(AMA_BUILD_EXAMPLES "Build examples" ON)
option(AMA_ENABLE_SIMD "Enable SIMD optimizations" ON)
option(AMA_ENABLE_AVX2 "Enable AVX2 instructions" ON)
option(AMA_ENABLE_SANITIZERS "Enable address/undefined sanitizers" OFF)
option(AMA_ENABLE_LTO "Enable link-time optimization" ON)
option(AMA_USE_NATIVE_PQC "Enable native PQC implementations (ML-DSA-65, Kyber-1024, SPHINCS+)" ON)
option(AMA_AES_CONSTTIME "Use constant-time bitsliced AES S-box (eliminates cache-timing)" ON)
# INVARIANT-20 hardening (audit Issue 5):
# Disabling the constant-time AES S-box is only permitted when the build
# operator has acknowledged the cache-timing exposure by ALSO setting
# AMA_AES_TABLE_INSECURE=ON.  This makes the previously implicit
# "-DAMA_AES_CONSTTIME=OFF" footgun explicit so a downstream packager
# cannot silently ship the table-based path.  The runtime API
# `ama_aes_gcm_active_backend()` reports which backend (bitsliced,
# AES-NI, ARMv8 crypto, VAES-AVX2, or table) is actually selected at
# load time, so consumers can assert.
option(AMA_AES_TABLE_INSECURE
       "I acknowledge that -DAMA_AES_CONSTTIME=OFF builds the cache-timing-unsafe table S-box and accept the risk for this build (INVARIANT-20)"
       OFF)

# Kyber NTT/CPA diagnostic harness (printf-heavy, opt-in).  Default OFF —
# the production .so / .a never contains the ~600-line printf-emitting
# diagnostic block in ama_kyber.c.  Auto-enabled below when
# AMA_BUILD_TESTS=ON so test_kyber_cpa / test_kyber_debug continue to
# link against the symbols they extern-declare.  See ama_kyber.c
# "DEBUG / TEST FUNCTIONS" header comment for the threat-model
# rationale (Issue 7).
option(AMA_KYBER_BUILD_DIAGNOSTICS
       "Compile the printf-heavy Kyber NTT/CPA debug roundtrip block (default OFF; test-only)"
       OFF)

option(AMA_ENABLE_NATIVE_ARCH "Use -march=native for host-optimized builds" OFF)
option(AMA_ENABLE_DUDECT "Build dudect constant-time verification tests" OFF)
option(AMA_ENABLE_NEON "Enable ARM NEON optimizations (AArch64)" ON)
option(AMA_ENABLE_SVE2 "Enable ARM SVE2 optimizations (ARMv9)" OFF)
set(AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX "" CACHE STRING
    "Optional 32-byte Ed25519 public-key trust anchor for signed module-integrity verification")
if(AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX)
    string(LENGTH "${AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX}" _AMA_ANCHOR_HEX_LEN)
    if(NOT _AMA_ANCHOR_HEX_LEN EQUAL 64 OR
       NOT "${AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX}" MATCHES "^[0-9A-Fa-f]+$")
        message(FATAL_ERROR
            "AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX must be empty or exactly 64 hex characters")
    endif()
endif()

# AVX-512 SHA3 4-way kernel (PR C — 2026-04).  Off by default — does not
# perturb the existing matrix builds.  Enables the in-house AVX-512 VL
# Keccak-f[1600] ×4 kernel in src/c/avx512/ama_sha3_x4_avx512.c, which
# the dispatcher promotes to for the SHA3 slot when the runtime CPUID
# bundle (ama_cpuid_has_avx512_keccak()) passes.  AVX2 4-way remains
# the fallback when the bundle fails or when this flag is OFF.
option(AMA_ENABLE_AVX512 "Enable AVX-512 SHA3 4-way kernel (x86-64 only)" OFF)

# The secret-operand gate's adversarial build (dudect.yml, secret-operand-check;
# docs/constant-time-testing.md).  A test configuration, never a shipped one:
# the library computes the same bytes, slower.  The flags and the reason are
# where the option is applied, below the release flags.
option(AMA_CT_ADVERSARIAL_CODEGEN
    "Test-only (clang; x86-64 or AArch64): every select the compiler forms is emitted as a branch"
    OFF)

# INVARIANT-8: Minimum compiler versions for correct constant-time code
# generation and SIMD intrinsics.  Reference build: ubuntu:22.04 + GCC 12.
# Default: FATAL_ERROR on non-compliant toolchains.
# Opt-out: -DAMA_ALLOW_UNVERIFIED_TOOLCHAIN=ON to downgrade to WARNING.
option(AMA_ALLOW_UNVERIFIED_TOOLCHAIN
    "Allow builds with unverified compiler versions (overrides INVARIANT-8 FATAL_ERROR)" OFF)

if(AMA_ALLOW_UNVERIFIED_TOOLCHAIN)
    set(_AMA_INV8_SEVERITY WARNING)
else()
    set(_AMA_INV8_SEVERITY FATAL_ERROR)
endif()

if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    if(CMAKE_C_COMPILER_VERSION VERSION_LESS "12")
        message(${_AMA_INV8_SEVERITY}
            "GCC ${CMAKE_C_COMPILER_VERSION} detected. "
            "GCC >= 12 is required for reliable constant-time code generation "
            "and full AVX2/NEON intrinsic support (INVARIANT-8). "
            "Set -DAMA_ALLOW_UNVERIFIED_TOOLCHAIN=ON to override.")
    endif()
elseif(CMAKE_C_COMPILER_ID MATCHES "Clang|AppleClang")
    if(CMAKE_C_COMPILER_VERSION VERSION_LESS "15")
        message(${_AMA_INV8_SEVERITY}
            "Clang ${CMAKE_C_COMPILER_VERSION} detected. "
            "Clang >= 15 is required for reliable constant-time code generation "
            "(INVARIANT-8). "
            "Set -DAMA_ALLOW_UNVERIFIED_TOOLCHAIN=ON to override.")
    endif()
elseif(NOT MSVC)
    message(${_AMA_INV8_SEVERITY}
        "Unknown compiler ${CMAKE_C_COMPILER_ID}. "
        "Only GCC >= 12, Clang >= 15, and MSVC are tested (INVARIANT-8). "
        "Set -DAMA_ALLOW_UNVERIFIED_TOOLCHAIN=ON to override.")
endif()

# C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Output directories
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

# Compiler flags (GCC/Clang vs MSVC)
if(MSVC)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} /W4")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} /O2 /DNDEBUG")
    # Control Flow Guard + ASLR + DEP hardening (Windows)
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} /guard:cf")
    set(CMAKE_EXE_LINKER_FLAGS_RELEASE "${CMAKE_EXE_LINKER_FLAGS_RELEASE} /guard:cf /DYNAMICBASE /NXCOMPAT")
    set(CMAKE_SHARED_LINKER_FLAGS_RELEASE "${CMAKE_SHARED_LINKER_FLAGS_RELEASE} /guard:cf /DYNAMICBASE /NXCOMPAT")
    set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} /Od /Zi /DDEBUG")
else()
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -Wpedantic -Wvla")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wformat=2 -Wformat-security")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wstrict-prototypes -Wmissing-prototypes")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fstack-protector-strong")
    # No sibling calls: AMA_API's zero_call_used_regs("all")
    # (include/ama_cryptography.h) clears registers at the function's own
    # return.  A public function that ends in a tail call never executes that
    # return, because the internal callee, which has no such attribute,
    # returns straight to the caller with whatever it left in registers.
    # Measured 2026-11-08: 32 of the 199 exports left by a tail call under
    # gcc 13.3 x86-64, 47 under aarch64 gcc 13.3 with LTO and 41 under
    # clang 18 with LTO, among them ama_ml_kem_decapsulate ->
    # kyber_decapsulate_internal and ama_ml_dsa_keypair ->
    # dil_keygen_internal.  Under clang, ama_kyber_encapsulate returned one
    # word of the shared secret in x10 (tests/c/test_register_residue.c).
    # tests/test_public_exits_clear_registers.py reads every export of the
    # built image for a tail call.
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-optimize-sibling-calls")

    # No procedure linkage table (ELF): a call the library makes into libc
    # loads its target from a GOT slot the loader fills when the image is
    # mapped, and never goes through a lazily bound one (INVARIANT-6).
    #
    # The first call through a lazily bound slot runs the dynamic linker's
    # trampoline (_dl_runtime_resolve_xsavec on x86-64), which stores the
    # register file on the stack below the function that made the call:
    # 2.3 to 2.9 KiB below it on an AVX-512 host, under depths of 1,024 and
    # 2,048 bytes that the exit of an entry point clears.  The shared library
    # is linked -z now and has no such slot.  The static archive is linked
    # by its consumer, and a consumer that binds lazily -- the linker's own
    # default -- gave the library one for every libc function it calls.
    # Measured 2026-12-05 (gcc 13.3, Release, glibc 2.39, a program whose
    # first call into the archive is ama_hmac_sha256, run on two keys):
    # 77 bytes of the dead stack differed between them, 2,721 to 2,896 bytes
    # below the caller, after the call had returned; with this flag, none,
    # and the consumer's only lazily bound slots are its own
    # (tests/c/test_first_call_residue.c holds it).  The linker cannot be
    # told from here, so the objects are.  Required, not probed for: every
    # GCC and Clang this file otherwise accepts has it.
    if(NOT WIN32 AND NOT APPLE)
        include(CheckCCompilerFlag)
        check_c_compiler_flag(-fno-plt AMA_HAVE_NO_PLT)
        if(NOT AMA_HAVE_NO_PLT)
            message(FATAL_ERROR
                "The compiler rejected -fno-plt: without it a lazily bound consumer "
                "of the static library saves secret-bearing registers to dead stack "
                "on the first call through each libc import (INVARIANT-6)")
        endif()
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-plt")
    endif()

    # x86-64 ISA baseline, pinned -- not inherited from the compiler.
    #
    # Every ISA extension this build uses is enabled PER FILE (the kernels
    # under src/c/avx2, src/c/avx512, src/c/x86 and src/c/internal/*_mulx.c,
    # see the scoping comment before the SIMD section below) and entered
    # only through the CPUID-gated dispatch; everything else is the portable
    # path a host WITHOUT the extension executes.  That held only while the
    # compiler's own default target was baseline x86-64, and that default is
    # the distribution's to change: Ubuntu 26.04's amd64v3 build of GCC 15
    # defaults to x86-64-v3, and measured on ubuntu-latest (dudect.yml run
    # 42242159624, 2026-11-06) the default Release build then carried AVX2,
    # VEX-encoded and BMI1/BMI2 instructions in 449 non-kernel symbols --
    # x25519_scalarmult, the bitsliced AES, the generic Keccak-f[1600]
    # permutation -- #UD on any pre-AVX2 host in exactly the code the
    # dispatcher selects BECAUSE the host lacks AVX2.
    # tools/check_avx_scoping.py failed the build, as it exists to.
    #
    # So the baseline is stated here.  -march=x86-64 is SSE2 and what every
    # portable translation unit is written for; -mtune=generic is what GCC
    # and Clang substitute for a bare -march=x86-64, spelled out so that on a
    # baseline-default toolchain the pin is a no-op (measured: byte-identical
    # libama_cryptography.so with and without it, gcc 13.3 Release).  Per-file
    # -m flags follow CMAKE_C_FLAGS on the command line and still enable
    # their extension for their own translation unit; -march=native
    # (AMA_ENABLE_NATIVE_ARCH, benchmark builds only) is appended to the
    # Release flags after this and overrides it, as documented there.  The
    # probe records what the compiler would have done on its own, so a CI log
    # shows which case the runner was.
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
        include(CheckCSourceCompiles)
        check_c_source_compiles("
            #if defined(__AVX__) || defined(__AVX2__) || defined(__BMI__) || defined(__BMI2__) || defined(__SSSE3__) || defined(__SSE4_1__)
            #error default target is above baseline x86-64
            #endif
            int main(void) { return 0; }" AMA_COMPILER_DEFAULT_IS_BASELINE_X86_64)
        if(AMA_COMPILER_DEFAULT_IS_BASELINE_X86_64)
            message(STATUS "x86-64 baseline: compiler default is baseline; pinned -march=x86-64 -mtune=generic (no-op)")
        else()
            message(STATUS "x86-64 baseline: compiler default is ABOVE baseline; pinned -march=x86-64 -mtune=generic (overrides it)")
        endif()
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -march=x86-64 -mtune=generic")

        # String-operation expansion: no REP MOVSQ / REP STOSQ.
        #
        # GCC expands bounded memcpy/memset inline, and on x86-64 its default
        # strategy is REP MOVSQ / REP STOSQ.  Those copy secrets here (the
        # SHA-2/SHA-3 buffer and state copies, measured by
        # tools/check_ct_operand.py) and neither is on Intel's
        # Data Operand Independent Timing list, which names the REP forms only
        # at byte, word and doubleword width.  This pins the expansion to
        # unrolled MOV loops up to 256 bytes and REP MOVSB / REP STOSB above
        # that -- both listed, with latency that varies only with the count,
        # which is public at every call site.  Measured on src/c/ama_sha3.c
        # (gcc 13.3 and 14.2, Release): 13 REP MOVSQ and 24 REP STOSQ before,
        # none after, every memcpy/memset call inlined, object 19.7 KB ->
        # 26.6 KB.  Clang does not accept these flags and does not emit
        # REP MOVSQ for these copies (measured, clang 18.1.3).
        # Clang has no strategy flag, and its loop-idiom pass turns copy and
        # clear loops into calls to glibc's memcpy/memset, whose EVEX forms
        # leave the bytes in %ymm16-31 on every AVX-512 CPU, out of reach of
        # AMA_API's register clearing (measured 2026-11-08, clang 18.1:
        # tests/c/test_register_residue.c).  -fno-builtin-* stops the pass;
        # the library's own copies go through src/c/internal/ama_string_ops.h,
        # whose __builtin_ forms are unaffected, and
        # tests/test_no_libc_string_calls.py requires the built library to
        # import none of these routines.
        if(CMAKE_C_COMPILER_ID MATCHES "Clang")
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-builtin-memcpy -fno-builtin-memset -fno-builtin-memmove")
        endif()
        if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
            include(CheckCCompilerFlag)
            set(_ama_stringop
                "-mmemcpy-strategy=unrolled_loop:256:noalign,rep_byte:-1:noalign -mmemset-strategy=unrolled_loop:256:noalign,rep_byte:-1:noalign")
            check_c_compiler_flag("${_ama_stringop}" AMA_HAVE_STRINGOP_STRATEGY)
            if(AMA_HAVE_STRINGOP_STRATEGY)
                set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${_ama_stringop}")
            else()
                message(FATAL_ERROR
                    "GCC rejected ${_ama_stringop}: without it, secret buffers are "
                    "copied with REP MOVSQ/REP STOSQ, which are not on Intel's DOIT list")
            endif()
        endif()
    endif()

    # ELF link-time hardening.
    #
    # The MSVC branch above has carried /guard:cf /DYNAMICBASE /NXCOMPAT since
    # this file was written; the ELF equivalents were never added, so on the
    # platform that ships the overwhelming majority of installs the library had
    # a lazily-bound, writable GOT and relied on the toolchain default for a
    # non-executable stack.  A memory-corruption bug anywhere in the C code was
    # therefore more exploitable here than on Windows.
    #
    #   relro + now  — full RELRO: the GOT is resolved at load and mapped
    #                  read-only, closing GOT-overwrite as an exploit primitive.
    #   noexecstack  — marks the stack non-executable.  Usually the default, but
    #                  a single assembly object without .note.GNU-stack silently
    #                  makes the WHOLE image executable-stack, and this project
    #                  carries inline-assembly kernels (the MULX field code).
    #
    # Checked for support rather than assumed, so a toolchain without them still
    # configures (the checks below are cheap and run once).
    include(CheckLinkerFlag OPTIONAL RESULT_VARIABLE _have_check_linker_flag)
    if(_have_check_linker_flag)
        check_linker_flag(C "LINKER:-z,relro,-z,now" AMA_HAVE_RELRO_NOW)
        check_linker_flag(C "LINKER:-z,noexecstack" AMA_HAVE_NOEXECSTACK)
    endif()
    if(AMA_HAVE_RELRO_NOW)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-z,relro -Wl,-z,now")
        set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,relro -Wl,-z,now")
    endif()
    if(AMA_HAVE_NOEXECSTACK)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -Wl,-z,noexecstack")
        set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -Wl,-z,noexecstack")
    endif()

    # Control-flow integrity, per architecture — and NOT left to the toolchain.
    #
    # The MSVC branch above has carried /guard:cf since this file was written.
    # On ELF the property was arriving by accident where it arrived at all:
    # Ubuntu patches GCC to enable -fcf-protection by default, so every AMA
    # x86-64 object happened to carry IBT + shadow stack (measured: `readelf
    # -nW` on the built .so reports "x86 feature: IBT, SHSTK", and so does a
    # flagless `int main(void){return 0;}` compiled with the same gcc — the
    # flag is the distribution's, not this project's).  A toolchain without
    # that patch — upstream GCC, or the musl/Alpine image this repository
    # ships a Dockerfile for — produces the same sources with no CET at all,
    # and nothing here would have noticed.
    #
    # AArch64 had no such accident to inherit.  The same probe against
    # aarch64-linux-gnu-gcc emits no AArch64 GNU property, and neither did
    # libama_cryptography.so on that architecture: **every arm64 wheel shipped
    # with no branch-target identification and no return-address signing while
    # the x86-64 wheel shipped with full CET.**  That asymmetry was not a
    # decision recorded anywhere; it was the absence of one.
    #
    #   -fcf-protection=full        x86: ENDBR64 landing pads (IBT) + shadow
    #                               stack (SHSTK).
    #   -mbranch-protection=standard AArch64: `bti c` landing pads (FEAT_BTI)
    #                               + PAC-RET return-address signing
    #                               (FEAT_PAuth), which is what `standard`
    #                               expands to.
    #
    # Both are backwards-compatible by construction, which is why this is a
    # free hardening rather than a portability trade: ENDBR64 decodes as a
    # multi-byte NOP on pre-CET x86, and `bti`/`paciasp`/`autiasp` sit in the
    # AArch64 hint (NOP) space on pre-Armv8.3/8.5 cores.  A binary built with
    # them runs unchanged on hardware that has neither.
    #
    # Neither is secret-dependent: the inserted instructions are unconditional
    # and data-independent, so INVARIANT-12 is unaffected (confirmed by the
    # constant-time suites after the change).
    #
    # BTI in particular is all-or-nothing at link time — the linker emits the
    # output property only if EVERY input object carries it — so this must stay
    # a global flag rather than a per-file one.  This tree has no hand-written
    # assembly translation unit (`git ls-files '*.S' '*.s'` is empty), so there
    # is no object that cannot carry the marking.
    #
    # Probed rather than assumed, matching the linker-flag checks above: a
    # toolchain that does not accept the flag still configures.
    include(CheckCCompilerFlag)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
        check_c_compiler_flag("-mbranch-protection=standard" AMA_HAVE_BRANCH_PROTECTION)
        if(AMA_HAVE_BRANCH_PROTECTION)
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -mbranch-protection=standard")
            message(STATUS "CFI: AArch64 BTI + PAC-RET (-mbranch-protection=standard)")
            # What a compiler run outside try_compile needs to aim at the
            # same target (cmake/ama_pac_ret.cmake reads its assembly).
            set(AMA_PAC_RET_TARGET_FLAGS "")
            if(CMAKE_C_COMPILER_TARGET)
                set(AMA_PAC_RET_TARGET_FLAGS "--target=${CMAKE_C_COMPILER_TARGET}")
            endif()
            list(LENGTH CMAKE_OSX_ARCHITECTURES _ama_osx_architectures)
            if(_ama_osx_architectures EQUAL 1)
                set(AMA_PAC_RET_TARGET_FLAGS "${AMA_PAC_RET_TARGET_FLAGS} -arch ${CMAKE_OSX_ARCHITECTURES}")
            endif()
        else()
            message(STATUS "CFI: -mbranch-protection=standard unsupported — AArch64 CFI off")
        endif()

        # ...and the marking has to survive the LINK, which is a separate
        # problem from emitting it.  GNU_PROPERTY_AARCH64_FEATURE_1_AND is an
        # AND over every input object: one object without the BTI bit clears
        # it for the whole output.  The comment above reasoned that this tree
        # has no hand-written assembly and therefore no unmarked object — true
        # of THIS project's objects, and irrelevant, because the toolchain
        # contributes its own.  `crti.o` and `crtn.o` come from the C runtime
        # and carry no BTI property on any glibc built before BTI was routine,
        # which is every manylinux base: measured on AlmaLinux 9's aarch64
        # libc.so.6 (the manylinux_2_34 image, the newest available) — it has
        # no .note.gnu.property at all.  Bumping the image does not fix this.
        #
        # Measured on this tree, cross-built for aarch64: the shipped
        # libama_cryptography.so.5.0.0 carried 145 `bti` landing pads and 278
        # `paciasp` instructions and NO property note, so the loader never
        # mapped it PROT_BTI and every landing pad was inert.  That is what
        # tools/wheel_smoke_test.py caught on the first release dry run.
        #
        # `-z force-bti` is the obvious remedy and is wrong here: it writes the
        # property anyway, and `_init` (from crti.o) begins `nop`, not `bti c`,
        # while DT_INIT is emitted and called INDIRECTLY by the loader — so the
        # marking would promise an enforcement the image cannot honour and
        # SIGILL on hardware that enforces it.  Claiming the property is not
        # the same as having it (INVARIANT-16).
        #
        # Dropping the C runtime startup objects from the SHARED library link
        # removes the unmarked inputs instead of lying about them.  A shared
        # object does not need them: constructors and destructors live in
        # .init_array/.fini_array, which the dynamic loader walks directly.
        # Verified under qemu-aarch64 rather than assumed — with the flag the
        # note reads "BTI, PAC", DT_INIT is gone, and a dlopen/dlsym of the
        # object still runs both its constructor and its destructor.
        #
        # SHARED ONLY.  An executable needs crt1.o for `_start`; this must
        # never reach CMAKE_EXE_LINKER_FLAGS.
        if(_have_check_linker_flag)
            check_linker_flag(C "-nostartfiles" AMA_HAVE_NOSTARTFILES)
        endif()
        if(AMA_HAVE_BRANCH_PROTECTION AND AMA_HAVE_NOSTARTFILES)
            set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -nostartfiles")
            message(STATUS "CFI: AArch64 BTI property preserved through the link (-nostartfiles, shared only)")
        elseif(AMA_HAVE_BRANCH_PROTECTION)
            message(WARNING "CFI: -nostartfiles unavailable — the AArch64 BTI property will be "
                            "cleared at link time by the C runtime's unmarked crti.o/crtn.o, and "
                            "tools/wheel_smoke_test.py will refuse the resulting wheel.")
        endif()
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|i[3-6]86|x86")
        check_c_compiler_flag("-fcf-protection=full" AMA_HAVE_CF_PROTECTION)
        if(AMA_HAVE_CF_PROTECTION)
            set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fcf-protection=full")
            message(STATUS "CFI: x86 IBT + shadow stack (-fcf-protection=full)")
        else()
            message(STATUS "CFI: -fcf-protection=full unsupported — x86 CFI off")
        endif()
    endif()

    # Position-independent code: scoped to shared library target only
    # (see set_target_properties on ama_cryptography_shared below)

    # Release optimizations
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O3 -DNDEBUG -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -fomit-frame-pointer")

    # AMA_CT_ADVERSARIAL_CODEGEN: the compiler least kind to branch-free C.
    #
    # A mask built by arithmetic is still a comparison to the optimiser, and
    # `mask & a` a select; what a select becomes -- a conditional move, a
    # vector blend or a branch -- is the compiler's choice, made by a cost
    # model that moves with its version and the CPU it tunes for.  Three
    # such choices were measured as branches on secret data on 2026-12-05,
    # in source the default x86-64 build compiled without one, so the gate
    # had passed: the AES S-box scan under clang with the loop not
    # vectorised, and ML-DSA's Decompose and the base64 encoder under clang
    # for AArch64 at its default tuning.  This build takes the choice away,
    # per architecture, so that what is left has a branch wherever the
    # compiler could see a select and a secret that reaches one is a
    # Memcheck report (tools/check_ct_operand.py).  The cure for a report is
    # ama_ct_value_barrier_*() on the mask, where the mask is used
    # (internal/ama_ct_barrier.h).
    #
    # x86-64.  Two things hid the selects: the vectoriser, which turns a
    # scalar select into a vector compare that cannot branch, and CMOV,
    # which LLVM's x86 backend converts to a branch only where it predicts
    # that is faster.  -x86-cmov-converter-force-all makes that every time.
    #
    # AArch64.  The portable sources are -mgeneral-regs-only already, so
    # there is no vectoriser to turn off.  The pass that makes the branches
    # is LLVM's select optimisation, which AArch64 runs at -O3 for generic,
    # Neoverse and Cortex-A72 tuning (not Apple's) on the selects of
    # innermost loops, converting one when its cost model predicts a gain:
    # with a misprediction rate of zero and no minimum gain, it always does.
    #
    # As compile options, not in CMAKE_C_FLAGS: clang lets a later -O3 turn
    # the vectoriser back on, and options follow the release flags on the
    # command line (measured: with the two -fno- flags ahead of -O3 the
    # S-box scan is vector code again).
    if(AMA_CT_ADVERSARIAL_CODEGEN)
        if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
            # Upstream clang, and nothing else.  AppleClang is LLVM as well
            # and is refused with the rest: the options below are LLVM's own
            # (-mllvm), a vendor's fork need not have them or mean the same
            # by them, and nothing has measured Apple's.  A build that passed
            # them on unmeasured would be adversarial in name.  (The first
            # configure of this option on macOS was a test's, 2026-12-05,
            # which took `clang` on the path to be upstream clang;
            # tests/test_ct_operand_gate.py now reads what CMake identified
            # and holds each answer.)
            message(FATAL_ERROR
                "AMA_CT_ADVERSARIAL_CODEGEN needs clang: the options that take the "
                "select decision away are LLVM's, and this compiler identifies as "
                "${CMAKE_C_COMPILER_ID}")
        endif()
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
            add_compile_options(-fno-vectorize -fno-slp-vectorize
                                "SHELL:-mllvm -x86-cmov-converter-force-all")
            message(STATUS
                "Secret-operand gate: adversarial codegen (no vectoriser, CMOV as branch)")
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
            add_compile_options(
                "SHELL:-mllvm -aarch64-select-opt=true"
                "SHELL:-mllvm -mispredict-default-rate=0"
                "SHELL:-mllvm -select-opti-loop-cycle-gain-threshold=0"
                "SHELL:-mllvm -select-opti-loop-gradient-gain-threshold=0"
                "SHELL:-mllvm -select-opti-loop-relative-gain-threshold=1000000")
            message(STATUS
                "Secret-operand gate: adversarial codegen (select optimisation always converts)")
        else()
            message(FATAL_ERROR
                "AMA_CT_ADVERSARIAL_CODEGEN is defined for x86-64 and AArch64 only: "
                "no select-to-branch option of another backend has been measured")
        endif()
    endif()

    # -march=native enables the ISA of the build host (AVX2, SHA-NI, AES-NI,
    # BMI2 and the rest; not its AVX-512, below).  It is appended to the GLOBAL
    # CMAKE_C_FLAGS_RELEASE, so it deliberately applies to every TU — a strict
    # superset of the per-file SIMD scoping the default build relies on.  That
    # is intentional and confined to one use: host-tuned benchmark/local builds,
    # where the numbers must reflect the microarchitecture users run on.
    #
    # AMA_ENABLE_NATIVE_ARCH is OFF by default (see option() above) and is set
    # ON by exactly one CI step — the harness build of the benchmark job in
    # .github/workflows/ci.yml, which runs what it builds — and by NO wheel,
    # sdist, release or static-analysis path.  (Corrected per AGENTS.md section
    # 6.6 on 2026-12-05: this said "the benchmark build", and that job's
    # comments said its figures came from this flag.  They do not.  The
    # benchmark measures the library setup.py builds, with this option OFF --
    # its own provenance record says so, digest-matched -- and the library the
    # job built with it ON was loaded by nothing; CHANGELOG, same date.)  So the CHANGELOG's "zero AVX opcodes outside src/c/avx2 /
    # src/c/avx512" and the objdump scoping gate describe the DEFAULT build,
    # which is what ships; this knob is the one documented exception — opt-in,
    # global by design, and never on a release artefact.
    #
    # WITHOUT THE HOST'S AVX-512 (INVARIANT-6).  A public entry point clears
    # its registers on return through zero_call_used_regs("all") (AMA_API),
    # and on a translation unit that has AVX-512 neither compiler's expansion
    # of that reaches %zmm16-31: gcc 13.3 emits VZEROALL and KXORW, clang 18.1
    # VXORPS on %ymm0-15, and the upper sixteen keep what the function left.
    # Measured 2026-12-05 on an AVX-512 host with -march=native alone (gcc
    # 13.3, Release): forty-one of the 130 entry points of
    # tests/c/test_stack_scrub.c returned with input-dependent bytes in
    # %zmm16-31 -- SHA-256, the AES ones, Argon2id, P-521, ML-KEM, ML-DSA and
    # the hybrid ones -- and none once the general code could not name those
    # registers.  So the host's AVX-512 stays where the default build keeps
    # it: in src/c/avx512, whose kernel clears all thirty-two registers itself
    # and takes -mavx512f -mavx512vl per file (AMA_ENABLE_AVX512), after these
    # flags on its command line.  Everything else the host has is enabled.
    #
    # Since the same date a scrubbed entry point clears %zmm16-31 itself as
    # it leaves (src/c/internal/ama_stack_wipe.h, THE REGISTERS NO EPILOGUE
    # REACHES), and with the host's AVX-512 given back to the general code
    # the harness passes all 130 rows (39 fail with that exit removed too).
    # The rule above stays: the exit is at the scrubbed entry points, and
    # this keeps those registers out of every other function's reach as
    # well.  What it costs is in CHANGELOG.md (AES-256-GCM, 8 to 9%).
    #
    # Which flags take it away is the compiler's to say, so it is asked.
    # Measured on that host (AVX10.1, which gcc 14 and clang 18 know and gcc
    # 13 does not): gcc 13.3 needs -mno-avx512f; gcc 14.2 answers that flag
    # with a warning and leaves __AVX512F__ defined ("cannot disable AVX10
    # instructions when AVX10.1-512 is available"), clang 18.1 leaves it
    # defined without one, and both need -mno-avx10.1 as well, which gcc 13.3
    # rejects.  Each candidate is compiled with -Werror against the two macros
    # that mean thirty-two vector registers; the first that leaves neither is
    # used, and a compiler none of them works for does not configure: it
    # would build the library the measurement above describes.  (With gcc 14
    # the AVX-512 kernel's own -mavx512f then draws a warning that
    # -mno-avx10.1 "cannot disable AVX512 instructions", which is the
    # intention there.)
    if(AMA_ENABLE_NATIVE_ARCH)
        set(AMA_NATIVE_ARCH_FLAGS "-march=native")
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
            include(CheckCSourceCompiles)
            set(_ama_native_found FALSE)
            set(_ama_native_index 0)
            foreach(_ama_native_minus
                    ""
                    "-mno-avx512f"
                    "-mno-avx512f -mno-avx10.1"
                    "-mno-avx512f -mno-avx10.1-256")
                set(_ama_native_saved "${CMAKE_REQUIRED_FLAGS}")
                set(CMAKE_REQUIRED_FLAGS "-march=native ${_ama_native_minus} -Werror")
                check_c_source_compiles("
                    #if defined(__AVX512F__) || defined(__AVX10_1__)
                    #error this translation unit can name the registers AVX-512 adds
                    #endif
                    int main(void) { return 0; }" AMA_NATIVE_ARCH_WITHOUT_AVX512_${_ama_native_index})
                set(CMAKE_REQUIRED_FLAGS "${_ama_native_saved}")
                if(AMA_NATIVE_ARCH_WITHOUT_AVX512_${_ama_native_index})
                    string(STRIP "-march=native ${_ama_native_minus}" AMA_NATIVE_ARCH_FLAGS)
                    set(_ama_native_found TRUE)
                    break()
                endif()
                math(EXPR _ama_native_index "${_ama_native_index} + 1")
            endforeach()
            if(NOT _ama_native_found)
                message(FATAL_ERROR
                    "AMA_ENABLE_NATIVE_ARCH: ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} "
                    "leaves AVX-512 or AVX10 enabled for this host under every flag set this "
                    "file knows.  A library built that way returns from its public entry "
                    "points with input-dependent bytes in %zmm16-31 (INVARIANT-6).  Build "
                    "without AMA_ENABLE_NATIVE_ARCH; AMA_ENABLE_AVX512=ON still gives the "
                    "AVX-512 kernel.")
            endif()
        endif()
        # AND WITHOUT A RETURN ADDRESS AUTHENTICATED TWICE.  On AArch64 the
        # driver turns -march=native into the name of the host's CPU when the
        # compiler has one for it, and otherwise into the default architecture
        # plus every extension the kernel reports -- pauth among them.  With
        # the pauth extension on a base below Armv8.3 and return addresses
        # signed (-mbranch-protection=standard, above), gcc 12.4, 13.3 and
        # 14.2 emit AUTIASP and then RETAA: the second authenticates an
        # address the first has already stripped, and no non-leaf function of
        # the library returns (cmake/ama_pac_ret.cmake has the mechanism and
        # the measurements).  On 2b8b1f7 the AArch64 benchmark lane drew a CPU
        # gcc 13.3 does not name and the first binary it ran died of SIGILL.
        #
        # What the compiler does is read from its assembly, not inferred from
        # its version.  Where it authenticates twice, -march=native is
        # replaced by what the driver resolved it to, less the one extension:
        # PACIASP and AUTIASP are hints and need none, so return addresses
        # stay signed and every other extension the host has stays on.  A
        # compiler this cannot be done for does not configure.
        if(AMA_HAVE_BRANCH_PROTECTION)
            include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ama_pac_ret.cmake")
            ama_native_arch_query(_ama_native_resolved "${CMAKE_C_COMPILER}" "${AMA_PAC_RET_TARGET_FLAGS}")
            if(_ama_native_resolved)
                message(STATUS "Native arch: the driver resolves -march=native to ${_ama_native_resolved}")
            else()
                message(STATUS "Native arch: the driver names no -march= or -mcpu= for -march=native")
            endif()
            ama_pac_ret_classify_flags(_ama_native_pac "${CMAKE_C_COMPILER}"
                "${AMA_PAC_RET_TARGET_FLAGS} ${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_RELEASE} -march=native")
            if(_ama_native_pac STREQUAL "TWICE")
                ama_native_arch_without_pauth(_ama_native_fixed "${_ama_native_resolved}")
                if(NOT _ama_native_fixed OR _ama_native_fixed STREQUAL _ama_native_resolved)
                    message(FATAL_ERROR
                        "AMA_ENABLE_NATIVE_ARCH: with -march=native this compiler authenticates "
                        "each return address twice (AUTIASP, then RETAA), and what its driver "
                        "resolves the flag to ('${_ama_native_resolved}') has no pauth extension "
                        "to take out.  A library built that way cannot return from a non-leaf "
                        "function.  Build without AMA_ENABLE_NATIVE_ARCH.  The driver said: "
                        "${_ama_native_resolved_LOG}")
                endif()
                ama_pac_ret_classify_flags(_ama_native_pac_fixed "${CMAKE_C_COMPILER}"
                    "${AMA_PAC_RET_TARGET_FLAGS} ${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_RELEASE} ${_ama_native_fixed}")
                if(NOT _ama_native_pac_fixed STREQUAL "ONCE")
                    message(FATAL_ERROR
                        "AMA_ENABLE_NATIVE_ARCH: with -march=native this compiler authenticates "
                        "each return address twice, and without the pauth extension "
                        "('${_ama_native_fixed}') the probe reads ${_ama_native_pac_fixed}, not "
                        "ONCE.  ${_ama_native_pac_fixed_LOG}  Build without AMA_ENABLE_NATIVE_ARCH.")
                endif()
                message(STATUS
                    "Native arch: under that this compiler authenticates each return address "
                    "twice (AUTIASP, then RETAA); building without the pauth extension")
                set(AMA_NATIVE_ARCH_FLAGS "${_ama_native_fixed}")
            endif()
        endif()
        set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} ${AMA_NATIVE_ARCH_FLAGS}")
        message(STATUS "Native arch: ${AMA_NATIVE_ARCH_FLAGS} enabled (host-optimized, GLOBAL; benchmark/local only)")
    endif()

    # The same reading for every AArch64 build that signs return addresses,
    # whatever put its flags there: the driver's answer above, a
    # CMAKE_C_FLAGS from the command line, a toolchain file.  A build whose
    # every non-leaf return faults is refused here, where the message can say
    # why, and not found by the first test that runs.
    if(AMA_HAVE_BRANCH_PROTECTION)
        include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ama_pac_ret.cmake")
        set(_ama_pac_ret_flag_sets "${CMAKE_C_FLAGS}")
        foreach(_ama_pac_ret_config IN LISTS CMAKE_CONFIGURATION_TYPES CMAKE_BUILD_TYPE)
            string(TOUPPER "${_ama_pac_ret_config}" _ama_pac_ret_upper)
            list(APPEND _ama_pac_ret_flag_sets "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${_ama_pac_ret_upper}}")
        endforeach()
        list(REMOVE_DUPLICATES _ama_pac_ret_flag_sets)
        set(_ama_pac_ret_confirmed TRUE)
        foreach(_ama_pac_ret_flags IN LISTS _ama_pac_ret_flag_sets)
            ama_pac_ret_classify_flags(_ama_pac_ret "${CMAKE_C_COMPILER}"
                "${AMA_PAC_RET_TARGET_FLAGS} ${_ama_pac_ret_flags}")
            if(_ama_pac_ret STREQUAL "TWICE")
                message(FATAL_ERROR
                    "With the flags '${_ama_pac_ret_flags}' this compiler authenticates each "
                    "return address twice (AUTIASP, then RETAA): the second authentication is "
                    "of an address the first has stripped, and no non-leaf function built this "
                    "way returns on a CPU with pointer authentication.  GCC does this when the "
                    "pauth extension is enabled on an architecture level below Armv8.3-A; take "
                    "+pauth out of -march=, or name a level or a CPU that has it "
                    "(cmake/ama_pac_ret.cmake).")
            elseif(NOT _ama_pac_ret STREQUAL "ONCE")
                set(_ama_pac_ret_confirmed FALSE)
                message(STATUS
                    "CFI: PAC-RET not confirmed -- the probe reads ${_ama_pac_ret} with the "
                    "flags '${_ama_pac_ret_flags}' ${_ama_pac_ret_LOG}")
            endif()
        endforeach()
        if(_ama_pac_ret_confirmed)
            message(STATUS "CFI: PAC-RET signs each return address and authenticates it once")
        endif()
    endif()

    # -funroll-loops helps the Keccak-f[1600] 24-round permutation loop
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -funroll-loops")

    # Debug flags
    set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -O0 -g3 -DDEBUG")
    set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -fno-omit-frame-pointer")
endif()

# Sanitizers (GCC/Clang only).
#
# Applied to CMAKE_C_FLAGS, not CMAKE_C_FLAGS_DEBUG: the config-specific form
# meant `-DAMA_ENABLE_SANITIZERS=ON` was a silent no-op for every build type
# except Debug — including the realistic "test what you ship" Release run and
# the empty default — while the configuration summary still printed
# "Sanitizers: ON".  A sanitizer run that instruments nothing and reports clean
# is worse than not running one.
if(AMA_ENABLE_SANITIZERS AND NOT MSVC)
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fsanitize=address,undefined -fno-omit-frame-pointer")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fsanitize=address,undefined")

    # ...and take -fomit-frame-pointer back OUT of the per-config flags.
    #
    # CMake emits `${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_<CONFIG>}` in that order,
    # and GCC/Clang resolve conflicting -f options last-one-wins.  The Release
    # block above appends `-fomit-frame-pointer`, so it landed AFTER the
    # `-fno-omit-frame-pointer` set here and cancelled it — in exactly the
    # "test what you ship" Release configuration the move to CMAKE_C_FLAGS was
    # made for.  Without frame pointers ASan/UBSan still detect, but their
    # stack traces degrade to the unwinder's best guess, which is the half of a
    # sanitizer report a human uses.
    #
    # Stripped rather than re-appended, so there is one flag on the line and no
    # dependence on the order two blocks happen to run in.
    foreach(_ama_san_config C_FLAGS_RELEASE C_FLAGS_RELWITHDEBINFO C_FLAGS_MINSIZEREL
                            CXX_FLAGS_RELEASE CXX_FLAGS_RELWITHDEBINFO CXX_FLAGS_MINSIZEREL)
        string(REPLACE "-fomit-frame-pointer" "" _ama_san_stripped
               "${CMAKE_${_ama_san_config}}")
        set(CMAKE_${_ama_san_config} "${_ama_san_stripped}")
    endforeach()
    unset(_ama_san_stripped)
    unset(_ama_san_config)
endif()

# Fuzzing instrumentation.
#
# MUST be set here, before any target is created, so it reaches the LIBRARY the
# harnesses link against.  fuzz/CMakeLists.txt applies its flags with
# target_compile_options on the harness executables only, and those harnesses
# link `ama_cryptography_static` — built, until this block existed, from the
# ordinary flags with no sanitizer and no coverage instrumentation at all.
# The consequences were that libFuzzer received SanitizerCoverage feedback from
# the ~100-line harness and nothing else (so "coverage-guided" fuzzing of the
# crypto code was effectively blind random testing), and ASan/UBSan could not
# see an out-of-bounds access or an overflow inside the library, because
# uninstrumented loads and stores are never shadow-checked.  Every 60-second CI
# fuzz run and every `make fuzz-run` reported green while being structurally
# incapable of finding a memory-safety bug in ML-KEM, ML-DSA, AES-GCM or the
# signature parsers.  oss-fuzz/build.sh has always injected $CFLAGS into the
# library for exactly this reason; the first-party path was the anomaly.
#
# `fuzzer-no-link` gives the library coverage instrumentation without pulling in
# libFuzzer's main(); the harness targets add plain `fuzzer` at link time.
if(AMA_BUILD_FUZZ AND NOT MSVC)
    if(NOT DEFINED AMA_FUZZ_ENGINE OR AMA_FUZZ_ENGINE STREQUAL "libfuzzer")
        set(CMAKE_C_FLAGS
            "${CMAKE_C_FLAGS} -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer")
    else()
        set(CMAKE_C_FLAGS
            "${CMAKE_C_FLAGS} -fsanitize=address,undefined -fno-omit-frame-pointer")
    endif()
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
    set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fsanitize=address,undefined")
endif()

# SIMD build gating.
#
# AVX2 (and any other ISA-extension code) is enabled PER FILE via
# set_source_files_properties below, never globally.  A global `-mavx2` on
# CMAKE_C_FLAGS licenses the compiler to auto-vectorise ordinary C in EVERY
# translation unit — including the CPUID probe, the runtime dispatcher, and
# the portable scalar fallbacks that exist precisely for CPUs WITHOUT AVX2 —
# into YMM instructions.  Those TUs are reached on every host regardless of
# the runtime CPUID dispatch, so a global flag turns "portable fallback the
# dispatcher correctly selected" into a SIGILL on any pre-AVX2 x86-64 part
# (pre-Haswell Intel, pre-Excavator AMD, and the Atom/Celeron/Pentium lines
# that shipped without AVX2 well into the 2020s).  Release wheels build with
# the defaults, so this would crash real installs before main().
#
# The hand-written AVX2/AVX-512/VAES/SHA-NI kernels below get their -m flags
# per file and are only ever entered through the CPUID-gated dispatch table,
# so nothing that needs the flags loses them.  The former `-DAMA_HAS_AVX2`
# macro was consumed by no source file (the real gate is AMA_HAVE_AVX2_IMPL,
# set alongside the per-file sources) and is intentionally not reintroduced.
if(AMA_ENABLE_SIMD)
    if(AMA_ENABLE_AVX2 AND NOT (CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|x86"))
        message(STATUS "AVX2 requested but architecture is ${CMAKE_SYSTEM_PROCESSOR} — skipping")
    endif()
endif()

# ============================================================================
# Hand-written SIMD implementations (Phase 3)
# Each architecture gets its own source set with per-file compiler flags.
# The dispatch system selects the best implementation at runtime.
# ============================================================================

set(AMA_AVX2_SOURCES "")
# AES-NI + PCLMULQDQ kernels.  A SEPARATE list from AMA_AVX2_SOURCES on
# purpose: src/c/avx2/ama_aes_gcm_avx2.c emits AESENC / AESENCLAST /
# AESKEYGENASSIST / PCLMULQDQ plus SSSE3 pshufb (the GCM byte-swap) and
# NOTHING WIDER — no _mm256_* intrinsic appears in it — so requiring AVX2 to
# compile it was a coupling the ISA does not have.  Its per-file flags below
# are -maes -mpclmul -mssse3 -msse4.1 (never -mavx2).  It cost hardware AES-GCM on every x86 CPU with AES-NI but without
# AVX2 (Westmere through Ivy Bridge, and any VM masking the AVX2 bit), and on
# every build configured with -DAMA_ENABLE_AVX2=OFF or -DAMA_ENABLE_SIMD=OFF —
# silently, since the dispatcher simply installs the constant-time bitsliced
# software path instead.  The file keeps its src/c/avx2/ location so its
# history, its warning-allowlist entries and its benchmark-baseline
# acknowledgements stay attached to one path; only the gating moves.
set(AMA_X86_AESNI_SOURCES "")
set(AMA_AVX512_SOURCES "")
set(AMA_NEON_SOURCES "")
set(AMA_SVE2_SOURCES "")
set(AMA_DISPATCH_SOURCES src/c/dispatch/ama_dispatch.c)

# Flags for the two kernels the secret-operand gate checks statically
# (the VAES AES-GCM and AVX-512 SHA-3 objects, which Valgrind cannot run;
# tools/check_ct_operand.py --static).  No auto-vectoriser: their only
# vector code is their own intrinsics (see the VAES block below).
#
# Under GCC they also never leave through LEAVE, which is not on
# the DOIT list.  A kernel that spills __m256i realigns its frame
# to 32 bytes, and GCC's generic tuning then ends the function
# with LEAVE: gcc 15.2 did so in the AVX-512 SHA-3 kernel (CI job
# 128727474601).  With use_leave off, the same epilogue is
# MOV RSP,RBP / POP RBP, both listed.  Measured on gcc 13.3 and
# 14.2 with a realigning probe: LEAVE by default, MOV/POP with the
# flag; clang emits MOV/POP already.
set(AMA_STATIC_CT_KERNEL_FLAGS "-fno-tree-vectorize -fno-tree-slp-vectorize")
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    string(APPEND AMA_STATIC_CT_KERNEL_FLAGS " -mtune-ctrl=^use_leave")
endif()

# VZEROUPPER at the end of every AVX kernel, stated -- not left to tuning
# (INVARIANT-6).  A public entry point clears %xmm0-15 on return (AMA_API,
# zero_call_used_regs("all") in a baseline translation unit: legacy-SSE
# PXOR, which leaves bits 128-255 alone), so the upper halves of %ymm0-15
# are cleared by one thing only, the VZEROUPPER a compiler puts before the
# return of a function that used them.  That is a tuning default.  Measured
# 2026-12-05: gcc 13.3 and clang 18.1 both omit it under -mtune=knl, clang
# under -mtune=btver2 as well, and both emit it again with -mvzeroupper,
# after -mno-vzeroupper too.  With it off for the whole build
# (-DCMAKE_C_FLAGS=-mno-vzeroupper, gcc 13.3 -O3, LTO) thirty-two entry
# points -- Ed25519, Argon2id, FROST, ML-KEM, ML-DSA and the hybrid ones --
# returned with input-dependent bytes in those halves
# (tests/c/test_stack_scrub.c, THE REGISTERS; nothing measured them before
# that date).  This build pins -mtune=generic above, so the default library
# was not affected; the flag makes the clearing a property of these sources
# and not of that pin.  Every COMPILE_FLAGS that enables AVX carries it
# (tests/test_stack_scrub_surface.py).
#
# "One thing only" was true until 2026-12-05 and is corrected here (AGENTS.md
# section 6.6).  The flag does nothing in a build that does not optimise:
# gcc 13.3 and 15.2 with no -O end an AVX function with `leave; ret`, and on
# CI's strict-warning build three Argon2id entry points returned with
# input-dependent bytes in the upper half of %ymm1.  Every scrubbed entry
# point now begins its exit with a VZEROUPPER of its own
# (src/c/internal/ama_stack_wipe.h, THE REGISTERS NO EPILOGUE REACHES), so
# the halves are cleared twice in an optimised build and once in the other.
# With that exit in place the harness passes with this flag turned to
# -mno-vzeroupper; what fails then is tests/c/test_regs_wipe.c, which calls
# an AVX2 kernel directly and reads the register file at its return.
set(AMA_AVX_KERNEL_FLAGS "-mvzeroupper")

# AVX2 hand-written intrinsics (x86-64 only)
if(AMA_ENABLE_SIMD AND AMA_ENABLE_AVX2)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
        set(AMA_AVX2_SOURCES
            src/c/avx2/ama_sha3_avx2.c
            src/c/avx2/ama_kyber_avx2.c
            src/c/avx2/ama_dilithium_avx2.c
            src/c/avx2/ama_sphincs_avx2.c
            src/c/avx2/ama_aes_gcm_vaes_avx2.c
            src/c/avx2/ama_chacha20poly1305_avx2.c
            src/c/avx2/ama_argon2_avx2.c
            src/c/avx2/ama_x25519_avx2.c
            src/c/avx2/ama_ed25519_select_avx2.c
        )
        if(NOT MSVC)
            set_source_files_properties(${AMA_AVX2_SOURCES} PROPERTIES
                COMPILE_FLAGS "-mavx2 -maes -mpclmul ${AMA_AVX_KERNEL_FLAGS}")
            # PR A — VAES + VPCLMULQDQ AES-GCM YMM kernel.  Adds -mvaes
            # and -mvpclmulqdq on top of the AVX2 baseline.  Targets
            # YMM only; no AVX-512 flag is added (the kernel never
            # emits a ZMM, opmask, or EVEX opcode).  Runtime CPUID
            # gating in ama_cpuid_has_vaes_aesgcm() prevents these
            # opcodes from ever executing on a host without the
            # corresponding feature bits.
            #
            # No auto-vectoriser here, nor in the AVX-512 SHA3 kernel below:
            # these two objects are the ones Valgrind cannot execute, so the
            # secret-operand gate checks every instruction in them statically
            # (tools/check_ct_operand.py --static), and their only vector
            # code is their own intrinsics.  gcc 15.2 SLP-vectorised scalar
            # byte assembly in this file into 36 VSHUFPS (FP domain, not on
            # Intel's DOIT list; CI job 128704139405, gcc 14 already
            # vectorised the GCM length block).  The same rule the NEON
            # kernels follow.
            set_source_files_properties(src/c/avx2/ama_aes_gcm_vaes_avx2.c
                PROPERTIES COMPILE_FLAGS
                "-mavx2 -mvaes -mvpclmulqdq -maes -mpclmul ${AMA_AVX_KERNEL_FLAGS} ${AMA_STATIC_CT_KERNEL_FLAGS}")
        endif()
        message(STATUS "SIMD: AVX2 hand-written intrinsics enabled (9 algorithms incl. VAES AES-GCM and the Ed25519 comb select)")
        # Tell dispatch code that AVX2 implementations are linked in
        add_compile_definitions(AMA_HAVE_AVX2_IMPL)
    endif()
endif()

# AVX-512 SHA3 4-way kernel (x86-64 only, opt-in via AMA_ENABLE_AVX512).
#
# Compiles src/c/avx512/ama_sha3_x4_avx512.c with -mavx512f -mavx512vl,
# defines AMA_HAVE_AVX512_IMPL on the library targets, and the dispatcher
# (src/c/dispatch/ama_dispatch.c) wires dispatch_table.keccak_f1600_x4
# to the AVX-512 kernel when the runtime CPUID bundle gate
# (ama_cpuid_has_avx512_keccak() — AVX-512F + AVX-512VL + XCR0 1+2+5+6+7)
# passes.  The kernel emits EVEX-encoded YMM ops only — no ZMM register
# is touched, no opmask is used.
#
# MSVC: no AVX-512 path is built.  The kernel relies on GCC/Clang
# intrinsic semantics for _mm256_ternarylogic_epi64 / _mm256_rol_epi64
# under per-file -mavx512f -mavx512vl flags, the same MSVC-escape
# pattern src/c/avx2/ama_aes_gcm_vaes_avx2.c uses.
#
# Nested under AMA_ENABLE_SIMD for parity with the AVX2, NEON, and SVE2
# blocks below (all of which honour the master SIMD toggle).  When
# AMA_ENABLE_SIMD=OFF the kernel is silently dropped, matching the
# user expectation that "no SIMD" disables every arch-specific path.
if(AMA_ENABLE_SIMD AND AMA_ENABLE_AVX512)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
        if(NOT MSVC)
            set(AMA_AVX512_SOURCES
                src/c/avx512/ama_sha3_x4_avx512.c
            )
            set_source_files_properties(${AMA_AVX512_SOURCES} PROPERTIES
                COMPILE_FLAGS "-mavx512f -mavx512vl ${AMA_AVX_KERNEL_FLAGS} ${AMA_STATIC_CT_KERNEL_FLAGS}")
            add_compile_definitions(AMA_HAVE_AVX512_IMPL)
            message(STATUS "SIMD: AVX-512 SHA3 4-way kernel enabled (in-house, AVX-512F + AVX-512VL)")
        else()
            message(STATUS "SIMD: AVX-512 SHA3 4-way kernel requested but MSVC is not supported — skipping")
        endif()
    else()
        message(STATUS "SIMD: AVX-512 SHA3 4-way kernel requested but architecture is ${CMAKE_SYSTEM_PROCESSOR} — skipping")
    endif()
endif()

# X25519 fe64 MULX+ADX kernel (PR D — 2026-04, x86-64 GCC/Clang only).
#
# Compiles src/c/internal/ama_x25519_fe64_mulx.c with -mbmi2 -madx
# (and -O3 inherited from the release flags).  Defines
# AMA_HAVE_X25519_FE64_MULX_IMPL on the library targets so
# src/c/ama_x25519.c can pick up the extern declaration of
# ama_x25519_fe64_mul_mulx / ama_x25519_fe64_sq_mulx and runtime-branch
# the inner ladder via ama_cpuid_has_x25519_mulx().
#
# MSVC: not built.  The kernel is implemented as GCC/Clang inline
# assembly issuing `mulx` / `adcx` / `adox` directly under per-file
# `-mbmi2 -madx`, so this TU remains x86-64 GCC/Clang-only (the
# inline asm uses GCC extended-asm syntax that MSVC doesn't accept,
# and `_addcarry_u64` was found not to lower to ADCX/ADOX reliably
# even with `-madx` on GCC 14, so the inline-asm path is the only
# way to get the dual-carry-chain interleave the kernel needs).
# MSVC builds keep the pure-C fe64 multiply emitted by fe64.h (or
# fall back to fe51 / gf16 entirely).
#
# Always built on x86-64 GCC/Clang regardless of AMA_ENABLE_SIMD —
# MULX and ADCX/ADOX are general-purpose ISA extensions, not SIMD.
# The runtime CPUID gate (ama_cpuid_has_x25519_mulx()) prevents
# execution on hosts that lack BMI2 + ADX, so adding the TU to every
# x86-64 build is safe.
set(AMA_X25519_MULX_SOURCES "")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64" AND NOT MSVC)
    set(AMA_X25519_MULX_SOURCES
        src/c/internal/ama_x25519_fe64_mulx.c
    )
    set_source_files_properties(${AMA_X25519_MULX_SOURCES} PROPERTIES
        COMPILE_FLAGS "-mbmi2 -madx")
    add_compile_definitions(AMA_HAVE_X25519_FE64_MULX_IMPL)
    message(STATUS "X25519: MULX+ADX fe64 kernel enabled (BMI2 + ADX, x86-64 GCC/Clang)")
endif()

# Ed25519 radix-2^64 instantiation on the same MULX+ADX kernel (x86-64
# GCC/Clang only).  src/c/x86/ama_ed25519_fe64_mulx.c compiles the group
# arithmetic template (src/c/internal/ama_ed25519_ge.h) over fe64 with the
# fused multiply/square blocks of internal/ama_fe64_mulx_kernel.h inlined,
# under per-file -mbmi2 -madx.  Defines AMA_HAVE_ED25519_FE64_MULX_IMPL so
# src/c/ama_ed25519.c dispatches to it at run time behind the same
# ama_cpuid_has_x25519_mulx() gate X25519 uses; the fe51 instantiation in
# ama_ed25519.c is the fallback and the only path everywhere else.  Same
# MSVC exclusion, same reason, as AMA_X25519_MULX_SOURCES above.
set(AMA_ED25519_MULX_SOURCES "")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64" AND NOT MSVC)
    set(AMA_ED25519_MULX_SOURCES
        src/c/x86/ama_ed25519_fe64_mulx.c
    )
    # -fomit-frame-pointer: the group arithmetic inlines the fused MULX blocks,
    # whose operands need every allocatable GPR including %rbp.  With a frame
    # pointer kept, Clang 18 at -O1/-O2 fails with "inline assembly requires
    # more registers than available" (GCC, -O0 and the X25519/NIST-P kernels
    # are unaffected).  Frame-pointer builds are common: the Valgrind lane
    # (-g -O1 -fno-omit-frame-pointer), sanitizer builds, and distributions
    # that package with -fno-omit-frame-pointer by default.  Release already
    # passes -fomit-frame-pointer globally, so shipped objects are unchanged.
    set_source_files_properties(${AMA_ED25519_MULX_SOURCES} PROPERTIES
        COMPILE_FLAGS "-mbmi2 -madx -fomit-frame-pointer")
    add_compile_definitions(AMA_HAVE_ED25519_FE64_MULX_IMPL)
    message(STATUS "Ed25519: MULX+ADX fe64 instantiation enabled (BMI2 + ADX, x86-64 GCC/Clang)")
endif()

# NIST prime-curve 4-limb Montgomery multiply, MULX+ADX (x86-64 GCC/Clang).
#
# Compiles src/c/x86/ama_nistp_mont_mulx.c with -mbmi2 -madx.  Defines
# AMA_HAVE_NISTP_MONT_MULX_IMPL so src/c/ama_nistp.c can declare
# ama_nistp_mont_mul4_mulx() and route the 4-limb case (P-256's field and
# its scalar field) to it behind the same CPUID bundle gate the X25519
# MULX kernel uses.
#
# Built unconditionally on x86-64 GCC/Clang for the same reason as the
# X25519 MULX kernel above: MULX and ADCX/ADOX are general-purpose ISA
# extensions rather than SIMD, and the runtime gate keeps the opcodes off
# hosts that do not report them.
#
# MSVC: not built.  The kernel is GCC/Clang extended inline assembly.
set(AMA_NISTP_MULX_SOURCES "")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64" AND NOT MSVC)
    set(AMA_NISTP_MULX_SOURCES
        src/c/x86/ama_nistp_mont_mulx.c
    )
    set_source_files_properties(${AMA_NISTP_MULX_SOURCES} PROPERTIES
        COMPILE_FLAGS "-mbmi2 -madx")
    add_compile_definitions(AMA_HAVE_NISTP_MONT_MULX_IMPL)
    message(STATUS "NIST P-curves: 4-limb Montgomery MULX+ADX kernel enabled")
endif()

# Keccak-f[1600] BMI1/BMI2 build (x86-64 / x86 GCC/Clang only).
#
# Compiles src/c/x86/ama_keccak_f1600_bmi.c with -mbmi -mbmi2.  The file
# holds no logic of its own: it instantiates the same round macros
# (src/c/internal/ama_keccak_round.h) as the portable permutation in
# src/c/ama_sha3.c, under flags that let the compiler select ANDN for
# chi's `(~b) & c` and RORX for the flag-free rotations.  Defines
# AMA_HAVE_KECCAK_BMI_IMPL so the dispatcher can pick up the extern
# declaration and gate it on ama_cpuid_has_keccak_bmi().
#
# Always built on x86 GCC/Clang regardless of AMA_ENABLE_SIMD, for the
# same reason the MULX+ADX X25519 kernel above is: BMI1 and BMI2 are
# general-purpose ISA extensions, not SIMD, and the runtime CPUID gate
# keeps the opcodes off hosts that lack them.  Turning AMA_ENABLE_SIMD
# off should disable vector paths, not integer instruction selection.
#
# MSVC: not built.  MSVC has no per-file switch that enables BMI1/BMI2
# without also raising the whole /arch level, which would change code
# generation for every other translation unit in the target.
set(AMA_KECCAK_BMI_SOURCES "")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|i[3-6]86|x86" AND NOT MSVC)
    set(AMA_KECCAK_BMI_SOURCES
        src/c/x86/ama_keccak_f1600_bmi.c
    )
    set_source_files_properties(${AMA_KECCAK_BMI_SOURCES} PROPERTIES
        COMPILE_FLAGS "-mbmi -mbmi2")
    add_compile_definitions(AMA_HAVE_KECCAK_BMI_IMPL)
    message(STATUS "SHA-3: Keccak-f[1600] BMI1/BMI2 kernel enabled (x86 GCC/Clang)")
endif()

# ARM NEON intrinsics (AArch64 only)
if(AMA_ENABLE_SIMD AND AMA_ENABLE_NEON)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
        set(AMA_NEON_SOURCES
            src/c/neon/ama_sha3_neon.c
            src/c/neon/ama_kyber_neon.c
            src/c/neon/ama_dilithium_neon.c
            src/c/neon/ama_sphincs_neon.c
            src/c/neon/ama_aes_gcm_neon.c
            src/c/neon/ama_chacha20poly1305_neon.c
            src/c/neon/ama_argon2_neon.c
        )
        if(NOT MSVC AND NOT AMA_FORCE_NO_ARM_CRYPTO)
            set_source_files_properties(${AMA_NEON_SOURCES} PROPERTIES
                COMPILE_FLAGS "-march=armv8-a+crypto")
            # The AES-GCM and SPHINCS+ NEON kernels are the two whose bodies
            # sit behind ARM Crypto Extension feature macros
            # (__ARM_FEATURE_AES / __ARM_FEATURE_SHA2), which only the
            # +crypto flag above turns on.  This definition says "those
            # kernels exist in this build", so the dispatcher can reference
            # them; without it, src/c/dispatch/ama_dispatch.c took the
            # address of ama_aes256_gcm_encrypt_neon / _decrypt_neon
            # unconditionally under AMA_HAVE_NEON_IMPL while
            # src/c/neon/ama_aes_gcm_neon.c compiled to a bare typedef.
            #
            # MSVC is the configuration that made that unlinkable: it never
            # defines the ACLE feature macros (they are GCC/Clang spellings),
            # takes no -march flag, and CMAKE_SYSTEM_PROCESSOR ARM64 sets
            # AMA_HAVE_NEON_IMPL for it — so every MSVC ARM64 build ended in
            # LNK2019 on two symbols the TU had not defined.  Reproduced here
            # with the equivalent GCC condition: compiling that TU for
            # aarch64 at -march=armv8-a (no +crypto) yields an object with
            # ZERO defined global symbols.
            #
            # It is not only about MSVC.  Any aarch64 toolchain targeting
            # baseline armv8-a without the Crypto Extensions reaches the same
            # state, and this is what makes such a build link and run: the
            # slots stay NULL and ama_aes256_gcm_encrypt falls through to its
            # own scalar path, which is what NULL slots already mean
            # everywhere else in this table.
            add_compile_definitions(AMA_HAVE_NEON_CRYPTO_EXT_IMPL)
            # The link problem this used to set a CMake variable for is solved
            # at SOURCE level instead: tests/c/test_aes_gcm_neon_equiv.c puts
            # its `extern` declarations and every call site behind
            # `#if defined(AMA_HAVE_NEON_CRYPTO_EXT_IMPL)`, so the target links
            # unconditionally and reports Skipped via SKIP_RETURN_CODE 77.
            # `set(AMA_NEON_CRYPTO_EXT ON)` stood here with a comment saying
            # tests/c/CMakeLists.txt used it to decide whether to build that
            # test; nothing ever read the variable, and the test is added
            # unconditionally.  Removed rather than left as dead configuration
            # describing a mechanism that does not exist.
        else()
            message(STATUS
                "SIMD: no ARM Crypto Extension feature macros (MSVC ARM64, or "
                "AMA_FORCE_NO_ARM_CRYPTO) — NEON AES-GCM kernels not built; "
                "AES-GCM uses the portable path and the dispatch slots stay "
                "NULL")
        endif()
        message(STATUS "SIMD: ARM NEON hand-written intrinsics enabled (8 algorithms)")
        # Tell dispatch code that NEON implementations are linked in
        add_compile_definitions(AMA_HAVE_NEON_IMPL)
    endif()
endif()

# ARM SVE2 intrinsics (ARMv9 only — stretch goal)
if(AMA_ENABLE_SIMD AND AMA_ENABLE_SVE2)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
        set(AMA_SVE2_SOURCES
            src/c/sve2/ama_sha3_sve2.c
            src/c/sve2/ama_kyber_sve2.c
            src/c/sve2/ama_dilithium_sve2.c
            src/c/sve2/ama_sphincs_sve2.c
            src/c/sve2/ama_aes_gcm_sve2.c
            src/c/sve2/ama_ed25519_sve2.c
            src/c/sve2/ama_chacha20poly1305_sve2.c
            src/c/sve2/ama_argon2_sve2.c
        )
        if(NOT MSVC)
            # No auto-vectoriser in the SVE2 kernels, for the reason the
            # AVX-512 and VAES kernels have none (AMA_STATIC_CT_KERNEL_FLAGS
            # above): Valgrind cannot execute SVE, so these objects are held
            # to Arm's DIT list by reading them (tools/check_ct_operand.py
            # --static, the secret-operand-check-arm64 job), and a listing
            # admits only what the source wrote.  Measured 2026-11-10 with
            # the vectoriser on: gcc 13.3 turned the scalar Keccak and the
            # scalar reductions into WHILELO, UQDECD and FMOV, and clang 18.1
            # computed a trip count with UDIV; none is on the list.  The
            # x86-only -mtune-ctrl of that variable is not wanted here.
            set_source_files_properties(${AMA_SVE2_SOURCES} PROPERTIES
                COMPILE_FLAGS "-march=armv9-a+sve2 -fno-tree-vectorize -fno-tree-slp-vectorize")
            # AMA_HAVE_SVE2_IMPL says "the SVE2 kernels exist in this build", so
            # src/c/dispatch/ama_dispatch.c may take the addresses of the nine
            # SVE2 kernel symbols src/c/sve2/ama_sve2_internal.h declares.  It
            # MUST sit inside this NOT-MSVC guard,
            # beside the +sve2 flag, for the same reason the NEON block above
            # conditions AMA_HAVE_NEON_CRYPTO_EXT_IMPL: every SVE2 TU guards its
            # whole body on __ARM_FEATURE_SVE2, which ONLY -march=...+sve2
            # defines.  MSVC never takes that flag and never defines the ACLE
            # macro, yet CMAKE_SYSTEM_PROCESSOR ARM64 reached this block — so
            # with the definition outside the guard every SVE2 TU compiled to an
            # object with zero defined symbols while the dispatcher still
            # referenced all nine under AMA_HAVE_SVE2_IMPL: LNK2019 unresolved
            # externals, the exact MSVC ARM64 break the NEON rewrite removed
            # (audit H5).  Reproduced with the equivalent GCC condition:
            # compiling any SVE2 TU for aarch64 WITHOUT +sve2 yields an object
            # with zero defined global symbols.
            add_compile_definitions(AMA_HAVE_SVE2_IMPL)
            message(STATUS "SIMD: ARM SVE2 hand-written intrinsics enabled (8 algorithms)")
        else()
            # Same fall-through the NEON block documents: the SVE2 sources still
            # compile (to empty objects), the dispatcher does not reference them,
            # and the SVE2 dispatch slots stay NULL — every kernel falls through
            # to the path a NULL slot already means everywhere else in the table.
            message(STATUS
                "SIMD: no SVE2 feature macro (MSVC ARM64 takes no -march flag and "
                "never defines __ARM_FEATURE_SVE2) — SVE2 kernels not built; the "
                "dispatcher does not reference them and the SVE2 slots stay NULL")
        endif()
    endif()
endif()

# AES-NI + PCLMULQDQ for x86 — applied per-file (not globally) to prevent
# illegal-instruction crashes on CPUs without AES-NI.  Runtime dispatch via
# ama_cpuid.c selects the correct path.
#
# Independent of AMA_ENABLE_SIMD, and now ACTUALLY so.  This block carried that
# claim — "Disabling SIMD should not disable hardware AES acceleration" — while
# the only x86 AES-NI kernel in the tree lived in AMA_AVX2_SOURCES, compiled
# only inside `if(AMA_ENABLE_SIMD AND AMA_ENABLE_AVX2)`, and while the one
# flag this block actually set went to src/c/ama_aes_gcm.c, which contains zero
# SIMD intrinsics (grep: 0 occurrences of _mm_/_mm256_/__m128i) and from which
# no compiler synthesises AESENC.  So the flag emitted nothing, the STATUS line
# advertised an acceleration that was not being enabled, and the documented
# independence was inverted: turning SIMD off turned hardware AES off.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64|x86")
    # ama_sha256_ni.c is unconditionally compiled into the library on x86
    # (its body is #if-guarded to x86), so the SHA-NI compression kernel is
    # always linked.  Tell the ama_sha256.c dispatcher it may reference the
    # kernel — mirrors AMA_HAVE_NEON_IMPL / AMA_HAVE_SVE2_IMPL below.  Builds
    # that do NOT link the kernel (e.g. the standalone dudect harness) leave
    # this undefined and fall back to the scalar SHA-256 core.
    add_compile_definitions(AMA_HAVE_X86_SHANI_IMPL)
    # The AES-NI AES-GCM kernel, gated on the architecture alone — but on
    # 64-bit x86 only, which is NARROWER than the enclosing block.
    #
    # The enclosing condition includes a bare `x86` because ama_sha256_ni.c
    # guards its body on `__x86_64__ || _M_X64 || __i386__ || _M_IX86` and so
    # genuinely builds 32-bit.  ama_aes_gcm_avx2.c does not: its guard is
    # `__x86_64__ || _M_X64`.  Defining AMA_HAVE_X86_AESNI_IMPL on a 32-bit
    # target would therefore hand the dispatcher a macro over an EMPTY
    # translation unit, and the reference to ama_aes256_gcm_encrypt_avx2 it
    # then compiles has nothing to link against.  `x86` is what
    # CMAKE_SYSTEM_PROCESSOR reports for a 32-bit MSVC target, so this is
    # reachable rather than theoretical.
    #
    # Matched to the kernel's own guard, not to its neighbour's.
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|AMD64")
        set(AMA_X86_AESNI_SOURCES src/c/avx2/ama_aes_gcm_avx2.c)
        add_compile_definitions(AMA_HAVE_X86_AESNI_IMPL)
    else()
        message(STATUS "AES-NI/PCLMULQDQ: ${CMAKE_SYSTEM_PROCESSOR} is not 64-bit x86 "
                       "— kernel not compiled, dispatcher uses the bitsliced software path")
    endif()
    if(NOT MSVC)
        # SHA-NI (Intel SHA Extensions) for the x86 SHA-256 compression kernel.
        # Per-file only — the whole-library scalar SHA-256 stays baseline so the
        # binary runs on CPUs without SHA-NI; ama_cpuid.c selects at runtime.
        #
        # NOT conditioned on AMA_X86_AESNI_SOURCES: ama_sha256_ni.c builds on
        # 32-bit x86 too, so tying its flags to the 64-bit-only AES-NI kernel
        # would silently drop -msha on exactly the targets the enclosing `x86`
        # alternative exists to cover.
        set_source_files_properties(src/c/ama_sha256_ni.c PROPERTIES
            COMPILE_FLAGS "-msha -mssse3 -msse4.1")
        message(STATUS "SHA-NI: per-file flags for ama_sha256_ni.c only")

        if(AMA_X86_AESNI_SOURCES)
            set_source_files_properties(${AMA_X86_AESNI_SOURCES} PROPERTIES
                COMPILE_FLAGS "-maes -mpclmul -mssse3 -msse4.1")
            # Note: ama_aes_bitsliced.c intentionally does NOT get
            # -maes/-mpclmul — it is the constant-time software fallback for
            # CPUs without AES-NI, and neither does src/c/ama_aes_gcm.c, which
            # has no intrinsics to enable.
            message(STATUS "AES-NI/PCLMULQDQ: per-file flags for ama_aes_gcm_avx2.c "
                           "(architecture-gated, independent of AMA_ENABLE_SIMD)")
        endif()
    else()
        message(STATUS "AES-NI/PCLMULQDQ/SHA-NI: MSVC detected — intrinsics available by default")
    endif()
endif()

# LTO for release builds
if(AMA_ENABLE_LTO)
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE TRUE)
endif()

# Source files
set(AMA_SOURCES
    src/c/ama_core.c
    src/c/ama_consttime.c
    # Constant-time Base64 / Base64url (RFC 4648): the private-key PEM and JWK
    # encodings.  Self-contained and table-free, so unconditional.
    src/c/ama_base64.c
    src/c/ama_sha3.c
    src/c/ama_hkdf.c
    # Agent-instance binding (INVARIANT-30): domain separation + fail-closed
    # capability policy over SHA3-256 / HMAC-SHA3-256 / HKDF.  No new
    # algorithms and no new dependencies.  It references no PQC symbol, so it
    # belongs in the unconditional list next to ama_hkdf.c rather than in the
    # AMA_USE_NATIVE_PQC block below.
    src/c/ama_agent_binding.c
    # Ascon-AEAD128 + Ascon-Hash256 (NIST SP 800-232).  Self-contained: it
    # references no PQC symbol and no other primitive in this library, so it
    # belongs in the unconditional list.  That is deliberate rather than
    # incidental — the constrained targets Ascon exists for are the ones most
    # likely to build with AMA_USE_NATIVE_PQC=OFF, and an Ascon that vanished
    # in that configuration would miss its own use case.
    src/c/ama_ascon.c
    # SHA-2 primitives and their HMAC keyed constructions.  These are NOT
    # PQC-specific: the always-built ama_hkdf.c defines the public HKDF-SHA-2
    # variants (ama_hkdf_sha256/384/512) which call ama_hmac_sha256 /
    # ama_hmac_sha384, and ama_hmac_sha256 in turn calls the runtime-dispatched
    # SHA-256 core (scalar + x86 SHA-NI kernel).  Keeping them here — rather
    # than in the AMA_USE_NATIVE_PQC block below — means the SHA-2/HMAC symbols
    # resolve for every configuration (including AMA_USE_NATIVE_PQC=OFF) so the
    # library and the standalone dudect harness both link.  The x86 SHA-NI
    # per-file flags (-msha -mssse3 -msse4.1) are applied to ama_sha256_ni.c
    # further down, independent of which source list it sits in.
    src/c/ama_sha256.c
    src/c/ama_sha256_ni.c
    src/c/ama_hmac_sha256.c
    src/c/ama_hmac_sha384.c
    # Public SHA-512/384 one-shots (surface the internal/ama_sha2.h core to
    # the Python layer) and PBKDF2-HMAC-SHA256/512 (SP 800-132) on the same
    # cores.  Unconditional for the same reason the rest of the SHA-2 block
    # is: they are not PQC-specific, and the Python layer binds them in
    # every configuration (INVARIANT-1 — no stdlib hashlib for primitives).
    src/c/ama_sha512.c
    src/c/ama_pbkdf2.c
    # HSS/LMS verification (RFC 8554).  Consumes only SHA-256, holds no secret
    # and keeps no state, so it belongs in the unconditional list: the
    # firmware-update verifiers this exists for are exactly the constrained
    # targets most likely to build with AMA_USE_NATIVE_PQC=OFF, and an
    # HSS verifier that vanished in that configuration would miss its own use
    # case.  Signing is deliberately absent — see the file header.
    src/c/ama_lms.c
    src/c/ama_ed25519.c
    src/c/ama_aes_gcm.c
    src/c/ama_cpuid.c
    src/c/ama_secure_memory.c
    ${AMA_DISPATCH_SOURCES}
    ${AMA_AVX2_SOURCES}
    ${AMA_X86_AESNI_SOURCES}
    ${AMA_AVX512_SOURCES}
    ${AMA_X25519_MULX_SOURCES}
    ${AMA_ED25519_MULX_SOURCES}
    ${AMA_KECCAK_BMI_SOURCES}
    ${AMA_NISTP_MULX_SOURCES}
    ${AMA_NEON_SOURCES}
    ${AMA_SVE2_SOURCES}
)

# Add native PQC source files when enabled.  NOTE: the SHA-2 / HMAC-SHA-2
# sources (ama_sha256.c, ama_sha256_ni.c, ama_hmac_sha256.c,
# ama_hmac_sha384.c) were moved UP into the unconditional AMA_SOURCES list
# above — they back the always-built HKDF-SHA-2 public API and are not
# PQC-specific.  Leaving them here would fail AMA_USE_NATIVE_PQC=OFF builds
# with undefined references from ama_hkdf.c.
if(AMA_USE_NATIVE_PQC)
    list(APPEND AMA_SOURCES
        src/c/ama_platform_rand.c
        src/c/ama_kyber.c
        src/c/ama_dilithium.c
        src/c/ama_slhdsa.c
        src/c/ama_secp256k1.c
        # NIST prime curves P-256/384/521 (ECDSA + ECDH).  Depends on the
        # HMAC-SHA-2 family for RFC 6979 and on ama_platform_rand.c for
        # keygen and the hedged signer, so it belongs in this block rather
        # than the unconditional list — ama_platform_rand.c is only added
        # here.  It references no PQC symbol otherwise.
        src/c/ama_nistp.c
        src/c/ama_frost.c
        src/c/ama_x25519.c
        src/c/ama_argon2.c
        src/c/ama_chacha20poly1305.c
    )
    message(STATUS "Native PQC enabled: ML-DSA-65, Kyber-1024, SPHINCS+-256f (zero OpenSSL dependency)")
endif()

# Constant-time AES S-box (bitsliced algebraic decomposition).
#
# INVARIANT-20 hardening (audit Issue 5): if the operator opts out of
# the constant-time path via -DAMA_AES_CONSTTIME=OFF, require an
# explicit acknowledgement via -DAMA_AES_TABLE_INSECURE=ON.  This
# closes the silent-footgun problem where a downstream packager could
# disable the bitsliced default by mistake (CMakeCache.txt edit,
# stale -D from a copy-pasted command) and ship a table-based path
# vulnerable to Bernstein 2005 / Osvik-Shamir-Tromer 2006 cache-timing.
#
# The bitsliced default is preserved.  On hardware with AES-NI / ARMv8
# crypto extensions, the runtime dispatcher promotes to a hardware
# kernel regardless of which compile-time S-box was selected — but
# the compile-time fallback for hosts without AES-NI must remain the
# constant-time bitsliced path unless the operator has explicitly
# acknowledged the risk.  Inspect the active runtime backend with
# `ama_aes_gcm_active_backend()`.
if(NOT AMA_AES_CONSTTIME AND NOT AMA_AES_TABLE_INSECURE)
    message(FATAL_ERROR
        "AMA_AES_CONSTTIME=OFF requires AMA_AES_TABLE_INSECURE=ON to acknowledge\n"
        "  the cache-timing exposure (INVARIANT-20).  The table-based AES S-box\n"
        "  is NOT safe in shared-tenant or side-channel-sensitive deployments\n"
        "  (Bernstein 2005, Osvik-Shamir-Tromer 2006).\n"
        "\n"
        "  To build the constant-time path (recommended):  drop -DAMA_AES_CONSTTIME=OFF.\n"
        "  To build the table path anyway (NOT recommended): also pass\n"
        "      -DAMA_AES_TABLE_INSECURE=ON\n"
        "  with a justification recorded in the build script comment / CHANGELOG.\n"
        "  Inspect the runtime backend at startup with ama_aes_gcm_active_backend().")
endif()
if(AMA_AES_CONSTTIME)
    list(APPEND AMA_SOURCES src/c/ama_aes_bitsliced.c)
    message(STATUS "AES backend: constant-time bitsliced S-box (cache-timing safe)")
else()
    message(WARNING
        "AES backend: table-based S-box (AMA_AES_TABLE_INSECURE=ON acknowledged).\n"
        "             NOT safe on shared-tenant CPUs without AES-NI.  Verify\n"
        "             the dispatcher promotes to a hardware backend on every\n"
        "             target host (`ama_aes_gcm_active_backend()`).")
endif()

# The stack wipe of a cl.exe x64 build is assembly (INVARIANT-6).
#
# A wipe has to write every byte of its depth and leave nothing of its own
# under it.  cl.exe lays out a C function's frame itself and has no inline
# assembly on x64 to write it with; the C form was measured on 2026-12-05
# (the first stack test ever run on a library cl.exe built) leaving a return
# address 72 bytes under every depth and sixteen unwritten bytes at the top.
# src/c/ama_stack_wipe_win64.asm has the routines and the measurement;
# src/c/internal/ama_stack_wipe.h selects them by the same three conditions
# as here, so a build that satisfies one side and not the other stops at the
# link with the frame functions undefined, or defined twice.  clang-cl has
# GNU C inline assembly and takes the C form; ARM64EC reports its own
# architecture ID and is not x64 here.
#
# An object library of its own, whose object every library target then
# takes: a target's compile definitions go to every language in it, and the
# library targets carry one whose value is a quoted string
# (AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX), written for cl.exe's command line.
# The assembler is handed none of them.
set(AMA_STACK_WIPE_WIN64_MASM OFF)
if(CMAKE_C_COMPILER_ID STREQUAL "MSVC" AND CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
    enable_language(ASM_MASM)
    add_library(ama_stack_wipe_win64 OBJECT src/c/ama_stack_wipe_win64.asm)
    list(APPEND AMA_SOURCES $<TARGET_OBJECTS:ama_stack_wipe_win64>)
    set(AMA_STACK_WIPE_WIN64_MASM ON)
    message(STATUS "Stack wipe: assembled (ml64), src/c/ama_stack_wipe_win64.asm")
endif()

# src/c/ama_x25519.c and src/c/ama_sha3.c are compiled with the
# auto-vectoriser off.
#
# Both work on 64-bit words in general registers, and every instruction the
# secret-operand gate (tools/check_ct_operand.py) sees a secret reach there
# is one the vendor lists name.  Whether it stays so was the compiler's
# choice, and the compiler that builds the Linux wheels chose otherwise.
# They are compiled in manylinux_2_28, whose compiler is GCC 14 (14.2.1
# 20250110, Red Hat 14.2.1-11), and until 2026-12-05 no lane measured a
# library it made.  Measured that day in an LTO shared library built in that
# image, the form the wheels ship:
#
#   ama_x25519.c  The SLP vectoriser pairs two adjacent limb stores of the
#                 squaring chain in fe64_invert_with_ops into one 128-bit
#                 store and assembles the vector with MOVHPS from a limb it
#                 had spilled (`movhps xmm8, [rsp]` in x25519_scalarmult, 38
#                 secret-consuming executions in one X25519 and 76 in one
#                 batch of four).  Built by that compiler, `main` (c0f2254)
#                 and the 5.0.0 release commit (702e253) have no MOVHPS on
#                 that path and the gate's two X25519 targets pass on them;
#                 f827341, on the branch that added the register clearing at
#                 the public exits, has it and fails.  This one was never in
#                 a released wheel, and nothing but the compiler's choice
#                 kept it out.
#
#   ama_sha3.c    The loop that XORs a rate block into the Keccak state is
#                 vectorised two lanes to a step in ama_sha3_512, and each
#                 pair of state lanes is loaded with MOVQ and MOVHPS (eight
#                 sites).  The state is secret from the second block of a
#                 secret message on: the 400-octet secret of the `hkdf`
#                 taint driver reaches the eight sites sixteen times.  This
#                 one predates the branch: `main`
#                 and 5.0.0, built by that compiler, have the same eight
#                 sites, so the released 5.0.0 Linux wheels are to be
#                 assumed to have them.  No driver hashed a secret longer
#                 than one block through that entry point, so no lane on
#                 any compiler asked; the `hkdf` taint driver does now, for
#                 every public hash and XOF.  The library's own callers of
#                 SHA3-512 hash 33 and 64 octets (ML-KEM's G), one block:
#                 before this cure the gate's ML-KEM targets passed on the
#                 wheel compiler's libraries of this tree, with the eight
#                 sites in them.
#
# MOVHPS is not on Intel's DOIT list, so nothing bounds its timing by its
# operands' values.  GCC 13.3 and 15.2 and clang 18.1 and 21.1 formed
# neither, and those were the compilers the gate ran.
#
# With the two flags neither path has the instruction and the gate passes
# on the wheel compiler's shared object (its thirteen targets) and on its
# AMA_TESTING_MODE archive (all twenty-five).  GCC records the flags per
# function, so they survive LTO; a function of these files that LTO inlines
# into another file's is compiled as that file is, which is why the
# statement that holds is the measurement and not the flag:
# dudect.yml's secret-operand-check builds both libraries in the pinned
# manylinux image on every run and holds them to the gate.
# docs/constant-time-testing.md has the measurements.
#
# What it costs, measured (callgrind, benchmarks/ic_driver.c): X25519 is
# 0.09% more instructions under the wheel compiler, 0.04% under GCC 13.3
# and 1.15% under GCC 15.2, where the vectoriser's own instructions were
# 175 of 709,003 and the difference is scalar moves the register allocator
# adds without it; SHA3-256 and SHA3-512 are 0.10% and 0.11% more under GCC
# 15.2, and ML-KEM and ML-DSA, which hash through this file, at most 0.17%.
# The intrinsics kernels (src/c/avx2/ and the others) are other translation
# units and are not affected.
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set_property(SOURCE src/c/ama_x25519.c src/c/ama_sha3.c
                 APPEND PROPERTY COMPILE_OPTIONS
                 -fno-tree-vectorize -fno-tree-slp-vectorize)
endif()

# Threading: ama_cpuid.c uses pthread_once (POSIX) or InitOnceExecuteOnce
# (Windows) for thread-safe one-time initialization (INVARIANT-15).
# CMake's Threads package resolves to -lpthread on Linux, nothing extra on
# macOS (pthreads are in libSystem), and is a no-op on Windows (MSVC path
# uses InitOnceExecuteOnce from synchapi.h, linked automatically).
# AArch64: the portable C sources never use a SIMD/FP register.
#
# gcc 13 on AArch64 auto-vectorised and register-allocated the portable
# (non-NEON) C into the SIMD file, moving secret words across with FMOV
# (general <-> SIMD), which Arm's DIT list does not name: 514 such FMOVs over
# the library, among them the X25519 ladder's output, P-256 signing, ML-DSA
# signing, SHA-256 and bitsliced AES (static census, 2026-11-08), and the
# secret-operand gate's first AArch64 run failed on them.  -mgeneral-regs-only
# makes that impossible in these files: every portable source compiles under
# it and then contains no SIMD instruction at all.  The NEON and SVE2 kernels
# keep their own flags and are held to the DIT list by the same gate.  MSVC
# has no equivalent switch and is not analysed (docs/constant-time-testing.md).
#
# What the flag costs, measured after the fact (CHANGELOG, 2026-12-05): with
# no SIMD register there is no vector code either, and the ML-KEM and ML-DSA
# whole-polynomial loops gcc had vectorised went back to one coefficient a
# step -- 15 to 17% more instructions per ML-KEM operation, 8.6% per ML-DSA
# signature.  The flag stays; those loops are NEON kernels in src/c/neon/,
# reached through the dispatch table, and the AArch64 leg of the
# instruction-count lane is what measures the next loop this takes away.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64" AND
   CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    include(CheckCCompilerFlag)
    check_c_compiler_flag(-mgeneral-regs-only AMA_HAVE_GENERAL_REGS_ONLY)
    if(NOT AMA_HAVE_GENERAL_REGS_ONLY)
        message(FATAL_ERROR
            "${CMAKE_C_COMPILER_ID} rejected -mgeneral-regs-only: without it the "
            "portable C moves secrets through SIMD registers with FMOV, which is "
            "not on Arm's DIT list")
    endif()
    set(_ama_general_regs_sources ${AMA_SOURCES})
    if(AMA_NEON_SOURCES)
        list(REMOVE_ITEM _ama_general_regs_sources ${AMA_NEON_SOURCES})
    endif()
    if(AMA_SVE2_SOURCES)
        list(REMOVE_ITEM _ama_general_regs_sources ${AMA_SVE2_SOURCES})
    endif()
    set_property(SOURCE ${_ama_general_regs_sources}
                 APPEND PROPERTY COMPILE_OPTIONS -mgeneral-regs-only)
    # The NEON kernels need the SIMD file, so they cannot take the flag above;
    # what they must not have is the auto-vectoriser rewriting their scalar
    # parts (it added FMOVs to the Kyber and ML-DSA NTT bodies on top of what
    # the intrinsics ask for).  Their explicit intrinsics are unaffected, and
    # the lane moves the intrinsics themselves lowered to FMOV are pinned to
    # UMOV/DUP/INS in src/c/neon/ama_neon_dit.h.
    if(AMA_NEON_SOURCES)
        set_property(SOURCE ${AMA_NEON_SOURCES} APPEND PROPERTY COMPILE_OPTIONS
                     -fno-tree-vectorize -fno-tree-slp-vectorize)
    endif()
    # Register residue.  Under -mgeneral-regs-only, AMA_API's
    # zero_call_used_regs("all") clears x0-x18 and no SIMD register, so the
    # kernels clear their own: every NEON and SVE2 entry point is declared
    # with AMA_SIMD_CLEAR_REGS (src/c/internal/ama_simd_clear_regs.h).  It is
    # a function attribute because a per-file -fzero-call-used-regs is
    # applied by GCC at LTO link time, not per function, and was measured to
    # have no effect in the default LTO build.  A compiler that does not know
    # the attribute is refused here: the header defines the macro empty for it
    # (so a static analyser's front end can still parse the declarations), and
    # this check keeps that from ever reaching a built library.
    include(CheckCSourceCompiles)
    check_c_source_compiles("
        #if !defined(__has_attribute) || !__has_attribute(zero_call_used_regs)
        #error zero_call_used_regs unknown
        #endif
        static __attribute__((zero_call_used_regs(\"all\"))) int ama_probe(void) { return 0; }
        int main(void) { return ama_probe(); }" AMA_HAVE_ZERO_CALL_USED_REGS_ATTR)
    if(NOT AMA_HAVE_ZERO_CALL_USED_REGS_ATTR)
        message(FATAL_ERROR
            "${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} lacks "
            "__attribute__((zero_call_used_regs)) (GCC 11+, Clang 15+): without it "
            "the NEON and SVE2 kernels return with secrets in SIMD registers "
            "(src/c/internal/ama_simd_clear_regs.h)")
    endif()
    # Both compilers would turn copy loops back into libc memcpy calls, which
    # copy through q0-q3: clang's loop-idiom pass (as on x86-64, above), and
    # GCC's loop distribution, which made ten such calls in six functions
    # (DER encoding, secp256k1 signing, the ML-DSA NEON NTT staging, SLH-DSA
    # WOTS; gcc 13.3, read from the disassembly).  On x86-64 the string-op
    # strategy pin expands those copies inline; AArch64 GCC has no such pin.
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-builtin-memcpy -fno-builtin-memmove")
    elseif(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-tree-loop-distribute-patterns")
    endif()
endif()

find_package(Threads REQUIRED)

# OpenSSL: deliberately NOT probed.  Every cryptographic operation is a
# native AMA implementation (INVARIANT-1), nothing in this build consumes
# OPENSSL_FOUND, and a find_package() whose result feeds nothing is dead
# weight that invites the suspicion it exists to hide a linkage.  A
# downstream that passes -DOPENSSL_ROOT_DIR gets an unused-variable warning
# from CMake, which is the honest answer.

function(ama_apply_integrity_anchor target)
    target_compile_definitions(${target} PRIVATE
        AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX="${AMA_INTEGRITY_TRUST_ANCHOR_PUBKEY_HEX}")
endfunction()

# Create shared library
# Note: on MSVC the header provides explicit __declspec(dllexport) via AMA_API,
# so WINDOWS_EXPORT_ALL_SYMBOLS is not needed (and would trigger cmake -E
# __create_def which crashes on large translation units).
if(AMA_BUILD_SHARED)
    add_library(ama_cryptography_shared SHARED ${AMA_SOURCES})
    set_target_properties(ama_cryptography_shared PROPERTIES
        OUTPUT_NAME "ama_cryptography"
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
        PUBLIC_HEADER "include/ama_cryptography.h;include/ama_dispatch.h"
        POSITION_INDEPENDENT_CODE ON
    )
    target_compile_definitions(ama_cryptography_shared PRIVATE AMA_BUILDING_SHARED)
    if(AMA_STACK_WIPE_WIN64_MASM)
        # ama_secure_stack_wipe() is defined in assembly on this build, and
        # __declspec(dllexport) exports only what a C translation unit
        # defines.  It is the one export stated to the linker by name; the
        # c-library-msvc job reads the DLL's export table back.
        target_link_options(ama_cryptography_shared PRIVATE "/EXPORT:ama_secure_stack_wipe")
    endif()

    if(AMA_USE_NATIVE_PQC)
        target_compile_definitions(ama_cryptography_shared PRIVATE AMA_USE_NATIVE_PQC)
    endif()
    if(AMA_AES_CONSTTIME)
        target_compile_definitions(ama_cryptography_shared PRIVATE AMA_AES_CONSTTIME)
    endif()
    if(AMA_KYBER_BUILD_DIAGNOSTICS)
        target_compile_definitions(ama_cryptography_shared PRIVATE AMA_KYBER_BUILD_DIAGNOSTICS)
    endif()
    ama_apply_integrity_anchor(ama_cryptography_shared)

    # Threading (INVARIANT-15): pthread_once on POSIX, InitOnceExecuteOnce on Windows
    target_link_libraries(ama_cryptography_shared PRIVATE Threads::Threads)

    # Windows: link bcrypt for BCryptGenRandom (used by ama_platform_rand.c)
    if(WIN32)
        target_link_libraries(ama_cryptography_shared PRIVATE bcrypt)
    endif()

    # Export only the ama_* ABI from the shared library (audit B2).
    #
    # Off-Windows AMA_API carries no visibility attribute (while the library
    # builds it carries only zero_call_used_regs), so the linked .so exported all of
    # its ~246 defined symbols -- at the time including six un-prefixed names
    # from the since-removed vendored Ed25519 tree and one mutable data symbol,
    # any of which a process loading a second copy of that code could have
    # interposed (ELF flat-namespace interposition; a static consumer's symbols
    # always win), bypassing the canonical-R/S/y hardening -- and once .so.5
    # publishes, every exported name becomes an ABI promise.  This is the release that must carry
    # the fix, since the SONAME already moves .so.4 -> .so.5.
    #
    # A version script restricts the dynamic symbol table to ama_* and localises
    # everything else; -Bsymbolic-functions binds AMA's own intra-library calls
    # (an exported entry point calling an internal helper) internally so
    # they are not interposable even before a SONAME consumer relinks.  MSVC
    # controls exports through AMA_API/__declspec on the header; macOS uses a
    # two-level namespace and the exported-symbols list for parity.
    if(APPLE)
        # cmake/ama_exports.macos.sym listed `_ama_*` and nothing else, so the
        # dylib published EVERY ama_* symbol, including every one the version
        # script above localises (thirty names at the time; the `local:` block
        # has grown since, and the list generated below grows with it).
        # Measured on the macOS lanes the moment the
        # export check reached them: ama_randombytes, ama_sha256_init and
        # ama_keccak_f1600_generic -- a raw Keccak permutation with no NULL
        # checks and no CPUID gate -- were resolvable by name from the shipped
        # dylib.  A Mach-O exported-symbols list cannot express "these, except
        # those": it has wildcards but no negation.
        #
        # So the control is inverted to -unexported_symbols_list, which can.
        # That drops the `_ama_*` inclusion wildcard, and measurement says it
        # costs nothing: linked with no export control at all this library
        # publishes 241 globals and ALL 241 are ama_*, so the wildcard hid
        # nothing the exclusion list does not.  (It was written when the
        # vendored Ed25519 tree contributed un-prefixed names; that tree is
        # gone, and tools/check_vendor_isolation.py keeps it gone.)
        #
        # The list is GENERATED from the version script's own `local:` block
        # rather than maintained beside it.  Two hand-kept lists are how the
        # two platforms came to disagree in the first place.
        set(_ama_unexported "")
        set(_ama_in_local FALSE)
        file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ama_exports.map" _ama_map_lines)
        foreach(_ama_line IN LISTS _ama_map_lines)
            if(_ama_line MATCHES "^[ 	]*local:")
                set(_ama_in_local TRUE)
            elseif(_ama_in_local AND _ama_line MATCHES "^[ 	]*(ama_[A-Za-z0-9_]+)[ 	]*;")
                string(APPEND _ama_unexported "_${CMAKE_MATCH_1}\n")
            endif()
        endforeach()
        if(_ama_unexported STREQUAL "")
            message(FATAL_ERROR
                "cmake/ama_exports.map yielded no `local:` symbols, so the macOS "
                "dylib would publish every internal helper. Fail the configure "
                "rather than link an unrestricted export table.")
        endif()
        set(_ama_unexported_file
            "${CMAKE_CURRENT_BINARY_DIR}/ama_exports.macos.unexported.sym")
        file(WRITE "${_ama_unexported_file}" "${_ama_unexported}")
        target_link_options(ama_cryptography_shared PRIVATE
            "-Wl,-unexported_symbols_list,${_ama_unexported_file}")
        set_property(TARGET ama_cryptography_shared APPEND PROPERTY
            LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ama_exports.map")
    elseif(WIN32 AND NOT MSVC)
        # MinGW.  PE has no version script; a .def states the export table
        # outright, and that is the only control that closes this class.  GCC
        # propagates a public entry point's dllexport to the clones its
        # interprocedural passes create, so `ama_hmac_sha256.part.0` -- a
        # partial-inlining fragment with a compiler-chosen signature and none of
        # the entry point's argument checks -- reached the DLL's export table.
        # Measured, both narrower controls fail: -Wl,--exclude-all-symbols
        # suppresses AUTO-export rather than an explicit dllexport and left the
        # count at 191 either way, and -fno-partial-inlining merely produced
        # `.constprop.0` instead.  The suffix is not a fixed set, so naming
        # clones is not a fix.
        #
        # The list is GENERATED from the AMA_API declarations and the version
        # script's `local:` block -- never written by hand, which is the failure
        # cmake/ama_exports.macos.sym already had.  Measured equivalence on the
        # cross-built DLL (2026-09-20): the derived set was EXACTLY the real
        # export table, and the clone is excluded by construction because
        # nothing declares one.  The count is not fixed here; it moves with the
        # headers, and tests/test_documentation_integrity_gates.py re-derives
        # the list (test_the_generated_list_is_the_declared_abi).
        # AMA_API must expand to NOTHING here: GNU ld unions a .def with the
        # dllexport'd set rather than restricting to it (measured -- a .def
        # naming one of two dllexport'd functions exports both), so with the
        # attribute left on, the .def cannot remove the clone that inherits it.
        target_compile_definitions(ama_cryptography_shared PRIVATE AMA_EXPORTS_FROM_DEF)
        set(_ama_def_file "${CMAKE_CURRENT_BINARY_DIR}/ama_cryptography.def")
        # The list is restricted to the entry points THIS configuration
        # defines.  The headers declare every one unconditionally, and a .def
        # naming a function nothing compiles is a hard GNU ld error ("cannot
        # export ama_argon2id: symbol not defined"): with AMA_USE_NATIVE_PQC=OFF
        # that was 92 names and no DLL.  The target's own SOURCES are passed
        # rather than a restatement of which files the PQC block adds, so the
        # two cannot drift.
        get_target_property(_ama_def_sources ama_cryptography_shared SOURCES)
        execute_process(
            COMMAND "${CMAKE_COMMAND}"
                    "-DAMA_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
                    "-DAMA_DEF_OUTPUT=${_ama_def_file}"
                    "-DAMA_DEF_SOURCES=${_ama_def_sources}"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate_pe_def.cmake"
            RESULT_VARIABLE _ama_def_result
            OUTPUT_VARIABLE _ama_def_output
            ERROR_VARIABLE _ama_def_output)
        if(NOT _ama_def_result EQUAL 0)
            message(FATAL_ERROR
                "could not generate the PE export definition: ${_ama_def_output}")
        endif()
        # The .def is an ordinary link input to GNU ld for a PE target.
        target_link_options(ama_cryptography_shared PRIVATE "${_ama_def_file}")
        set_property(TARGET ama_cryptography_shared APPEND PROPERTY
            LINK_DEPENDS "${_ama_def_file}")
        # Re-run the configure when anything the list is derived from changes,
        # so adding an AMA_API entry point cannot silently leave it unexported.
        # The .c files are inputs too: the list keeps a declared name only
        # where a compiled source defines it.
        # tools/check_public_api_docs.py is the backstop: it fails when a
        # declared entry point is neither exported nor deliberately localised.
        file(GLOB_RECURSE _ama_def_inputs
            "${CMAKE_CURRENT_SOURCE_DIR}/include/*.h"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/c/*.h"
            "${CMAKE_CURRENT_SOURCE_DIR}/src/c/*.c")
        set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
            ${_ama_def_inputs}
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ama_exports.map"
            "${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate_pe_def.cmake")
    elseif(NOT MSVC)
        # The script the linker sees is cmake/ama_exports.map with every local:
        # name THIS build does not define removed, generated from the objects
        # just before the link (cmake/filter_exports_map.cmake says why and
        # how).  The source map names the kernels of every architecture and
        # configuration; lld >= 16 refuses a version-script name that matches
        # nothing (--no-undefined-version is its default), and measured with
        # ld.lld 18.1.3 the library did not link at all.  GNU ld's result is
        # unchanged: the names dropped are exactly the ones it was ignoring.
        set(_ama_elf_map "${CMAKE_CURRENT_BINARY_DIR}/ama_exports.elf.map")
        if(CMAKE_C_COMPILER_AR)
            set(_ama_map_ar "${CMAKE_C_COMPILER_AR}")
        else()
            set(_ama_map_ar "${CMAKE_AR}")
        endif()
        add_custom_command(TARGET ama_cryptography_shared PRE_LINK
            COMMAND "${CMAKE_COMMAND}"
                    "-DAMA_MAP_IN=${CMAKE_CURRENT_SOURCE_DIR}/cmake/ama_exports.map"
                    "-DAMA_MAP_OUT=${_ama_elf_map}"
                    "-DAMA_AR=${_ama_map_ar}"
                    "-DAMA_OBJECTS=$<TARGET_OBJECTS:ama_cryptography_shared>"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/filter_exports_map.cmake"
            VERBATIM)
        target_link_options(ama_cryptography_shared PRIVATE
            "-Wl,--version-script=${_ama_elf_map}"
            "-Wl,-Bsymbolic-functions")
        set_property(TARGET ama_cryptography_shared APPEND PROPERTY
            LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ama_exports.map"
                         "${CMAKE_CURRENT_SOURCE_DIR}/cmake/filter_exports_map.cmake")
    endif()
endif()

# Create static library
if(AMA_BUILD_STATIC)
    add_library(ama_cryptography_static STATIC ${AMA_SOURCES})
    set_target_properties(ama_cryptography_static PROPERTIES
        OUTPUT_NAME "ama_cryptography_static"
        PUBLIC_HEADER "include/ama_cryptography.h;include/ama_dispatch.h"
    )
    target_compile_definitions(ama_cryptography_static PRIVATE AMA_BUILDING_STATIC)
    if(AMA_USE_NATIVE_PQC)
        target_compile_definitions(ama_cryptography_static PRIVATE AMA_USE_NATIVE_PQC)
    endif()
    if(AMA_AES_CONSTTIME)
        target_compile_definitions(ama_cryptography_static PRIVATE AMA_AES_CONSTTIME)
    endif()
    if(AMA_KYBER_BUILD_DIAGNOSTICS)
        target_compile_definitions(ama_cryptography_static PRIVATE AMA_KYBER_BUILD_DIAGNOSTICS)
    endif()
    ama_apply_integrity_anchor(ama_cryptography_static)

    target_link_libraries(ama_cryptography_static PRIVATE Threads::Threads)

    if(WIN32)
        target_link_libraries(ama_cryptography_static PRIVATE bcrypt)
    endif()

    # H4: the installed static archive must contain real MACHINE CODE, not just
    # GCC LTO bytecode. With CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE on, every
    # member of libama_cryptography_static.a was a thin -flto object (.text size
    # 0), linkable only through the GCC driver's plugin: a downstream C consumer
    # linking with clang/ld got "plugin needed to handle lto object" and
    # undefined references. -ffat-lto-objects makes GCC (and clang >= 17) emit
    # BOTH the bytecode and machine code, so the archive keeps LTO for a
    # matching-toolchain consumer while staying universally linkable; a compiler
    # without fat-LTO support falls back to no IPO on this target, which also
    # guarantees machine code.
    if(AMA_ENABLE_LTO)
        include(CheckCCompilerFlag)
        # Apple clang is NOT trustworthy through check_c_compiler_flag here: it
        # accepts a bare `-ffat-lto-objects` probe (no LTO mode, no target
        # arch), so the check returns TRUE, but the real static-library compile
        # — `-arch arm64 -flto=thin -ffat-lto-objects` — dies with
        # "clang: error: unsupported option '-ffat-lto-objects' for target
        # arm64-apple-darwin*" on Xcode 26 / darwin25.  `-ffat-lto-objects` is a
        # GCC feature that upstream LLVM clang >= 17 also implements, but Apple's
        # fork does not for this target.  Exclude AppleClang explicitly and fall
        # back to no-IPO on the static target, which delivers the same
        # machine-code guarantee the fat-LTO path exists for (H4).
        if(CMAKE_C_COMPILER_ID STREQUAL "AppleClang")
            set(AMA_HAVE_FAT_LTO FALSE)
        else()
            check_c_compiler_flag("-ffat-lto-objects" AMA_HAVE_FAT_LTO)
        endif()
        if(AMA_HAVE_FAT_LTO)
            target_compile_options(ama_cryptography_static PRIVATE
                $<$<CONFIG:Release>:-ffat-lto-objects>)
        else()
            # The PER-CONFIG property, not the generic one: the target was
            # born with INTERPROCEDURAL_OPTIMIZATION_RELEASE=TRUE (inherited
            # from the CMAKE_ variable set before add_library), and CMake
            # consults the per-config property first — so the generic
            # `INTERPROCEDURAL_OPTIMIZATION OFF` this line used to set was a
            # no-op for Release, and the AppleClang arm two branches up
            # (which deliberately lands here) still shipped a bytecode-only
            # static archive: the exact H4 breakage this fallback exists to
            # prevent.  Reproduced on CMake 3.28.3 with a minimal project —
            # generic OFF leaves `-flto=auto` in C_FLAGS, `_RELEASE OFF`
            # removes it.
            set_target_properties(ama_cryptography_static PROPERTIES
                INTERPROCEDURAL_OPTIMIZATION OFF
                INTERPROCEDURAL_OPTIMIZATION_RELEASE OFF)
        endif()
    endif()
endif()

# Fuzzing harnesses (libFuzzer / AFL)
option(AMA_BUILD_FUZZ "Build coverage-guided fuzzing harnesses" OFF)
if(AMA_BUILD_FUZZ)
    add_subdirectory(fuzz)
endif()

# Tests
if(AMA_BUILD_TESTS)
    enable_testing()

    # Build a separate test-only static library with AMA_TESTING_MODE enabled.
    # This exposes randombytes_hook function pointers for deterministic KAT testing
    # WITHOUT contaminating the installable production libraries.
    add_library(ama_cryptography_test STATIC ${AMA_SOURCES})
    set_target_properties(ama_cryptography_test PROPERTIES
        OUTPUT_NAME "ama_cryptography_test"
    )
    target_compile_definitions(ama_cryptography_test PRIVATE AMA_TESTING_MODE)
    # The Memcheck secret-taint lane needs VALGRIND_MAKE_MEM_DEFINED at the
    # declassification points (src/c/internal/ama_ct_declassify.h).  Probed
    # here rather than with __has_include in the header, because cppcheck's
    # preprocessor cannot evaluate __has_include and fails the static-analysis
    # gate on it.  Absent the header the macro stays the production no-op and
    # the taint lane simply reports more, never less.
    include(CheckIncludeFile)
    check_include_file("valgrind/memcheck.h" AMA_HAVE_VALGRIND_MEMCHECK_H)
    if(AMA_HAVE_VALGRIND_MEMCHECK_H)
        target_compile_definitions(ama_cryptography_test PRIVATE AMA_HAVE_VALGRIND_MEMCHECK)
    endif()
    if(AMA_USE_NATIVE_PQC)
        target_compile_definitions(ama_cryptography_test PRIVATE AMA_USE_NATIVE_PQC)
    endif()
    if(AMA_AES_CONSTTIME)
        target_compile_definitions(ama_cryptography_test PRIVATE AMA_AES_CONSTTIME)
    endif()
    # The test library is the only target that legitimately needs the
    # printf-heavy Kyber NTT/CPA diagnostic block (test_kyber_cpa,
    # test_kyber_debug).  Force-enable here so the test executables
    # find the extern symbols they declare; the production shared /
    # static libraries above continue to build without the diagnostic
    # block (smaller .so / .a, no stdio coupling, no intermediate poly
    # state surfaced over stdout).  Operators can also enable this
    # globally with -DAMA_KYBER_BUILD_DIAGNOSTICS=ON when running a
    # tools-only build outside the CMake test target.
    target_compile_definitions(ama_cryptography_test PRIVATE AMA_KYBER_BUILD_DIAGNOSTICS)
    ama_apply_integrity_anchor(ama_cryptography_test)

    target_link_libraries(ama_cryptography_test PRIVATE Threads::Threads)

    if(WIN32)
        target_link_libraries(ama_cryptography_test PRIVATE bcrypt)
        # A consumer that defines nothing is taken for a user of the DLL and
        # given __declspec(dllimport) (include/ama_cryptography.h), which an
        # archive cannot satisfy.  Every test then referenced __imp_ama_* and
        # linked only where -flto happened to resolve it: measured 2026-11-10
        # with MinGW gcc 13.2, CMAKE_BUILD_TYPE=None, Debug, MinSizeRel and
        # AMA_ENABLE_LTO=OFF all failed with "undefined reference to
        # `__imp_ama_kem_decapsulate'".  The macro is the header's own name
        # for "not the DLL"; it changes nothing else in a consumer.
        target_compile_definitions(ama_cryptography_test INTERFACE AMA_BUILDING_STATIC)
    endif()

    add_subdirectory(tests/c)
endif()

# Examples.  After the test block, so that enable_testing() has run when
# examples/c registers each example as a CTest case.
if(AMA_BUILD_EXAMPLES)
    add_subdirectory(examples/c)
endif()

# Raw C benchmark harness (POSIX timing — Linux/macOS only).
# Requires at least one library target to link against, and AMA_USE_NATIVE_PQC:
# it benchmarks ML-KEM / ML-DSA / SLH-DSA / X25519 / secp256k1 / FROST /
# Argon2id / ChaCha20-Poly1305 directly, all of which live in the
# AMA_USE_NATIVE_PQC source group.  Without the gate an
# AMA_USE_NATIVE_PQC=OFF build fails at link time on this target.
if(NOT WIN32 AND AMA_USE_NATIVE_PQC AND (AMA_BUILD_STATIC OR AMA_BUILD_SHARED))
    add_executable(benchmark_c_raw benchmarks/benchmark_c_raw.c)
    target_compile_definitions(benchmark_c_raw PRIVATE _POSIX_C_SOURCE=200809L)
    target_link_libraries(benchmark_c_raw PRIVATE
        $<IF:$<TARGET_EXISTS:ama_cryptography_static>,ama_cryptography_static,ama_cryptography_shared>
        m $<$<PLATFORM_ID:Linux>:rt>)
    set_target_properties(benchmark_c_raw PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
endif()

# Installation
if(AMA_BUILD_SHARED)
    install(TARGETS ama_cryptography_shared
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    )
endif()

if(AMA_BUILD_STATIC)
    install(TARGETS ama_cryptography_static
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    )
endif()

# pkg-config
#
# GNUInstallDirs lets CMAKE_INSTALL_LIBDIR / CMAKE_INSTALL_INCLUDEDIR be
# absolute -- Nix's CMake setup hook passes them that way, pointing into
# separate output paths -- and the template used to prefix them
# unconditionally, which wrote `libdir=${exec_prefix}//nix/store/.../lib`: a
# -L path that does not exist.  A relative value keeps the relocatable
# ${exec_prefix}/ and ${prefix}/ forms; an absolute one is written as given.
# tests/test_pkgconfig_install_dirs.py configures both ways and reads the .pc.
if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    set(AMA_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
    set(AMA_PC_LIBDIR "\${exec_prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()
if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
    set(AMA_PC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
else()
    set(AMA_PC_INCLUDEDIR "\${prefix}/${CMAKE_INSTALL_INCLUDEDIR}")
endif()
configure_file(
    ${CMAKE_SOURCE_DIR}/ama_cryptography.pc.in
    ${CMAKE_BINARY_DIR}/ama_cryptography.pc
    @ONLY
)
install(FILES ${CMAKE_BINARY_DIR}/ama_cryptography.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
)

# Print configuration summary
# Effective SIMD status for the configuration summary.  An option may be
# requested (ON) yet compile no sources on a foreign target — NEON on x86-64,
# SVE2 off ARMv9, AVX2/AVX-512 on ARM, or anything under AMA_ENABLE_SIMD=OFF.
# Report what was actually built, keyed on the per-arch source lists populated
# above, so the summary reflects the compiled state rather than the request.
foreach(_simd AVX2 AVX512 NEON SVE2)
    if(NOT AMA_ENABLE_${_simd})
        set(_AMA_${_simd}_STATUS "OFF")
    elseif(AMA_${_simd}_SOURCES)
        set(_AMA_${_simd}_STATUS "ON")
    elseif(NOT AMA_ENABLE_SIMD)
        set(_AMA_${_simd}_STATUS "ON (requested; inactive: AMA_ENABLE_SIMD=OFF)")
    else()
        set(_AMA_${_simd}_STATUS "ON (requested; inactive on this target)")
    endif()
endforeach()

message(STATUS "")
message(STATUS "AMA Cryptography Configuration Summary")
message(STATUS "=====================================")
message(STATUS "Version:          ${PROJECT_VERSION}")
message(STATUS "Build type:       ${CMAKE_BUILD_TYPE}")
message(STATUS "C compiler:       ${CMAKE_C_COMPILER}")
message(STATUS "Install prefix:   ${CMAKE_INSTALL_PREFIX}")
message(STATUS "")
message(STATUS "Build options:")
message(STATUS "  Shared library: ${AMA_BUILD_SHARED}")
message(STATUS "  Static library: ${AMA_BUILD_STATIC}")
message(STATUS "  Tests:          ${AMA_BUILD_TESTS}")
message(STATUS "  Examples:       ${AMA_BUILD_EXAMPLES}")
message(STATUS "  SIMD:           ${AMA_ENABLE_SIMD}")
message(STATUS "  AVX2:           ${_AMA_AVX2_STATUS}")
message(STATUS "  AVX-512:        ${_AMA_AVX512_STATUS}")
message(STATUS "  NEON:           ${_AMA_NEON_STATUS}")
message(STATUS "  SVE2:           ${_AMA_SVE2_STATUS}")
message(STATUS "  Sanitizers:     ${AMA_ENABLE_SANITIZERS}")
message(STATUS "  Fuzzing:        ${AMA_BUILD_FUZZ}")
message(STATUS "  dudect:         ${AMA_ENABLE_DUDECT}")
message(STATUS "  AES consttime:  ${AMA_AES_CONSTTIME}")
message(STATUS "  AES table-insecure opt-in: ${AMA_AES_TABLE_INSECURE}")
message(STATUS "  Kyber diagnostics: ${AMA_KYBER_BUILD_DIAGNOSTICS} (forced ON for tests target only)")
message(STATUS "  LTO:            ${AMA_ENABLE_LTO}")
message(STATUS "  Ed25519:        in-house (radix-2^51 default; MULX instantiation on x86-64 GCC/Clang)")
message(STATUS "")
message(STATUS "Post-Quantum Cryptography:")
message(STATUS "  Native PQC:     ${AMA_USE_NATIVE_PQC}")
if(AMA_USE_NATIVE_PQC)
    message(STATUS "  PQC backend:    NATIVE")
    message(STATUS "  PQC algorithms: ML-DSA-65 (ama_dilithium.c), Kyber-1024 (ama_kyber.c), SLH-DSA-SHA2-256f / SPHINCS+-256f (ama_slhdsa.c)")
    message(STATUS "  FIPS compliance: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)")
else()
    message(STATUS "  PQC backend:    NONE (use -DAMA_USE_NATIVE_PQC=ON)")
endif()
message(STATUS "")
