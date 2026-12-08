# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
#
# No AArch64 build of this library authenticates a return address twice.
#
# WHY THIS FILE EXISTS
#
# With the pauth extension on an architecture level below Armv8.3 and return
# addresses signed, GCC emits AUTIASP and then RETAA, and nothing built that
# way returns from a non-leaf function (cmake/ama_pac_ret.cmake).  The flags
# that do it are the ones the driver writes for -march=native on a CPU the
# compiler has no name for, so whether AMA_ENABLE_NATIVE_ARCH produced a
# working library depended on which CPU a CI runner happened to be: on
# 2b8b1f7 the benchmark lane drew one gcc 13.3 does not name and its first
# binary died of SIGILL.  A property that holds or fails by the draw of a
# runner is held by nothing.  This test makes the draw: it stands a driver in
# front of the compiler that answers -march=native the way an unnamed CPU
# with pointer authentication is answered, and holds the build to what it
# does with that.
#
# WHAT IT CHECKS
#
# On every platform, the reading itself, on text:
#
#   - assembly as gcc 13.3 and clang 18.1 write it, classified TWICE, ONCE,
#     UNAUTHENTICATED and UNSIGNED, with directives, comments and labels
#     where the compilers put them;
#   - the driver's -### output, for a CPU it does not name, one it does, and
#     a driver that names no option;
#   - the removal of +pauth, and of nothing else, including from the option
#     a runner's driver gave (MEASURED_UNNAMED: CI job 145792650611).
#
# On Linux AArch64 (native or cross), with the compiler the tree was
# configured with:
#
#   - CONTROLS.  -march=armv8-a reads ONCE and -mbranch-protection=none reads
#     UNSIGNED, so the probe can see both a signed return and its absence;
#     -march=armv8-a+pauth is read and reported, and is what decides whether
#     this compiler has the defect.
#   - THE CORRECTION.  The flags of the unnamed CPU, less pauth, read ONCE.
#   - THE RUNNER'S ANSWER (gcc only).  The option measured on the runner
#     reads as the stand-in does, and less pauth reads ONCE.
#   - THE BUILD.  The tree is configured with AMA_ENABLE_NATIVE_ARCH=ON
#     through the stand-in driver.  The flags a source file is then compiled
#     with (compile_commands.json, not a status line) must sign the probe's
#     return address and authenticate it once -- judged by counting
#     mnemonics here, not by the classifier under test.  Where the compiler
#     has the defect they must also have lost +pauth and kept every other
#     extension; where it does not, -march=native must have been left alone.
#   - THE REFUSAL.  -march=armv8-a+pauth given as CMAKE_C_FLAGS, with no
#     native flag to correct, does not configure on a compiler with the
#     defect, and the message says why.
#
# LABELS (AGENTS.md section 6.4)
#
# Ten mutations of CMakeLists.txt and cmake/ama_pac_ret.cmake were run
# against this file with gcc 13.3 and with clang 18.1 (CHANGELOG,
# 2026-12-05), and every one failed a row under gcc.
#
# THE BUILD and THE REFUSAL are PINs on a compiler with the defect (gcc 12.4,
# 13.3 and 14.2 have it): without the correction the build does not
# configure, without the refusal it does, and without both the probe
# authenticates twice.  On a compiler without the defect (gcc 15.2, clang
# 18.1 and 21.1, each measured) the same rows are SMOKE: there is nothing to
# correct and nothing to refuse, and the rows say which they ran as.
#
# Where they run as PINs in CI (corrected per AGENTS.md section 6.6 on
# 2026-12-05: this paragraph said "CI's AArch64 gcc is 13.3", which is the
# hosted AArch64 runner's native compiler and no ctest lane's).  The lanes
# that run ctest for AArch64 cross-compile on ubuntu-26.04 with gcc 15.2, so
# there every compiler row is SMOKE.  The one tree CI configures with gcc
# 13.3 for AArch64 is the benchmark job's harness tree, on ubuntu-24.04-arm,
# and that job now runs this test from it: PIN there for as long as that
# image's gcc has the defect, on whichever CPU the runner draws, because the
# stand-in driver answers for the CPU.  The log line beginning "note: this
# compiler authenticates" says which it was.
#
# Of the text rows, eleven are PINs of the reading on either compiler: the
# two gcc pairs and the comment-and-blank-line row (directives kept), the
# label row, the hint-290 row, three removal rows and the pauth-lr row, and
# the unnamed-CPU and failed-driver rows.  The rest failed under no mutation
# and are RANGE: they exercise the classifier and the parsers on forms no
# mutation here separated.

cmake_minimum_required(VERSION 3.15)

if(NOT AMA_SOURCE_DIR OR NOT AMA_PAC_RET_SCRATCH)
    message(FATAL_ERROR "usage: cmake -DAMA_SOURCE_DIR=<tree> -DAMA_PAC_RET_SCRATCH=<dir> "
                        "[-DAMA_PAC_RET_COMPILER=<AArch64 compiler>] -P pac_ret_epilogue.cmake")
endif()
include("${AMA_SOURCE_DIR}/cmake/ama_pac_ret.cmake")

set(FAILURES 0)
function(check condition_holds what)
    if(${condition_holds})
        message(STATUS "PASS: ${what}")
    else()
        message(STATUS "FAIL: ${what}")
        math(EXPR count "${FAILURES} + 1")
        set(FAILURES ${count} PARENT_SCOPE)
    endif()
endfunction()

function(expect_text name text verdict)
    ama_pac_ret_classify_assembly(got "${text}")
    if(got STREQUAL verdict)
        set(ok TRUE)
    else()
        set(ok FALSE)
    endif()
    check(ok "assembly, ${name}: reads ${got}, expected ${verdict}")
    set(FAILURES ${FAILURES} PARENT_SCOPE)
endfunction()

# ---------------------------------------------------------------------------
# The classifier, on text.
# ---------------------------------------------------------------------------

# gcc 13.3 -O2 -mbranch-protection=standard -march=armv8-a+pauth, verbatim
# from the probe: the directive between the two instructions is the
# compiler's.
set(GCC_HEAD "\t.arch armv8-a+pauth\n\t.text\n\t.global\tf\n\t.type\tf, %function\nf:\n.LFB0:\n\t.cfi_startproc\n")
set(GCC_BODY "\tstp\tx29, x30, [sp, -16]!\n\t.cfi_def_cfa_offset 16\n\tmov\tx29, sp\n\tbl\tg\n\tadd\tw0, w0, 1\n\tldp\tx29, x30, [sp], 16\n\t.cfi_restore 30\n")
set(GCC_TAIL "\t.cfi_endproc\n.LFE0:\n\t.size\tf, .-f\n\t.ident\t\"GCC: 13.3.0\"\n")

expect_text("gcc, +pauth below Armv8.3 (AUTIASP, a directive, RETAA)"
    "${GCC_HEAD}\thint\t25 // paciasp\n\t.cfi_window_save\n${GCC_BODY}\thint\t29 // autiasp\n\t.cfi_window_save\n\tretaa\n${GCC_TAIL}"
    "TWICE")
expect_text("gcc, the B key (AUTIBSP, RETAB)"
    "${GCC_HEAD}\thint\t27 // pacibsp\n${GCC_BODY}\thint\t31 // autibsp\n\t.cfi_window_save\n\tretab\n${GCC_TAIL}"
    "TWICE")
expect_text("gcc, -march=armv8-a (AUTIASP, RET)"
    "${GCC_HEAD}\thint\t25 // paciasp\n${GCC_BODY}\thint\t29 // autiasp\n\t.cfi_window_save\n\tret\n${GCC_TAIL}"
    "ONCE")
expect_text("gcc, -march=armv8.3-a (RETAA alone)"
    "${GCC_HEAD}\thint\t25 // paciasp\n${GCC_BODY}\tretaa\n${GCC_TAIL}"
    "ONCE")
expect_text("clang, +pauth (mnemonics, RETAA alone, comments)"
    "f:                                      // @f\n// %bb.0:\n\tpaciasp\n\tstp\tx29, x30, [sp, #-16]!           // 16-byte Folded Spill\n\tbl\tg\n\tldp\tx29, x30, [sp], #16             // 16-byte Folded Reload\n\tretaa\n.Lfunc_end0:\n                                        // -- End function\n"
    "ONCE")
expect_text("mnemonics, AUTIASP then RETAA with a comment line and a blank line between"
    "f:\n\tpaciasp\n\tbl\tg\n\tautiasp\n\t// restored\n\n\tretaa\n"
    "TWICE")
expect_text("hint written with a hash (hint #29, RETAA)"
    "f:\n\thint\t#25\n\tbl\tg\n\thint\t#29\n\tretaa\n"
    "TWICE")
expect_text("a label between AUTIASP and RETAA: the return has another way in"
    "f:\n\tpaciasp\n\tbl\tg\n\tautiasp\n.L2:\n\tretaa\n"
    "ONCE")
expect_text("an instruction between AUTIASP and RETAA"
    "f:\n\tpaciasp\n\tbl\tg\n\tautiasp\n\tmov\tx0, x1\n\tretaa\n"
    "ONCE")
expect_text("hint 290 is not hint 29"
    "f:\n\thint\t25 // paciasp\n\tbl\tg\n\thint\t290\n\tretaa\n"
    "ONCE")
expect_text("signed, and returned from with a plain RET"
    "f:\n\thint\t25 // paciasp\n\tbl\tg\n\tret\n"
    "UNAUTHENTICATED")
expect_text("BTI alone (-mbranch-protection=bti)"
    "f:\n\thint\t34 // bti c\n\tstp\tx29, x30, [sp, -16]!\n\tbl\tg\n\tldp\tx29, x30, [sp], 16\n\tret\n"
    "UNSIGNED")
expect_text("the words in a directive and a comment are not instructions"
    "f:\n\t.string\t\"paciasp autiasp retaa\"\n\t// autiasp\n\t// retaa\n\tret\n"
    "UNSIGNED")
expect_text("CRLF line ends"
    "f:\r\n\tpaciasp\r\n\tbl\tg\r\n\tautiasp\r\n\tretaa\r\n"
    "TWICE")

# ---------------------------------------------------------------------------
# The driver's answer, on text.
# ---------------------------------------------------------------------------

function(expect_driver name text options)
    ama_native_arch_from_driver_text(got "${text}")
    if(got STREQUAL options)
        set(ok TRUE)
    else()
        set(ok FALSE)
    endif()
    check(ok "driver, ${name}: '${got}', expected '${options}'")
    set(FAILURES ${FAILURES} PARENT_SCOPE)
endfunction()

set(DRIVER_HEAD "Using built-in specs.\nCOLLECT_GCC=gcc\nTarget: aarch64-linux-gnu\nConfigured with: ../src/configure -v --with-arch-directory=aarch64 --enable-fix-cortex-a53-843419\ngcc version 13.3.0\n")
expect_driver("a CPU gcc does not name"
    "${DRIVER_HEAD}COLLECT_GCC_OPTIONS='-c' '-mlittle-endian' '-mabi=lp64' '-march=armv8-a+crc+lse+pauth+flagm'\n /usr/libexec/gcc/aarch64-linux-gnu/13/cc1 -quiet -imultiarch aarch64-linux-gnu probe.c -quiet -dumpbase probe.c -mlittle-endian \"-mabi=lp64\" \"-march=armv8-a+crc+lse+pauth+flagm\" -fasynchronous-unwind-tables -o /tmp/cc.s\n as -EL \"-march=armv8-a+crc\" \"-mabi=lp64\" -o probe.o /tmp/cc.s\n"
    "-march=armv8-a+crc+lse+pauth+flagm")
expect_driver("a CPU gcc names"
    "${DRIVER_HEAD} /usr/libexec/gcc/aarch64-linux-gnu/13/cc1 -quiet probe.c -mlittle-endian \"-mabi=lp64\" \"-mcpu=neoverse-n2+crc+sve2-sm4+sve2-aes+sve2-sha3+norng+nossbs\" -o /tmp/cc.s\n"
    "-mcpu=neoverse-n2+crc+sve2-sm4+sve2-aes+sve2-sha3+norng+nossbs")
expect_driver("clang, which names neither option"
    "clang version 18.1.3\nTarget: aarch64-unknown-linux-gnu\n \"/usr/lib/llvm-18/bin/clang\" \"-cc1\" \"-triple\" \"aarch64-unknown-linux-gnu\" \"-target-cpu\" \"neoverse-n2\" \"-target-feature\" \"+v9a\" \"-o\" \"probe.o\" \"probe.c\"\n"
    "")
expect_driver("a driver that failed"
    "gcc: error: unrecognized command-line option '-march=native'\n"
    "")

function(expect_without name options expected)
    ama_native_arch_without_pauth(got "${options}")
    if(got STREQUAL expected)
        set(ok TRUE)
    else()
        set(ok FALSE)
    endif()
    check(ok "without pauth, ${name}: '${got}', expected '${expected}'")
    set(FAILURES ${FAILURES} PARENT_SCOPE)
endfunction()

expect_without("in the middle" "-march=armv8-a+crc+pauth+flagm" "-march=armv8-a+crc+flagm")
expect_without("at the end" "-march=armv8-a+crc+pauth" "-march=armv8-a+crc")
expect_without("in the first of two options" "-march=armv8-a+pauth -mcpu=generic+crc" "-march=armv8-a -mcpu=generic+crc")
expect_without("absent" "-mcpu=neoverse-n2+crc+norng" "-mcpu=neoverse-n2+crc+norng")
expect_without("another extension whose name begins the same" "-march=armv9.5-a+pauth-lr+crc" "-march=armv9.5-a+pauth-lr+crc")

# What a runner's driver answered, verbatim: gcc 13.3 on a Neoverse-V3, the
# CPU that compiler has no name for (CI job 145792650611, 2026-12-05, the
# line "the driver resolves -march=native to ...").  Every option above was
# written before any run had printed one; this one is a reading.
set(MEASURED_UNNAMED
    "-march=armv8-a+crc+lse+rcpc+rdma+dotprod+fp16fml+rng+sb+sve2-sm4+sve2-aes+sve2-sha3+sve2-bitperm+i8mm+bf16+flagm+pauth")
expect_without("the answer a Neoverse-V3 runner's gcc 13.3 gave"
    "${MEASURED_UNNAMED}"
    "-march=armv8-a+crc+lse+rcpc+rdma+dotprod+fp16fml+rng+sb+sve2-sm4+sve2-aes+sve2-sha3+sve2-bitperm+i8mm+bf16+flagm")

# ---------------------------------------------------------------------------
# The compiler, and the build.
# ---------------------------------------------------------------------------

if(NOT AMA_PAC_RET_COMPILER)
    message(STATUS "note: no AArch64 compiler was passed; the compiler rows are registered on Linux AArch64")
else()
    set(SIGNED "${AMA_PAC_RET_TARGET_FLAGS} -mbranch-protection=standard")
    set(UNNAMED "-march=armv8-a+crc+lse+pauth+flagm")

    ama_pac_ret_classify_flags(control_once "${AMA_PAC_RET_COMPILER}" "${SIGNED} -march=armv8-a")
    if(control_once STREQUAL "ONCE")
        set(ok TRUE)
    else()
        set(ok FALSE)
    endif()
    check(ok "control: -march=armv8-a reads ${control_once} (expected ONCE) ${control_once_LOG}")

    ama_pac_ret_classify_flags(control_unsigned "${AMA_PAC_RET_COMPILER}"
        "${SIGNED} -march=armv8-a -mbranch-protection=none")
    if(control_unsigned STREQUAL "UNSIGNED")
        set(ok TRUE)
    else()
        set(ok FALSE)
    endif()
    check(ok "control: -mbranch-protection=none reads ${control_unsigned} (expected UNSIGNED) ${control_unsigned_LOG}")

    ama_pac_ret_classify_flags(defect "${AMA_PAC_RET_COMPILER}" "${SIGNED} ${UNNAMED}")
    if(defect STREQUAL "TWICE")
        set(HAS_DEFECT TRUE)
        message(STATUS "note: this compiler authenticates twice under ${UNNAMED}; the rows below run as PINs")
    elseif(defect STREQUAL "ONCE")
        set(HAS_DEFECT FALSE)
        message(STATUS "note: this compiler authenticates once under ${UNNAMED}; the rows below run as SMOKE")
    else()
        set(HAS_DEFECT FALSE)
        check(FALSE "control: ${UNNAMED} reads ${defect}, neither TWICE nor ONCE ${defect_LOG}")
    endif()

    ama_native_arch_without_pauth(corrected "${UNNAMED}")
    ama_pac_ret_classify_flags(after "${AMA_PAC_RET_COMPILER}" "${SIGNED} ${corrected}")
    if(after STREQUAL "ONCE")
        set(ok TRUE)
    else()
        set(ok FALSE)
    endif()
    check(ok "the correction: ${corrected} reads ${after} (expected ONCE) ${after_LOG}")

    # The runner's own answer through the same two readings.  It is what
    # gcc's driver writes, and a compiler that is not gcc owes the spelling
    # nothing (clang 18.1 refuses it as an unsupported -march argument; clang
    # resolves the host inside its driver and is never handed this), so these
    # two rows are gcc's.  Which compiler this is comes from the tree that
    # registered the test (CMAKE_C_COMPILER_ID), and a run that was not told
    # stops: an empty answer would otherwise pass for "not gcc".  No version
    # is read.
    if(NOT AMA_PAC_RET_COMPILER_ID)
        message(FATAL_ERROR "AMA_PAC_RET_COMPILER is set and AMA_PAC_RET_COMPILER_ID is not")
    endif()
    if(NOT AMA_PAC_RET_COMPILER_ID STREQUAL "GNU")
        message(STATUS "note: the runner's answer is gcc's spelling; it is not given to ${AMA_PAC_RET_COMPILER_ID}")
    else()
        ama_pac_ret_classify_flags(measured "${AMA_PAC_RET_COMPILER}" "${SIGNED} ${MEASURED_UNNAMED}")
        if(measured STREQUAL defect)
            set(ok TRUE)
        else()
            set(ok FALSE)
        endif()
        check(ok "the runner's answer reads ${measured}, as ${UNNAMED} does (${defect}) ${measured_LOG}")

        ama_native_arch_without_pauth(measured_corrected "${MEASURED_UNNAMED}")
        ama_pac_ret_classify_flags(measured_after "${AMA_PAC_RET_COMPILER}" "${SIGNED} ${measured_corrected}")
        if(measured_after STREQUAL "ONCE" AND NOT measured_corrected STREQUAL MEASURED_UNNAMED)
            set(ok TRUE)
        else()
            set(ok FALSE)
        endif()
        check(ok "the runner's answer, corrected, reads ${measured_after} (expected ONCE) ${measured_after_LOG}")
    endif()

    # The stand-in driver: what -march=native is on a CPU the compiler has
    # no name for.  Everything else goes to the compiler as it came.
    file(WRITE "${AMA_PAC_RET_SCRATCH}/unnamed-cpu-cc"
        "#!/bin/sh\nfor a do\n    shift\n    case \"$a\" in -march=native) a='${UNNAMED}' ;; esac\n    set -- \"$@\" \"$a\"\ndone\nexec \"${AMA_PAC_RET_COMPILER}\" \"$@\"\n")
    file(COPY "${AMA_PAC_RET_SCRATCH}/unnamed-cpu-cc" DESTINATION "${AMA_PAC_RET_SCRATCH}/bin"
         FILE_PERMISSIONS OWNER_READ OWNER_WRITE OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
    set(driver "${AMA_PAC_RET_SCRATCH}/bin/unnamed-cpu-cc")

    set(common
        -DCMAKE_BUILD_TYPE=Release -DAMA_BUILD_TESTS=OFF -DAMA_BUILD_EXAMPLES=OFF
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON)
    if(AMA_PAC_RET_GENERATOR)
        list(APPEND common -G "${AMA_PAC_RET_GENERATOR}")
    endif()
    if(AMA_PAC_RET_MAKE_PROGRAM)
        list(APPEND common "-DCMAKE_MAKE_PROGRAM=${AMA_PAC_RET_MAKE_PROGRAM}")
    endif()
    if(AMA_PAC_RET_CROSS)
        list(APPEND common -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64)
    endif()
    if(AMA_PAC_RET_COMPILER_TARGET)
        list(APPEND common "-DCMAKE_C_COMPILER_TARGET=${AMA_PAC_RET_COMPILER_TARGET}")
    endif()

    # THE BUILD.
    file(REMOVE_RECURSE "${AMA_PAC_RET_SCRATCH}/native")
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -S "${AMA_SOURCE_DIR}" -B "${AMA_PAC_RET_SCRATCH}/native"
                ${common} "-DCMAKE_C_COMPILER=${driver}" -DAMA_ENABLE_NATIVE_ARCH=ON
        RESULT_VARIABLE status OUTPUT_VARIABLE said ERROR_VARIABLE said_too)
    if(status EQUAL 0)
        set(ok TRUE)
    else()
        set(ok FALSE)
        message(STATUS "${said}\n${said_too}")
    endif()
    check(ok "the build: AMA_ENABLE_NATIVE_ARCH=ON configures for a CPU the compiler does not name")

    if(status EQUAL 0)
        file(READ "${AMA_PAC_RET_SCRATCH}/native/compile_commands.json" commands)
        string(REGEX MATCH "\"command\": \"[^\n]*ama_hkdf\\.c\"" command "${commands}")
        string(REGEX MATCHALL " -(m|O|f)[A-Za-z0-9_.+=-]+" flags "${command}")
        string(REPLACE ";" "" flags "${flags}")
        message(STATUS "note: src/c/ama_hkdf.c is compiled with${flags}")

        # Judged here, by counting, and not by the classifier.
        separate_arguments(arguments UNIX_COMMAND "${AMA_PAC_RET_TARGET_FLAGS} ${flags}")
        file(WRITE "${AMA_PAC_RET_SCRATCH}/judge.c" "${AMA_PAC_RET_PROBE_SOURCE}")
        execute_process(
            COMMAND "${driver}" ${arguments} -fno-lto -S -o "${AMA_PAC_RET_SCRATCH}/judge.s"
                    "${AMA_PAC_RET_SCRATCH}/judge.c"
            RESULT_VARIABLE compiled OUTPUT_VARIABLE said ERROR_VARIABLE said_too)
        set(assembly "")
        if(compiled EQUAL 0)
            file(READ "${AMA_PAC_RET_SCRATCH}/judge.s" assembly)
        endif()
        string(REGEX MATCHALL "\n\t(paciasp|hint\t25)" signs "${assembly}")
        string(REGEX MATCHALL "\n\t(autiasp|hint\t29)" auths "${assembly}")
        string(REGEX MATCHALL "\n\treta[ab]" retas "${assembly}")
        list(LENGTH signs signs)
        list(LENGTH auths auths)
        list(LENGTH retas retas)
        math(EXPR authentications "${auths} + ${retas}")
        if(compiled EQUAL 0 AND signs EQUAL 1 AND authentications EQUAL 1)
            set(ok TRUE)
        else()
            set(ok FALSE)
        endif()
        check(ok "the build: with those flags the probe signs its return address ${signs} time(s) and authenticates it ${authentications} (${auths} AUTIASP, ${retas} RETAA); expected 1 and 1 ${said_too}")

        if(HAS_DEFECT)
            if(flags MATCHES " -march=armv8-a\\+crc\\+lse\\+flagm( |$)" AND NOT flags MATCHES "pauth"
               AND NOT flags MATCHES "-march=native")
                set(ok TRUE)
            else()
                set(ok FALSE)
            endif()
            check(ok "the build: -march=native became the driver's answer less pauth, and nothing else was dropped")
        else()
            if(flags MATCHES " -march=native( |$)")
                set(ok TRUE)
            else()
                set(ok FALSE)
            endif()
            check(ok "the build: a compiler that authenticates once keeps -march=native as given")
        endif()
    endif()

    # THE REFUSAL.
    file(REMOVE_RECURSE "${AMA_PAC_RET_SCRATCH}/refused")
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -S "${AMA_SOURCE_DIR}" -B "${AMA_PAC_RET_SCRATCH}/refused"
                ${common} "-DCMAKE_C_COMPILER=${AMA_PAC_RET_COMPILER}" "-DCMAKE_C_FLAGS=${UNNAMED}"
        RESULT_VARIABLE status OUTPUT_VARIABLE said ERROR_VARIABLE said_too)
    if(HAS_DEFECT)
        if(NOT status EQUAL 0 AND "${said}${said_too}" MATCHES "authenticates each[ \n]+return[ \n]+address[ \n]+twice")
            set(ok TRUE)
        else()
            set(ok FALSE)
            message(STATUS "${said}\n${said_too}")
        endif()
        check(ok "the refusal: ${UNNAMED} as CMAKE_C_FLAGS does not configure, and the message says why")
    else()
        if(status EQUAL 0)
            set(ok TRUE)
        else()
            set(ok FALSE)
            message(STATUS "${said}\n${said_too}")
        endif()
        check(ok "the refusal: ${UNNAMED} as CMAKE_C_FLAGS configures on a compiler that authenticates once")
    endif()
endif()

if(FAILURES)
    message(FATAL_ERROR "FAILED: ${FAILURES} failure(s)")
endif()
message(STATUS "PASSED: 0 failure(s)")
