# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
#
# What a compiler does with a return address on AArch64 under a given set of
# flags, read from the assembly it writes, and the one correction this build
# makes when the answer is "authenticates it twice".
#
# Why this exists
# ---------------
# -mbranch-protection=standard signs the return address on entry (PACIASP) and
# authenticates it on the way out.  There are two ways out: AUTIASP followed
# by RET, which is in the hint space and runs on every AArch64 CPU, and the
# single instruction RETAA, which needs Armv8.3-A.  GCC chooses between them
# in two places that do not ask the same question.  The epilogue emits AUTIASP
# unless the architecture LEVEL is 8.3 or later; the return emits RETAA when
# the pauth EXTENSION is on.  Given the extension on a base below 8.3 it emits
# both:
#
#     hint    29 // autiasp
#     retaa
#
# AUTIASP removes the signature, RETAA then authenticates an address that no
# longer carries one, and that fails on every CPU with pointer authentication:
# as SIGILL where the CPU has FEAT_FPAC, as a return to a poisoned address
# (SIGSEGV) where it does not.  Measured 2026-12-05 with -O2
# -mbranch-protection=standard -march=armv8-a+pauth: gcc 12.4, 13.3 and 14.2
# all emit the pair; with -march=armv8-a they emit AUTIASP and RET, with
# -march=armv8.3-a RETAA alone; clang 18.1 emits RETAA alone for all three.
# gcc 15.2 emits RETAA alone with the extension too (Ubuntu 15.2.0-16), and
# clang 21.1 does what clang 18.1 does: the pair is gcc's, up to 14.2.
#
# No one writes -march=armv8-a+pauth by hand.  The driver does: -march=native
# on a CPU the compiler has no name for resolves to the default architecture
# plus every extension /proc/cpuinfo lists, and `paca pacg` is one of them.
# CI's AArch64 runners are of more than one kind, gcc 13.3 names one of them
# (it resolves to -mcpu=neoverse-n2, which is Armv9 and gets RETAA alone), and
# on 2b8b1f7 the benchmark lane drew the other and the first binary it ran
# died of SIGILL in its first non-leaf return (CHANGELOG, 2026-12-05).  The
# other is a Neoverse-V3, and what gcc 13.3's driver writes for it was read
# from the lane's next draw of one (job 145792650611):
#
#     -march=armv8-a+crc+lse+rcpc+rdma+dotprod+fp16fml+rng+sb+sve2-sm4
#            +sve2-aes+sve2-sha3+sve2-bitperm+i8mm+bf16+flagm+pauth
#
# On that run this file read the pair, built without +pauth, and the
# binaries that had died ran (tests/c/pac_ret_epilogue.cmake holds the
# option as MEASURED_UNNAMED).
#
# So the build reads what the compiler does rather than which compiler it is:
# no version is consulted here, and a compiler that stops emitting the pair
# stops being corrected without this file changing.
#
# What is in this file
# --------------------
#   ama_pac_ret_classify_assembly(<out> <assembly text>)
#   ama_pac_ret_classify_flags(<out> <compiler> <flags>)
#       TWICE            an authentication is followed by an authenticating
#                        return
#       ONCE             the return address is signed, and authenticated by
#                        one of the two forms
#       UNAUTHENTICATED  signed, and nothing authenticates it
#       UNSIGNED         nothing signs it
#       FAILED           (flags only) the probe did not compile; the
#                        compiler's output is in <out>_LOG
#
#   ama_native_arch_from_driver_text(<out> <text>)
#   ama_native_arch_query(<out> <compiler> <flags>)
#       The -march= and -mcpu= options the driver passes to the compiler
#       proper in place of -march=native; empty where it passes none (clang
#       resolves the host inside the driver and names no such option).  The
#       query also sets <out>_LOG to the driver's line for the compiler
#       proper, or to the start of what it printed when there is none.
#
#   ama_native_arch_without_pauth(<out> <options>)
#       The same options without the pauth extension.  PACIASP and AUTIASP
#       are hints and need no extension, so return addresses stay signed;
#       the only instruction given up is RETAA.
#
# The functions are pure CMake and run in script mode too, which is how
# tests/c/pac_ret_epilogue.cmake drives them.

set(AMA_PAC_RET_PROBE_SOURCE
    "extern int ama_pac_ret_callee(int);\nint ama_pac_ret_caller(int x) { return ama_pac_ret_callee(x) + 1; }\n")

function(ama_pac_ret_classify_assembly out text)
    set(code "\n${text}\n")
    string(REPLACE "\r" "" code "${code}")
    # A comment that starts in the first column is not a label.
    string(REGEX REPLACE "\n(//|;|#|@)[^\n]*" "" code "${code}")
    # Anything else that starts there is one, and a label between two
    # instructions means the second is reached from somewhere else as well:
    # the marker keeps the two from reading as a pair.
    string(REGEX REPLACE "\n[^ \t\n][^\n]*" "\n:" code "${code}")
    # Of the indented lines an instruction begins with a letter; a directive
    # begins with a dot and a comment with its own character.  GCC puts
    # .cfi_window_save between AUTIASP and RETAA.
    string(REGEX REPLACE "\n[ \t]+[^a-z \t\n][^\n]*" "" code "${code}")
    string(REGEX REPLACE "(\n[ \t]*)+\n" "\n" code "${code}")

    # GCC writes the hint by number with the name in a comment; clang writes
    # the name.  25 and 27 are PACIASP and PACIBSP, 29 and 31 AUTIASP and
    # AUTIBSP.  A number must end at the end of the operand: 290 is not 29.
    set(rest "([ \t][^\n]*)?\n")
    set(sign "\n[ \t]+(paci[ab]sp|hint[ \t]+#?(25|27))${rest}")
    set(auth "\n[ \t]+(auti[ab]sp|hint[ \t]+#?(29|31))([ \t][^\n]*)?")
    set(reta "\n[ \t]+reta[ab]${rest}")

    if(code MATCHES "${auth}${reta}")
        set(${out} "TWICE" PARENT_SCOPE)
    elseif(NOT code MATCHES "${sign}")
        set(${out} "UNSIGNED" PARENT_SCOPE)
    elseif(code MATCHES "${auth}\n" OR code MATCHES "${reta}")
        set(${out} "ONCE" PARENT_SCOPE)
    else()
        set(${out} "UNAUTHENTICATED" PARENT_SCOPE)
    endif()
endfunction()

# Where the probe is written.  CMAKE_BINARY_DIR is the build tree in a
# configure and the working directory in a script.
function(_ama_pac_ret_scratch out)
    if(AMA_PAC_RET_SCRATCH)
        set(dir "${AMA_PAC_RET_SCRATCH}")
    else()
        set(dir "${CMAKE_BINARY_DIR}/CMakeFiles/ama_pac_ret")
    endif()
    file(MAKE_DIRECTORY "${dir}")
    file(WRITE "${dir}/probe.c" "${AMA_PAC_RET_PROBE_SOURCE}")
    set(${out} "${dir}" PARENT_SCOPE)
endfunction()

function(ama_pac_ret_classify_flags out compiler flags)
    _ama_pac_ret_scratch(dir)
    separate_arguments(arguments UNIX_COMMAND "${flags}")
    file(REMOVE "${dir}/probe.s")
    # -O2 first, so a level among the flags is the one measured; -fno-lto
    # last, because with link-time optimisation the assembly holds bytecode
    # and no instruction at all.
    execute_process(
        COMMAND ${compiler} -O2 ${arguments} -fno-lto -S -o "${dir}/probe.s" "${dir}/probe.c"
        RESULT_VARIABLE status
        OUTPUT_VARIABLE said
        ERROR_VARIABLE said_too)
    if(NOT status EQUAL 0 OR NOT EXISTS "${dir}/probe.s")
        set(${out} "FAILED" PARENT_SCOPE)
        set(${out}_LOG "${said}${said_too}" PARENT_SCOPE)
        return()
    endif()
    file(READ "${dir}/probe.s" assembly)
    ama_pac_ret_classify_assembly(verdict "${assembly}")
    set(${out} "${verdict}" PARENT_SCOPE)
    set(${out}_LOG "" PARENT_SCOPE)
endfunction()

function(ama_native_arch_from_driver_text out text)
    # The compiler proper is cc1, and its command line is the first that
    # names it (the assembler's, which follows, repeats -march=).
    string(REGEX MATCH "\n[^\n]*cc1[^\n]*" line "\n${text}")
    string(REGEX MATCHALL "-m(arch|cpu)=[A-Za-z0-9_.+-]+" options "${line}")
    list(REMOVE_DUPLICATES options)
    string(REPLACE ";" " " options "${options}")
    set(${out} "${options}" PARENT_SCOPE)
endfunction()

function(ama_native_arch_query out compiler flags)
    _ama_pac_ret_scratch(dir)
    separate_arguments(arguments UNIX_COMMAND "${flags}")
    # -### prints the commands the driver would run and runs none of them.
    execute_process(
        COMMAND ${compiler} ${arguments} -march=native "-###" -c -o "${dir}/probe.o" "${dir}/probe.c"
        RESULT_VARIABLE status
        OUTPUT_VARIABLE said
        ERROR_VARIABLE said_too)
    ama_native_arch_from_driver_text(options "${said}\n${said_too}")
    set(${out} "${options}" PARENT_SCOPE)
    # What the driver said, for the message of a build that has to stop on it.
    string(REGEX MATCH "\n[^\n]*cc1[^\n]*" line "\n${said}\n${said_too}")
    if(NOT line)
        string(SUBSTRING "${said}${said_too}" 0 600 line)
    endif()
    string(STRIP "${line}" line)
    set(${out}_LOG "${line}" PARENT_SCOPE)
endfunction()

function(ama_native_arch_without_pauth out options)
    # +pauth as a whole extension name: +pauth-lr is another one.
    string(REGEX REPLACE "\\+pauth(\\+| |$)" "\\1" options "${options}")
    set(${out} "${options}" PARENT_SCOPE)
endfunction()
