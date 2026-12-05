#!/usr/bin/env bash
# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
#
# Build a library inside the image the Linux wheels are built in, with that
# image's compiler, for the secret-operand and secret-taint gates to measure.
#
# usage: build-in-wheel-image.sh shared  <build directory>
#        build-in-wheel-image.sh archive <build directory>
#
# WHY THIS EXISTS
# ---------------
# The gates (tools/check_ct_operand.py, tools/check_ghash_constant_time.py
# --taint) measure the instructions a compiler emitted, and in every lane the
# compiler was the runner's.  The wheels are not built by it.  release.yml
# builds them with cibuildwheel in manylinux_2_28, whose compiler is its own
# GCC 14 (gcc-toolset-14), and on 2026-12-05 libraries that compiler made
# failed the gate where the runner's passed: its vectoriser assembled 64-bit
# words of X25519's inversion chain and of SHA3-512's absorb with MOVHPS,
# which is not on Intel's DOIT list (CMakeLists.txt, at the per-source
# options of src/c/ama_x25519.c and src/c/ama_sha3.c, has the measurements
# and the cure).  Nothing had run the gate on what users install.
#
# This script is the build half of that measurement.  It runs as the whole
# command of a `uses: docker://<image>@sha256:...` step in dudect.yml, so
# the image is read by tools/check_docker_pins.py like every other, and the
# gates then run on the runner against the library left in the workspace.
# tests/test_ct_operand_gate.py holds the image to the one the pinned
# cibuildwheel resolves `manylinux_2_28` to.
#
# THE TWO LIBRARIES
# -----------------
# shared   libama_cryptography.so as setup.py configures it: Release, native
#          PQC, LTO as CMakeLists.txt defaults it, no tests and no examples.
#          This is the object in the wheel.  Thirteen of the gate's targets
#          can run on it on x86-64, and twelve on AArch64.
# archive  libama_cryptography_test.a: the AMA_TESTING_MODE archive every
#          other lane measures, LTO off.  The other twelve targets need it:
#          their drivers call symbols the shared object does not export, or
#          meet a branch on a value the library publishes, which
#          AMA_CT_DECLASSIFY marks only in that mode.  It is compiled
#          position-independent: the drivers are linked on the runner, whose
#          compiler makes PIE executables by default where this image's does
#          not, and the wheel's own objects are position-independent too.
#
# WHAT IT REFUSES
# ---------------
# AlmaLinux 8 has a system GCC 8.5 at /usr/bin/gcc, and the toolset is on
# PATH only because the image's environment puts it there.  A step that lost
# that environment would build with the wrong compiler and the gate would
# measure it without complaint.  So the compiler must resolve inside the
# toolset the image names (DEVTOOLSET_ROOTPATH), or nothing is built
# (fail-closed, INVARIANT-2).

set -euo pipefail

usage() {
    echo "usage: build-in-wheel-image.sh shared|archive <build directory>" >&2
    exit 2
}

if [ "$#" -ne 2 ] || [ -z "$2" ]; then
    usage
fi
kind="$1"
build_dir="$2"
case "$kind" in
    shared)
        options=(-DAMA_BUILD_TESTS=OFF -DAMA_BUILD_EXAMPLES=OFF)
        target=ama_cryptography_shared
        lib="${build_dir}/lib/libama_cryptography.so"
        ;;
    archive)
        options=(-DAMA_BUILD_TESTS=ON -DAMA_ENABLE_LTO=OFF
                 -DCMAKE_POSITION_INDEPENDENT_CODE=ON)
        target=ama_cryptography_test
        lib="${build_dir}/lib/libama_cryptography_test.a"
        ;;
    *)
        usage
        ;;
esac

toolset="${DEVTOOLSET_ROOTPATH:-}"
if [ -z "$toolset" ] || [ ! -d "$toolset" ]; then
    echo "build-in-wheel-image.sh: DEVTOOLSET_ROOTPATH names no directory;" \
         "this is not the manylinux image's environment" >&2
    exit 1
fi
cc="$(command -v gcc || true)"
case "$cc" in
    "$toolset"/*) ;;
    *)
        echo "build-in-wheel-image.sh: gcc resolves to '${cc}', outside the" \
             "image's toolset (${toolset}); refusing to measure another compiler" >&2
        exit 1
        ;;
esac

echo "wheel compiler: $("$cc" --version | head -n 1) (${cc})"
echo "cmake: $(cmake --version | head -n 1)"

cmake -S . -B "$build_dir" -DCMAKE_C_COMPILER="$cc" -DCMAKE_BUILD_TYPE=Release \
    -DAMA_USE_NATIVE_PQC=ON "${options[@]}"
cmake --build "$build_dir" -j"$(nproc)" --target "$target"

if [ ! -e "$lib" ]; then
    echo "build-in-wheel-image.sh: the build left no ${lib}" >&2
    exit 1
fi
# The step runs as the image's user, root; the gate that follows runs as the
# runner's.  It only reads, and says so if it cannot.
chmod -R a+rX "$build_dir"
