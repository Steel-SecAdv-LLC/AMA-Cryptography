#!/usr/bin/env bash
# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
#
# Fetch Intel SDE at one pinned version, verify it by SHA-256, and export its
# path as $SDE to the steps that follow.
#
# WHY THIS IS A SCRIPT
# --------------------
# Two jobs in .github/workflows/ci.yml run tests under SDE: one on Ubuntu
# 26.04 and one on Ubuntu 24.04, because 26.04's C runtime cannot start on
# the oldest CPU those tests present (see the second job's comment).  A pin
# written twice is two pins, and the day one of them moves the two jobs
# measure with different emulators.  The version, the URL and the digest are
# here once; tests/test_stack_scrub_surface.py holds both jobs to this file.
#
# WHAT IT DOES
# ------------
# Pinned to an explicit version and SHA-256 so a mirror swap cannot change
# what runs -- the same supply-chain discipline as the SHA-pinned actions.  A
# download or checksum failure fails the job (fail-closed, INVARIANT-2); it
# does not drop the lane.
#
# 9.48.0 (downloadmirror.intel.com/843185/...) stopped being served: on
# 2026-11-22 the URL answered 403 from Intel's origin (server AmazonS3,
# "Error from cloudfront"), from the CI runner and from a second network
# alike, so the lane failed before building anything.  10.13.1 is the version
# Intel's SDE download page lists; the SHA-256 below is the one that page
# publishes for the Linux tarball, and the 38,529,716 bytes served at this
# URL on that date hash to it.
#
# SDE is a CPU emulator used only as a test harness.  It is not linked into
# anything this repository builds or ships (INVARIANT-1).

set -euo pipefail

SDE_VER="10.13.1-2026-07-28"
SDE_TARBALL="sde-external-${SDE_VER}-lin.tar.xz"
SDE_URL="https://downloadmirror.intel.com/924984/${SDE_TARBALL}"
SDE_SHA256="94e97d623fec54385686e1e7ba65ebc9941748c05ee451423948334892bf2b50"

if [ -z "${GITHUB_ENV:-}" ]; then
    echo "fetch-intel-sde.sh: GITHUB_ENV is not set; the path of the emulator" \
         "would reach no later step" >&2
    exit 1
fi

curl -fsSL -o "$SDE_TARBALL" "$SDE_URL"
echo "${SDE_SHA256}  ${SDE_TARBALL}" | sha256sum -c -
tar xf "$SDE_TARBALL"

sde="$PWD/sde-external-${SDE_VER}-lin/sde64"
if [ ! -x "$sde" ]; then
    echo "fetch-intel-sde.sh: the verified tarball holds no executable at ${sde}" >&2
    exit 1
fi
echo "SDE=${sde}" >> "$GITHUB_ENV"
echo "Intel SDE ${SDE_VER} verified and unpacked: ${sde}"
