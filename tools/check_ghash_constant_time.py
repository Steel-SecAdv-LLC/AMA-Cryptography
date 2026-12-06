#!/usr/bin/env python3
# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""
AMA Cryptography — scalar AES-GCM instruction-count invariance (INVARIANT-6)
============================================================================

Asserts that the **scalar** AES-256-GCM path retires the same number of
instructions regardless of the key, and therefore regardless of the GHASH
subkey ``H = E_K(0^128)`` derived from it.

Why this exists
---------------
``src/c/ama_aes_gcm.c`` accumulates GHASH with a branch-free mask::

    mask = 0 - bit_of(Z)          # 0x00 or 0xFF
    for k in 0..15: out[k] ^= V[k] & mask

That is constant-time in the C abstract machine only.  An optimizer may
prove the mask is all-zero-or-all-ones, recognise the masked accumulate as the
identity in the all-zero case, and emit a branch over it — putting a branch back on a
bit of the running accumulator, which is a function of the secret ``H`` from
the second block onward.  clang 18 at ``-O2``/``-O3`` did exactly that; gcc
13 did not.  Both builds pass every functional test, because the *results*
are identical.  Only the emitted control flow differs, so only a check that
looks at execution rather than at output can see it.

The source-level defence is ``ama_ct_value_barrier_u64`` (see
``src/c/internal/ama_ct_barrier.h``); ``ghash_mul`` accumulates on 64-bit
words, so the word-width form is the one it uses.  This gate is what stops the
defence from being silently removed, or from being defeated by a compiler
nobody has tried yet.

Method
------
Retired-instruction counts under ``valgrind --tool=callgrind``, not wall
time.  Callgrind counts are deterministic to within a handful of
instructions, so this needs no statistics, no repetitions for significance,
and no quiet machine — it is a functional check that happens to be about
timing, and it gives the same verdict on a loaded CI runner as on idle
hardware.

Three measurements:

* **Floor** — the same key twice.  Whatever this differs by is process-level
  noise (loader, glibc), and it bounds the resolution of the comparison.
* **Signal** — distinct key classes against each other.
* **Verdict** — fail if any cross-key delta exceeds ``--threshold``.

Calibration (x86-64, 8 encryptions of 512 B with 64 B AAD, scalar path forced).
The table below is illustrative of the failure mode — a value-dependent branch
the optimizer introduces around a masked accumulate, which the value barrier
(``ama_ct_value_barrier_u64``) denies it:

===================================  ==================
build                                cross-key delta
===================================  ==================
clang -O3 without the value barrier  3,226 instructions
clang -O3 with the value barrier             12
same key, two runs (noise floor)       up to 25
===================================  ==================

**This "clang -O3" figure does not reproduce on the compilers available today
(audit M24).** Removing the ``__asm__`` from ``ama_ct_value_barrier_u64`` and
rebuilding ``ama_aes_gcm.c -O3 -DAMA_AES_CONSTTIME=1``: under ``clang 18.1.3`` the
object is BYTE-IDENTICAL with and without the barrier; under ``gcc 13`` it differs
only in register allocation, with the SAME conditional-branch count (100 vs 100).
Neither currently-available compiler reintroduces the branch the 3,226 row
describes, so that row is attributed to a compiler version / flag set no longer
identified here.  The barrier is therefore kept as **forward insurance** against a
compiler that does perform the conversion, not as a signal this gate reproduces on
today's toolchain; the operative measurement is the per-target limits below (all
zero), which the gate DOES reproduce on both gcc 13 and clang 18.

Per-target limits are set from measurement, not from headroom: all TWENTY-FIVE
targets measure a cross-class delta of exactly zero under both gcc 13 and
clang 18 at -O3, with a same-class floor of exactly zero, and every limit is
0.  `ecdsa` was the last holdout — it carried a limit of 64 for the DER
length term — and reached zero the way `nistp-ecdsa` did, by signing through
the fixed-width `ama_secp256k1_ecdsa_sign_raw` entry point so the encoder is
outside the measurement rather than inside it with an allowance.  The full
measurement table and the reasoning are at ``THRESHOLDS`` below.

Exit status
-----------
``0`` invariant holds, ``1`` a key-dependent instruction count was measured,
``2`` the check could not run (missing valgrind, compiler, or library, or a
noise floor so high the comparison would be meaningless).  As elsewhere in
``tools/``, an unrunnable check is never reported as a passing one.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple, Optional, Sequence, Union

#: Fallback limit for a target with no entry in :data:`THRESHOLDS`.  Zero,
#: because that is what a deterministic instrument measures on code with no
#: benign variable-time step; a new target that genuinely has one states its
#: own limit and the measurement behind it.
DEFAULT_THRESHOLD = 0

#: Key classes to compare.  Single characters so the driver's argument
#: handling costs the same for each — a multi-character argument would make
#: strtoul-style parsing itself key-dependent and pollute the measurement.
#:
#: Eight rather than four.  This is a *sampling* check: it detects a
#: secret-dependent path only if two of the keys it happens to try land on
#: different sides of the predicate.  With four keys the secp256k1 carry-fold
#: and low-s leaks showed a 288-instruction spread, against 576 over twenty —
#: i.e. four keys saw half the effect available, and a smaller leak could sit
#: entirely inside one class.  Each additional class costs ~0.4 s on the ecdsa
#: target and ~5 s on ghash, which buys detection power cheaply.
#:
#: Printable ASCII only: the value reaches the driver as `argv[1][0]`, and a
#: non-ASCII character would be UTF-8 encoded by the caller into two bytes,
#: so the driver would silently see the lead byte and two "different" classes
#: could collide.
KEY_CLASSES = ("A", "Z", "m", "q", "0", "~", "!", "5")

#: Per-target instruction-count threshold.
#:
#: ghash: the scalar AES-GCM path is deterministic end to end, so anything
#: above process noise is a defect.  Calibration in the module docstring.
#:
#: ecdsa: secp256k1 signing HAD one *legitimate* variable-time step — DER
#: encoding of r and s, whose leading-zero handling depends on the signature
#: values.  Those are public (the verifier receives them), which is why a
#: non-zero limit was defensible.  It is history now, not the current
#: rationale: this target signs through `ama_secp256k1_ecdsa_sign_raw`, a
#: fixed-width 64-octet entry point, so the encoder is not in the measurement
#: at all and the limit is 0 like every other target.  The paragraphs below
#: record how that limit came down, because the numbers in them are the
#: evidence for the value it came down to.
#:
#: This threshold was 3,000, calibrated against the Montgomery
#: extra-reduction leak (33,354 instructions) and an apparent benign spread
#: of 728.  Both halves of that calibration were wrong in the same direction.
#: The 728 was not benign — most of it was two *further* live leaks in the
#: same file, sc_add's carry fold and sc_is_high's short-circuited memcmp,
#: which this gate was passing over.  And ~9 instructions per byte of the
#: remainder came from the driver consuming `siglen` bytes rather than a
#: fixed count, which is measurement noise the gate itself created.
#:
#: Re-measured on the configuration CI actually runs — the AMA_TESTING_MODE
#: static archive, LTO off, 8 key classes, driver consuming a fixed byte
#: count:
#:
#: ==========================================  ==================
#: build                                       cross-key delta
#: ==========================================  ==================
#: pre-fix secp256k1 (git-reverted control)    2,952 instructions
#: fixed (shipped), at the time                   80
#: fixed (shipped), re-measured                   24  (gcc 13 -O3)
#:                                                16  (clang 18 -O3)
#: ==========================================  ==================
#:
#: The 80 predates the driver consuming a fixed byte count rather than
#: iterating to `siglen`; that change removed the ~9 instructions per byte of
#: noise the driver was creating itself, and what is left is the library's own
#: DER encoding. Both re-measurements are on the archive build the workflow
#: configures (Release, LTO off), which is the configuration the limit has to
#: be safe for.
#:
#: The old threshold of 3,000 therefore sat **48 instructions above the
#: defect it was measuring**.  It was never going to fire.  Its replacement,
#: a flat 200, then sat 2.5x above the benign floor — and 8 signatures of
#: amplification made that 25 instructions per signature of real divergence
#: this target would still have passed.  The limit is now 64; see the
#: measurement table below.
#:
#: (On a shared-library build the same comparison reads 576 against 24; the
#: absolute numbers move with linkage and codegen, the ratio does not.  Quote
#: the archive numbers, because that is what the workflow builds.)
#:
#: The general lesson is recorded because it will recur: a threshold set
#: between one known defect and one *assumed* noise floor is only as good as
#: the assumption. The noise floor has to be measured on a build believed
#: clean, and "believed clean" has to be earned by looking, not by the
#: absence of a red gate.
#:
#: consttime: ama_consttime_memcmp is a fixed-count XOR accumulator over
#: volatile pointers, so its retired count is invariant by construction —
#: measured byte-identical (37,157,290) across all eight classes, covering the
#: equal case and a first-difference at eight positions spread through a 4 KiB
#: buffer. There is no benign spread to accommodate, which is why its limit
#: is 0 rather than a shared allowance.
#:
#: This target exists because the dudect lane for the same function is a
#: *wall-clock* statistical test on a shared CI runner, and it flakes: it
#: failed at |t| = 5.21 against a 4.5 threshold in 2 of 3 rounds on a commit
#: that did not touch src/c/ama_consttime.c, on a function whose instruction
#: count does not move at all. This module's own docstring already makes the
#: argument — callgrind counts "give the same verdict on a loaded CI runner as
#: on idle hardware" — so the durable answer to a flaky timing lane over a
#: deterministic function is to also measure it deterministically. dudect stays
#: as the wall-clock cross-check; this is what a real regression trips.
#: THE LIMITS BELOW ARE MEASURED, NOT ROUNDED
#: ------------------------------------------
#: Every target used to share a flat 200, chosen for `ecdsa` and applied to
#: the rest as "pure headroom".  Headroom in a deterministic instrument is not
#: free: what it buys is the right to pass a real divergence.  A target's
#: sensitivity is its limit divided by its amplification — the number of
#: operations its driver runs — so a flat 200 meant:
#:
#: =============  =============  =====================================
#: target         operations     per-operation divergence that PASSED
#: =============  =============  =====================================
#: nistp-ecdsa          4              50 instructions per signature
#: ghash                8              25 per encryption
#: ecdsa                8              25 per signature
#: x25519               8              25 per scalar multiplication
#: kyber-decaps        60               3 per decapsulation
#: ed25519-sign       200               1 per signature
#: aead-verify        500               0 (1 per call amplifies to 500)
#: consttime         2000               0
#: ascon-hash        2000               0
#: ascon-encrypt     2000               0
#: agent-binding     2000               0
#: sha3-256          2000               0
#: =============  =============  =====================================
#:
#: `ed25519-sign` is the sharpest: 200 operations against a limit of 200, and
#: the verdict is `>` — so a one-instruction-per-signature key-dependent
#: divergence, which is what a conditional branch on a secret bit looks like
#: after the optimizer gets to it, passed this gate exactly.  The nistp leak
#: this file already records was 313 instructions per signature; the same gate
#: would not have seen it at 50.
#:
#: That is not an argument from arithmetic.  It was measured, by putting the
#: defect back: one branch on `private_key[0] & 1`, executed once per
#: signature, at the top of `ama_nistp_ecdsa_sign_raw` in src/c/ama_nistp.c,
#: on the archive build the workflow configures.  The cross-key delta is 12
#: retired instructions and 8 data references — and at a limit of 200 this
#: tool printed
#:
#:     NISTP-ECDSA CONSTANT-TIME CHECK PASSED — instruction count, data
#:     references and cache misses are all key-independent
#:
#: over code with a live branch on the private key, exit 0.  At the limits
#: below it fails, exit 1, naming both metrics.  The mutation was reverted;
#: what it establishes is that the old margin was not headroom, it was a
#: blind spot of a size real defects come in.
#:
#: So each limit is now what the measurement supports.  Measured on this tree
#: with the AMA_TESTING_MODE static archive, LTO off, 8 key classes, at -O3
#: under both compilers CI uses:
#:
#: ===============  =================  ===================  ===============
#: target           gcc 13  (I / D)    clang 18  (I / D)    same-class floor
#: ===============  =================  ===================  ===============
#: ghash                 0 / 0               0 / 0                0
#: consttime             0 / 0               0 / 0                0
#: aead-verify           0 / 0               0 / 0                0
#: ascon-hash            0 / 0               0 / 0                0
#: ascon-encrypt         0 / 0               0 / 0                0
#: agent-binding         0 / 0               0 / 0                0
#: argon2id-verify       0 / 0               0 / 0                0
#: kyber-decaps          0 / 0               0 / 0                0
#: sha3-256              0 / 0               0 / 0                0
#: ed25519-sign          0 / 0               0 / 0                0
#: ed25519-sign-expanded 0 / 0               0 / 0                0
#: x25519                0 / 0               0 / 0                0
#: x25519-batch          0 / 0               0 / 0                0
#: nistp-ecdsa           0 / 0               0 / 0                0
#: ecdsa                 0 / 0               0 / 0                0
#: secp256k1-scalarmult  0 / 0               0 / 0                0
#: consttime-lookup      0 / 0               0 / 0                0
#: consttime-swap        0 / 0               0 / 0                0
#: consttime-copy        0 / 0               0 / 0                0
#: secure-memzero        0 / 0               0 / 0                0
#: base64                0 / 0               0 / 0                0
#: secp256k1-seckey      0 / 0               0 / 0                0
#: hkdf                  0 / 0               0 / 0                0
#: aead-bulk             0 / 0               0 / 0                0
#: ===============  =================  ===================  ===============
#:
#: All twenty-five are exactly zero, on both compilers, with a same-class floor of
#: exactly zero — which is what "deterministic instrument" has to mean.  Their
#: limit is 0.  A single retired instruction of cross-class
#: difference in any of them falsifies the property the target states, and
#: there is nothing left for a threshold to be headroom FOR: the floor check
#: already reports INCONCLUSIVE (exit 2) rather than passing if the
#: environment cannot reproduce itself, so a host with real measurement noise
#: is diagnosed instead of silently absorbed.
#:
#: `ed25519-sign-expanded` is zero in the count lane for a reason that makes
#: the count lane alone insufficient for it: the target's secret-dependent
#: decision is the tag-mismatch mask, and a valid expanded key takes the same
#: side of it on every call in every key class, so a branch on that mask
#: would retire the same instructions for both classes and this table could
#: not see it.  The taint lane can — the mask is derived from tainted bytes,
#: and a conditional on it is reported wherever it lands — which is why that
#: target's taint driver is the load-bearing witness and
#: tests/test_ghash_constant_time_gate.py requires it to exist.
#:
#: `nistp-ecdsa` reached zero by construction rather than by luck: its driver
#: now signs with `ama_nistp_ecdsa_sign_raw`, identical arithmetic to the DER
#: entry point with a fixed-width 64-octet result, so the DER encoder's
#: length variance — a public-value term, but a key-dependent one — is no
#: longer inside the measurement at all.
#:
#: `ecdsa` was the last holdout and is now closed the same way.  secp256k1
#: used to expose only the DER form, so the leading-zero handling of r and s
#: stayed in the count — 24 instructions over 8 signatures under gcc, 16 under
#: clang — and the target carried a limit of 64.  That was a tolerance of 8
#: instructions per signature, and a secret-dependent divergence smaller than
#: that was below what the target could resolve.
#:
#: `ama_secp256k1_ecdsa_sign_raw` emits a constant 64 octets from identical
#: arithmetic, so the encoder is no longer inside the measurement.  Measured
#: on this tree, all eight key classes are byte-identical under both
#: compilers:
#:
#:     gcc 13    11,645,734 I refs   2,082,049 D refs   1,706 D1   1,456 LLd
#:     clang 18  11,948,072 I refs   3,202,907 D refs   1,713 D1   1,464 LLd
#:
#: with a same-class floor of zero.  The limit is 0.  The two entry points are
#: not assumed equivalent: tests/c/test_secp256k1.c decodes the DER signature
#: back to (r, s) and compares it against r||s over 512 keys, and asserts the
#: comparison saw at least one short DER signature so it cannot pass over
#: full-length cases alone.
#:
#: `x25519-batch` is the thirteenth of the twenty-five, and it exists because a
#: lane can be
#: informational only where something else blocks.  `tests/c/test_dudect.c`
#: registers seven info-only wall-clock lanes, and each one that names a reason
#: names a deterministic counterpart: `secp256k1 ECDSA sign` cites `ecdsa`.
#: (It registered eight until 2026-09-24, when `Kyber-1024 decaps` — which
#: cited `kyber-decaps` — was made strict again.  A counterpart here sees
#: instruction-sequence and memory-access differences; it cannot see one that
#: lives only in operand-dependent latency, and a planted leak of exactly that
#: kind on the FO verdict passed `kyber-decaps` with every count identical.
#: See the lane's comment.)  Two had none — `ML-DSA-65 sign`, which drives a
#: rejection loop whose iteration count is a function of the secret, so a
#: zero-delta instruction count is not merely absent but impossible (see
#: CONSTANT_TIME_VERIFICATION.md, "Rejection sampling and what these gates
#: cannot cover"), and `SLH-DSA-SHA2-256f sign`, whose count is impossible for
#: a different reason (its work varies with values the signature publishes;
#: FIPS 205 has no rejection loop, and an earlier revision of this paragraph
#: said it did) and which now has the taint-only `slhdsa-sign` target (see
#: _TAINT_ONLY) — and a third,
#: `X25519 scalarmult batch x4`, had none for no reason at all: the property is
#: the same one `x25519` states, over a DIFFERENT entry point.
#:
#: `ama_x25519_scalarmult_batch` carries its own four-lane chunker, the AVX2
#: 4-way kernel behind `AMA_DISPATCH_USE_X25519_AVX2`, a scalar tail, and an
#: aggregated low-order rejection that must zero every output when any lane
#: rejects.  The `x25519` target reaches none of that; it measures the
#: single-shot entry point.  Measured on this tree at count = 4 (the smallest
#: batch that takes the full-chunk path), all eight key classes byte-identical
#: on all four metrics, on BOTH dispatch wirings:
#:
#:     gcc 13    scalar 4x sequential   34,562,888 I   6,818,496 D  2,034/1,622
#:     gcc 13    SIMD (AVX2 4-way)      10,118,790 I   6,212,344 D  2,205/1,710
#:     clang 18  scalar 4x sequential   17,213,720 I   3,222,067 D  2,197/1,738
#:     clang 18  SIMD (AVX2 4-way)      10,036,821 I   3,603,683 D  2,320/1,772
#:
#: The AVX2 4-way kernel had never been measured by a deterministic instrument
#: before; its only coverage was the info-only wall-clock lane.  The gate is
#: verified to FAIL rather than assumed to work: a branch on
#: `scalars[0][0] & 1` planted at the top of the batch entry point makes it
#: report a 1,744-instruction / 1,024-data-reference cross-class delta and exit
#: 1.  The mutation was reverted.
THRESHOLDS = {
    # Every one of the twenty-five is invariant by construction and measures
    # exactly zero on both compilers; see the table above.  `ecdsa` was the
    # last holdout at 64, for the DER length term, and reached zero the way
    # `nistp-ecdsa` did: by signing through a fixed-width entry point.
    "ecdsa": 0,
    "ghash": 0,
    "consttime": 0,
    "aead-verify": 0,
    "ascon-hash": 0,
    "ascon-encrypt": 0,
    "agent-binding": 0,
    # `ama_argon2id_legacy_verify`: accept and reject must retire the same
    # instructions.  Added 2026-11-07 after the verdict branch it pins was
    # found behind main's red `Argon2id legacy verify` wall-clock lane; see
    # the driver comment for the measurement.
    "argon2id-verify": 0,
    "kyber-decaps": 0,
    "sha3-256": 0,
    "ed25519-sign": 0,
    # The same driver with the SSE2 Niels-select fold forced through
    # ama_ed25519_set_avx2_fold_override(0).  Every CI runner has AVX2, so
    # without this target the SSE2 fold — what a non-AVX2 x86-64 host runs
    # on every keygen and sign — was measured nowhere.  0/0 like its sibling.
    "ed25519-sign-sse2fold": 0,
    # ama_ed25519_sign_expanded: the same signing core reached through the
    # 128-byte expanded form, whose tag check replaces the per-call
    # derivation of A.  The tag comparison is a laundered mask like the
    # INVARIANT-51 comparison it stands in for; 0/0 like its siblings.
    "ed25519-sign-expanded": 0,
    "nistp-ecdsa": 0,
    "x25519": 0,
    # `ama_x25519_scalarmult_batch` — a separate entry point with its own
    # chunker, AVX2 4-way kernel and aggregated low-order rejection, none of
    # which the `x25519` target reaches.  Measured 0/0 on both compilers with
    # a same-class floor of 0, like the other thirteen then in the inventory.
    "x25519-batch": 0,
    # `ama_secp256k1_point_mul` — the Montgomery ladder the info-only
    # `secp256k1 scalar multiplication` dudect lane exercises, which had no
    # blocking counterpart while its own source comment claimed one.  The two
    # classes are a Hamming-weight contrast (k = 1 against a scalar just under
    # n), so every ladder step takes the opposite cswap branch between them.
    "secp256k1-scalarmult": 0,
    # The four constant-time utility primitives from src/c/ama_consttime.c
    # beyond `ama_consttime_memcmp`.  Each has a strict wall-clock lane in
    # tests/c/test_dudect.c, and each lives in the sub-floor range there —
    # the five-run floor re-measurement recorded in 8abb0ed read
    # `ama_consttime_lookup` between -0.021 and +0.056 ns across all five
    # runs.  Below the floor the wall-clock test abstains by design, and
    # until these targets existed nothing deterministic stood behind that
    # abstention for these calls — the same coverage gap e46906c closed for
    # `ascon-encrypt` and `agent-binding`, recurring for the lanes nobody
    # re-checked.  Measured 0/0 on both compilers with a same-class floor of
    # 0, like the rest.
    "consttime-lookup": 0,
    "consttime-swap": 0,
    "consttime-copy": 0,
    "secure-memzero": 0,
    # The constant-time Base64 / Base64url codec the private-key PEM and JWK
    # encodings go through (src/c/ama_base64.c), and the BIP32 private-child
    # step moved out of Python bigint arithmetic (ama_secp256k1_seckey_*).
    # Both added 2026-10-08 with their measurement in the table above.
    "base64": 0,
    "secp256k1-seckey": 0,
    # HKDF (SHA3-256 and HMAC-SHA-2) and the hardware AEAD tiers (AES-NI
    # GCM, AVX2 ChaCha20 x8), added 2026-11-08 with their taint drivers;
    # measured in the table above.
    "hkdf": 0,
    "aead-bulk": 0,
}

#: The prose above states this inventory's size in five present-tense places
#: ("all TWENTY-FIVE", "All twenty-five are exactly zero", "the thirteenth
#: of the twenty-five", "Every one of the twenty-five", "across all
#: twenty-five targets" / "the inventory is twenty-five" below MISS_THRESHOLD) — past-tense
#: records such as "the other thirteen sat at 0" describe the inventory at
#: the moment they were measured and stay as written.  The count drifted
#: before this check existed: at one point the same dict was
#: described as eleven, twelve, thirteen and fourteen targets in four
#: sentences of the same file, plus "the other eleven" in
#: src/c/ama_secp256k1.c and include/ama_cryptography.h.  Nothing checked any
#: of them.  This constant covers the prose in THIS file: a target added or
#: removed without updating it stops the tool at import with the number to
#: write.  It could not cover the two C-side sentences, which it cannot read,
#: and they drifted anyway — to "the other thirteen" and "the other
#: seventeen" while the table held twenty — so they no longer state a count
#: at all, and tests/test_ghash_constant_time_gate.py fails if a comment
#: under src/c or include that names this tool states one again.
_DOCUMENTED_TARGET_COUNT = 25
if len(THRESHOLDS) != _DOCUMENTED_TARGET_COUNT:
    raise SystemExit(
        f"check_ghash_constant_time.py: THRESHOLDS holds {len(THRESHOLDS)} "
        f"targets but the module docstring and the THRESHOLDS comments say "
        f"{_DOCUMENTED_TARGET_COUNT}. Update the prose and this constant "
        f"together, or the counts drift apart again."
    )

#: Where to look first when a target fails.  Kept per-target so the message
#: names the code that is actually implicated rather than a generic pointer.
_BASE64_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_base64_encode / ama_base64_decode over a 64-octet private key, both
 * variants, content varied by class.  The property under test is the reason
 * the codec exists: a private key is serialised as PEM and JWK, and a
 * table-driven codec indexes its alphabet (encode) and its reverse table
 * (decode) by the key.  Every class here has the same length, so with the
 * masked arithmetic in src/c/ama_base64.c the counts must be identical; an
 * alphabet lookup, an early exit at a bad character, or a branch the
 * optimiser recovered from a mask would make them differ.  65 octets as well,
 * so the padded tail and its '=' count are measured too. */
static int round_trip(const uint8_t *key, size_t n, ama_base64_variant_t v) {
    char text[96];
    uint8_t back[72];
    size_t text_len = 0, back_len = 0;
    if (ama_base64_encode(text, sizeof text, key, n, v, &text_len) != AMA_SUCCESS) return 1;
    if (ama_base64_decode(back, sizeof back, text, text_len, v, &back_len) != AMA_SUCCESS) return 1;
    return (back_len == n && memcmp(back, key, n) == 0) ? 0 : 1;
}

int main(int argc, char **argv) {
    uint8_t key[65];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    for (unsigned i = 0; i < sizeof key; i++)
        key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    for (int i = 0; i < 200; i++) {
        if (round_trip(key, 64, AMA_BASE64_STANDARD_PADDED)) return 1;
        if (round_trip(key, 65, AMA_BASE64_STANDARD_PADDED)) return 1;
        if (round_trip(key, 64, AMA_BASE64_URL_UNPADDED)) return 1;
        if (round_trip(key, 65, AMA_BASE64_URL_UNPADDED)) return 1;
    }
    return 0;
}
"""

_SECP256K1_SECKEY_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_secp256k1_seckey_verify and ama_secp256k1_seckey_tweak_add -- BIP32's
 * private child step, k_i = (I_L + k_par) mod n -- with the key and the tweak
 * varied by class.  Both are secrets (I_L is HMAC output keyed by the chain
 * code).  The classes put the sum on both sides of n, so the mod-n fold in
 * sc_add takes both arms between them; a branch on its carry or on the
 * range predicates would show here.  The top octets are fixed below 0xFF so
 * every class is a valid key and tweak and every call succeeds. */
int main(int argc, char **argv) {
    uint8_t key[32], tweak[32], out[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    for (unsigned i = 0; i < 32u; i++) {
        key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
        tweak[i] = (uint8_t)(fill * 101u + i * 29u);
    }
    key[0] = (uint8_t)(0x40u | (key[0] & 0x7Fu));
    tweak[0] = (uint8_t)(0x80u | (tweak[0] & 0x3Fu));
    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        if (ama_secp256k1_seckey_verify(key) != AMA_SUCCESS) return 1;
        if (ama_secp256k1_seckey_tweak_add(out, key, tweak) != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ out[0]);
    }
    return 0;
}
"""

_REMEDY = {
    "aead-bulk": (
        "The AES-NI GCM kernel (src/c/ama_aes_gcm_aesni.c), the AVX2 ChaCha20\n"
        "x8 kernel (src/c/avx2/ama_chacha20_avx2.c) and Poly1305 must process\n"
        "every block the public lengths imply with no key-dependent branch or\n"
        "index. Run with --dispatch-only aes-gcm-aesni to separate the GCM\n"
        "kernel from ChaCha, and --taint to see the site."
    ),
    "hkdf": (
        "src/c/ama_hkdf.c and the HMAC cores under it (ama_hmac_sha256.c,\n"
        "ama_hmac_sha384.c, ama_sha512.c, ama_sha3.c) must process every block\n"
        "the public lengths imply and nothing that depends on the key bytes. A\n"
        "delta means a key-dependent early exit or a branch in a hash core;\n"
        "run --taint on the same target to see the site."
    ),
    "base64": (
        "src/c/ama_base64.c maps every 6-bit group and every character through\n"
        "masked range arithmetic (in_range, eq_mask) and folds every validity\n"
        "check into one mask taken after the whole input. A delta means a\n"
        "table lookup, an early exit, or a branch the optimiser recovered from\n"
        "a mask; disassemble enc6/dec6 in the built object and look for a\n"
        "conditional branch or an indexed load on the character."
    ),
    "secp256k1-seckey": (
        "ama_secp256k1_seckey_tweak_add in src/c/ama_secp256k1.c must evaluate\n"
        "every range check and fold with masks (sc_from_bytes, sc_add,\n"
        "sc_cond_sub_n) and branch only on the declassified verdict. A delta\n"
        "means the carry fold or a range predicate became a branch; see\n"
        "src/c/internal/ama_ct_barrier.h."
    ),
    "secp256k1-scalarmult": (
        "The ladder in src/c/ama_secp256k1.c must select with\n"
        "ama_consttime_swap, not with a branch on a scalar bit. Disassemble\n"
        "the ladder loop in the built object and look for a conditional branch\n"
        "whose predicate is a bit of the scalar; see\n"
        "src/c/internal/ama_ct_barrier.h. If only the cache-miss columns\n"
        "moved, check that the driver stages its scalar into one aligned\n"
        "buffer rather than pointing at one of two constants. If I refs moved\n"
        "by one and D refs by one the other way, look at the driver's own\n"
        "main before the library: a select written there as arithmetic was\n"
        "compiled to a branch by clang 18.1, which is why the driver now\n"
        "leaves the selecting to ama_consttime_copy."
    ),
    "consttime-lookup": (
        "ama_consttime_lookup in src/c/ama_consttime.c must scan the whole\n"
        "table, OR-ing every element through a mask derived from a\n"
        "constant-time index comparison. Any delta here means the scan gained\n"
        "an early exit or the optimizer replaced the masked accumulate with an\n"
        "index-dependent access — disassemble the loop and confirm it touches\n"
        "every entry unconditionally."
    ),
    "consttime-swap": (
        "ama_consttime_swap in src/c/ama_consttime.c must widen the condition\n"
        "to an all-ones/all-zeros mask and swap through XOR on every byte. Any\n"
        "delta here means a branch on the condition survived optimization; the\n"
        "two condition values must retire identical instructions."
    ),
    "consttime-copy": (
        "ama_consttime_copy in src/c/ama_consttime.c must select every output\n"
        "byte through the condition mask, never branch to a memcpy on one side\n"
        "of the condition. Any delta here means the masked select became a\n"
        "branch — disassemble and confirm both condition values run the same\n"
        "loop."
    ),
    "secure-memzero": (
        "ama_secure_memzero in src/c/ama_consttime.c must scrub without\n"
        "reading what it destroys. Any delta here means the scrub became\n"
        "content-dependent, which would make zeroization itself a timing\n"
        "channel over the secret being erased."
    ),
    "ghash": (
        "The usual cause is an optimizer turning the masked GHASH accumulation\n"
        "back into a branch on the secret subkey. Disassemble ghash_mul in the\n"
        "built object and look for a conditional branch that skips the masked\n"
        "XOR; see src/c/internal/ama_ct_barrier.h."
    ),
    "ecdsa": (
        "The usual cause is a branch on a secret in the scalar arithmetic of\n"
        "src/c/ama_secp256k1.c. Three sites have had this defect and all three\n"
        "must stay masked rather than branched: the Montgomery extra-reduction\n"
        "predicate in sc_mont_mul, the carry fold in sc_add, and the low-s\n"
        "normalisation (sc_is_high must not short-circuit, and the negation is\n"
        "selected via sc_cond_negate). Disassemble each and look for a\n"
        "conditional jump. Do NOT discount any part of the delta as DER\n"
        "encoding: this target signs through ama_secp256k1_ecdsa_sign_raw, so\n"
        "the encoder is outside the measurement entirely and there is no\n"
        "benign component left to subtract. Any non-zero delta here is a\n"
        "defect."
    ),
    "ascon-hash": (
        "ama_ascon_hash256 in src/c/ama_ascon.c must absorb and permute over a\n"
        "fixed schedule with no input-dependent branch and no table lookup. A\n"
        "delta here means the implementation itself became input-dependent, and\n"
        "the wall-clock dudect lane's finding is AMA's rather than the CPU's.\n"
        "No delta means the opposite: see the driver comment and the PSTATE.DIT\n"
        "/ DOITM discussion, because the remediation is then a deployment mode\n"
        "rather than a code change."
    ),
    "ascon-encrypt": (
        "ama_ascon_aead128_encrypt in src/c/ama_ascon.c must absorb, permute and\n"
        "squeeze over a schedule fixed by the LENGTHS, with no key-dependent\n"
        "branch and no table lookup. A delta here means the implementation became\n"
        "key-dependent, and the wall-clock dudect lane's sub-nanosecond finding is\n"
        "AMA's rather than the CPU's. No delta means the opposite: see the driver\n"
        "comment and the PSTATE.DIT / DOITM discussion, because the remediation is\n"
        "then a deployment mode rather than a code change."
    ),
    "agent-binding": (
        "ama_agent_binding_check in src/c/ama_agent_binding.c must compare the\n"
        "authorization in constant time and return a MASKED verdict, so accepting\n"
        "and rejecting retire the same instructions. A delta here is a verdict\n"
        "oracle: an early return on the first mismatched byte, or a branch on the\n"
        "comparison result before the return. Look for a conditional that skips\n"
        "work on the reject path; see src/c/internal/ama_ct_barrier.h and the\n"
        "masked-return pattern in ama_chacha20poly1305.c."
    ),
    "argon2id-verify": (
        "ama_argon2id_legacy_verify in src/c/ama_argon2.c must compare the\n"
        "derived tag in constant time and return an ARITHMETICALLY selected\n"
        "verdict, so accepting and rejecting retire the same instructions. A\n"
        "delta here is a verdict oracle on a password-hash check, and the shape it\n"
        "has had is a ternary on the comparison result compiled to a branch\n"
        "(gcc 13; clang 18 emitted the same source branch-free). Look at the\n"
        "return statement; ama_agent_binding_check has the masked-return form."
    ),
    "kyber-decaps": (
        "kyber_decapsulate_internal in src/c/ama_kyber.c must compute BOTH the\n"
        "real shared secret and the implicit-rejection value H(z||ct), then select\n"
        "between them with ama_consttime_copy on the ama_consttime_memcmp result.\n"
        "A delta here is a plaintext-checking oracle: an attacker who can tell\n"
        "rejection from success recovers the message the FO transform exists to\n"
        "protect. Look for a branch on the ciphertext comparison, or for the\n"
        "rejection value being computed only when it is needed."
    ),
    "sha3-256": (
        "ama_sha3_256 in src/c/ama_sha3.c must absorb and permute over a fixed\n"
        "schedule with no input-dependent branch and no table lookup. A delta\n"
        "here means the implementation itself became input-dependent, and the\n"
        "wall-clock dudect lane's finding is AMA's rather than the CPU's. No\n"
        "delta means the opposite: the remediation is then a deployment mode\n"
        "(DOITM / PSTATE.DIT) rather than a code change. Check first for an\n"
        "optimizer-introduced branch in the absorb loop's partial-block tail."
    ),
    "ed25519-sign": (
        "ama_ed25519_sign in src/c/ama_ed25519.c must not branch on the secret\n"
        "key or the derived nonce. A delta here is the most serious result this\n"
        "tool can produce: the class variable is the long-term signing key, so\n"
        "an input-dependent instruction stream is a key-recovery surface rather\n"
        "than a nuisance. Look at the scalar-multiplication comb (a conditional\n"
        "point add or a data-dependent window index), sc25519 reduction, and\n"
        "any early exit in the SHA-512 core. No delta puts the wall-clock\n"
        "reading on the CPU's data-operand-dependent execution instead."
    ),
    "ed25519-sign-sse2fold": (
        "Same subject as ed25519-sign with the SSE2 Niels-select fold forced\n"
        "(ama_ed25519_set_avx2_fold_override(0)).  A delta here and not on\n"
        "ed25519-sign localises the defect to the SSE2 fold in\n"
        "src/c/internal/ama_ed25519_ge.h (the mask select over the table row);\n"
        "a delta on both is in the shared group code.  Confirm the wiring line\n"
        "says `sse2 niels-select fold`, otherwise the override did not take."
    ),
    "ed25519-sign-expanded": (
        "ama_ed25519_sign_expanded in src/c/ama_ed25519.c must not branch on the\n"
        "expanded key: the scalar, the nonce prefix, the public half as it flows\n"
        "through H(R || A || M), or the tag comparison.  A delta here and not on\n"
        "ed25519-sign localises the defect to the expanded entry point -- the\n"
        "tag recomputation (ed25519_expanded_tag) or the mask it feeds\n"
        "(ed25519_mismatch_mask32) -- since the two targets share the signing\n"
        "core.  A delta on both is in the shared core or the comb."
    ),
    "nistp-ecdsa": (
        "The usual cause is the optimizer branching on a mask that\n"
        "src/c/ama_nistp.c built to be branch-free. Every mask in that file\n"
        "comes from nistp_mask64(), which launders it through\n"
        "ama_ct_value_barrier_u64 for exactly this reason; check that the\n"
        "barrier is still there before looking anywhere else. The predicates\n"
        "it protects are the Montgomery extra-reduction carry in\n"
        "nistp_cond_sub_mod, the exceptional-case flags in nistp_jac_add, and\n"
        "the comb digit — the last two of which are functions of the RFC 6979\n"
        "nonce. Disassemble nistp_mont_mul and nistp_jac_add and look for a\n"
        "conditional jump. Do NOT discount any part of the delta as DER\n"
        "encoding: this target signs through ama_nistp_ecdsa_sign_raw, so the\n"
        "encoder is outside the measurement entirely and there is no benign\n"
        "component left to subtract. Any non-zero delta here is a defect."
    ),
    "x25519-batch": (
        "The batch entry point adds code above the ladder that the `x25519`\n"
        "target does not reach: the four-lane chunker and scalar tail in\n"
        "ama_x25519_scalarmult_batch (src/c/ama_x25519.c), the AVX2 4-way\n"
        "kernel behind AMA_DISPATCH_USE_X25519_AVX2, and the aggregated\n"
        "low-order rejection that must zero EVERY output when ANY lane\n"
        "rejects. Check that the rejection aggregation is a mask over all\n"
        "lanes rather than an early return, that the tail loop count is a\n"
        "function of `count` and not of any scalar, and that the 4-way\n"
        "kernel's conditional swap is a mask. If `x25519` also fails, fix\n"
        "that first: the fault is in the shared ladder, not in the batching."
    ),
    "x25519": (
        "The Montgomery ladder in src/c/ama_x25519.c must swap with a mask, not\n"
        "a branch: the predicate is one bit of the secret scalar per step, so a\n"
        "branch there leaks the key directly. Check the conditional swap first,\n"
        "then the field paths it uses (src/c/fe64.h, src/c/fe51.h and the\n"
        "MULX+ADX kernel in src/c/internal/ama_x25519_fe64_mulx.c) for a\n"
        "carry-fold or canonicalisation written as an `if`. Which field path\n"
        "ran is reported by ama_x25519_field_path(); a delta that appears on\n"
        "one path and not another is still a defect on the path it appears on."
    ),
    "consttime": (
        "ama_consttime_memcmp in src/c/ama_consttime.c must accumulate over the\n"
        "whole buffer with no early exit. Any delta here means the loop gained a\n"
        "break, a comparison, or an optimizer-introduced branch on the running\n"
        "difference — disassemble it and confirm the only jump is the loop\n"
        "counter. This count is invariant by construction, so unlike the other\n"
        "targets there is no benign spread to discount."
    ),
    "aead-verify": (
        "The AEAD decrypt accept/reject pair at ct_len == 0 must retire the\n"
        "same instruction count: everything after the Poly1305/GHASH recompute\n"
        "— the constant-time tag compare, the shared scrub, the masked\n"
        "zero-length decrypt, and the MASKED return-code selection — is one\n"
        "instruction sequence for both outcomes. The usual cause of a delta is\n"
        "the return selection regressing to a ternary/branch: gcc 13 on\n"
        "aarch64 compiled `tag_match ? AMA_SUCCESS : AMA_ERROR_VERIFY_FAILED`\n"
        "in ama_chacha20poly1305.c into a cbnz whose reject arm was one\n"
        "instruction longer, which the chacha20-neon dudect sweep slot\n"
        "measured at |t| = 8.08. Disassemble the tail of\n"
        "ama_chacha20poly1305_decrypt and ama_aes256_gcm_decrypt and confirm\n"
        "the return value is produced by mask arithmetic, not selected by a\n"
        "conditional branch. The accept/reject outcome itself is public via\n"
        "the return code — this pins measurement symmetry, not secrecy."
    ),
}


_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* AMA_TESTING_MODE hook from src/c/dispatch/ama_dispatch.c.  Forcing the
 * scalar path is the entire point: on any host with PCLMULQDQ/VAES (every
 * x86-64 CI runner) the dispatcher would otherwise route to the SIMD kernel
 * and this check would measure code the gate is not about. */
void ama_test_force_aes_gcm_scalar(void);

int main(int argc, char **argv) {
    uint8_t key[32], nonce[12], pt[512], aad[64], ct[512], tag[16];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0u;

    /* Spread the class byte across the key rather than `memset`-ing it.
     * A repeated-byte key is a degenerate sample: it makes the whole key
     * schedule, and every H-derived value, highly structured, and it caps the
     * reachable key space at 256 values. The expansion is deterministic, so
     * the count stays reproducible to the instruction. */
    for (unsigned i = 0; i < sizeof key; i++)
        key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    memset(nonce, 0, sizeof nonce);
    memset(pt, 0, sizeof pt);
    memset(aad, 0, sizeof aad);

    ama_test_force_aes_gcm_scalar();

    /* The return value is checked so that a failed encryption cannot be
     * measured as if it were a successful one.  Eight early returns are
     * every bit as key-independent as eight encryptions, and would read as a
     * pass; the exit status is what lets the caller tell the two apart. */
    for (int i = 0; i < 8; i++) {
        if (ama_aes256_gcm_encrypt(key, nonce, pt, sizeof pt,
                                   aad, sizeof aad, ct, tag) != AMA_SUCCESS) return 1;
    }

    /* Consume the tag without letting its value reach control flow or
     * output.  A data-dependent printf would differ between key classes on
     * its own and would be indistinguishable from the defect. */
    static volatile uint8_t sink;
    for (int i = 0; i < 16; i++) sink = (uint8_t)(sink ^ tag[i]);
    return 0;
}
"""

_ECDSA_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* secp256k1 ECDSA signing, fixed message, key varied by class.
 *
 * The property under test is every secret-dependent step of signing: the
 * Montgomery extra reduction in sc_mont_mul, the carry fold in sc_add, and
 * the low-s normalisation.  Written with a branch, each leaks the long-term
 * key and — worse — the per-signature nonce.  RFC 6979 makes signing
 * deterministic, so with a fixed message the only input that moves is the
 * key and the count is reproducible to the instruction. */
int main(int argc, char **argv) {
    uint8_t sk[32], pk[33], sig[AMA_SECP256K1_ECDSA_RAW_SIG_LEN], msg[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* Spread the class byte across the key — see the ghash driver.  A
     * repeated-byte scalar is a poor sample of the private-key space, and
     * this check's whole power comes from two classes landing on opposite
     * sides of a secret-dependent predicate. */
    for (unsigned i = 0; i < sizeof sk; i++)
        sk[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    memset(msg, 0x11, sizeof msg);
    if (ama_secp256k1_pubkey_from_privkey(sk, pk) != AMA_SUCCESS) return 1;

    static volatile uint8_t sink;
    for (int i = 0; i < 8; i++) {
        memset(sig, 0, sizeof sig);
        /* The FIXED-WIDTH entry point, not the DER one.
         *
         * DER omits the leading zero octets of r and s, so a DER signature
         * is 8 to 71 octets and its length is a function of the key.  (Not
         * 72: low-s normalisation caps s at (n-1)/2, so its INTEGER never
         * needs a leading 0x00 pad; tests/c/test_secp256k1.c measures 69, 70
         * or 71 and never 72 over 20,000 signatures.)  The
         * length is public, but it is key-correlated and it lands inside a
         * count taken over the whole call, which is why this target had to
         * sit at a threshold of 64 while the other thirteen sat at 0 — a
         * tolerance of 8 instructions per signature with room for a real
         * leak underneath.  ama_secp256k1_ecdsa_sign_raw runs identical
         * arithmetic and emits a constant 64 octets, so the encoder is
         * outside the measurement and the threshold is 0.
         *
         * Equivalence is not assumed: tests/c/test_secp256k1.c decodes the
         * DER signature back to (r, s) and compares it against r||s over 512
         * keys, and asserts it saw at least one short DER signature so the
         * comparison cannot pass over full-length cases alone. */
        if (ama_secp256k1_ecdsa_sign_raw(sig, msg, sk) != AMA_SUCCESS) return 1;
        for (size_t j = 0; j < sizeof sig; j++) sink = (uint8_t)(sink ^ sig[j]);
    }
    return 0;
}
"""

_CONSTTIME_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_consttime_memcmp over a 4 KiB buffer. The class byte selects where the
 * first differing byte sits; class 'A' makes the buffers equal.
 *
 * The harness deliberately has NO class-dependent branch of its own: the
 * mutation is always performed, with an XOR mask of 0 for the equal class.
 * Written the obvious way — `if (cls > 0) { ...mutate... }` — the harness
 * contributes ~11 instructions of its own and the measurement stops being a
 * statement about the library. A driver for a constant-time check has to be
 * constant-time itself. */
int main(int argc, char **argv) {
    enum { N = 4096 };
    static uint8_t a[N], b[N];
    unsigned cls = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    size_t pos = (size_t)((cls * 37u) % N);
    uint8_t mask = (uint8_t)((cls == 0x41u) ? 0x00u : 0xffu);

    memset(a, 0x5a, sizeof a);
    memset(b, 0x5a, sizeof b);
    b[pos] = (uint8_t)(b[pos] ^ mask);

    static volatile int sink;
    for (int i = 0; i < 2000; i++)
        sink = sink ^ ama_consttime_memcmp(a, b, sizeof a);
    return 0;
}
"""

_CONSTTIME_LOOKUP_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_consttime_lookup over a 256-entry x 32-byte table.  The class byte
 * selects the secret index; the property under test is that the retired
 * instruction count does not depend on which entry the index names.  The
 * index derivation is arithmetic on the class byte, so the harness itself
 * has no class-dependent branch or class-dependent address (same rule as
 * the memcmp driver above). */
int main(int argc, char **argv) {
    enum { ENTRIES = 256, WIDTH = 32 };
    static uint8_t table[ENTRIES * WIDTH];
    static uint8_t out[WIDTH];
    unsigned cls = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    size_t idx = (size_t)((cls * 37u) % ENTRIES);

    for (unsigned i = 0; i < sizeof table; i++)
        table[i] = (uint8_t)(i * 251u);

    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        ama_consttime_lookup(table, ENTRIES, WIDTH, idx, out);
        sink = (uint8_t)(sink ^ out[0]);
    }
    return 0;
}
"""

_CONSTTIME_SWAP_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_consttime_swap over 4 KiB buffers.  The class byte's low bit is the
 * condition — 'A' (0x41), 'm', 'q', '!' and '5' drive condition 1, 'Z',
 * '0' and '~' drive condition 0 — derived arithmetically so the harness
 * contributes no class-dependent branch of its own.  The property under
 * test: both condition values retire identical instructions. */
int main(int argc, char **argv) {
    enum { N = 4096 };
    static uint8_t a[N], b[N];
    unsigned cls = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    int cond = (int)(cls & 1u);

    memset(a, 0x5a, sizeof a);
    memset(b, 0xa5, sizeof b);

    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        ama_consttime_swap(cond, a, b, sizeof a);
        sink = (uint8_t)(sink ^ a[0]);
    }
    return 0;
}
"""

_CONSTTIME_COPY_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_consttime_copy over 4 KiB buffers, condition derived exactly as in
 * the swap driver.  The property under test: copying and not-copying
 * retire identical instructions. */
int main(int argc, char **argv) {
    enum { N = 4096 };
    static uint8_t dst[N], src[N];
    unsigned cls = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    int cond = (int)(cls & 1u);

    memset(dst, 0x5a, sizeof dst);
    memset(src, 0xa5, sizeof src);

    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        ama_consttime_copy(cond, dst, src, sizeof dst);
        sink = (uint8_t)(sink ^ dst[0]);
    }
    return 0;
}
"""

_SECURE_MEMZERO_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_secure_memzero over a 4 KiB buffer whose CONTENT is the class byte.
 * The scrub must not read what it destroys: a content-dependent scrub
 * would make zeroization itself a timing channel over the secret being
 * erased.  The class byte reaches the buffer only as a memset fill value —
 * an operand, never a control input — so the harness retires the same
 * instructions for every class by construction. */
int main(int argc, char **argv) {
    enum { N = 4096 };
    static uint8_t buf[N];
    unsigned cls = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        memset(buf, (int)cls, sizeof buf);
        ama_secure_memzero(buf, sizeof buf);
        sink = (uint8_t)(sink ^ buf[0]);
    }
    return 0;
}
"""

_AEAD_VERIFY_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* AMA_TESTING_MODE hook — force the scalar AES-GCM path so this measures
 * the same code on every host (see the ghash driver's rationale). */
void ama_test_force_aes_gcm_scalar(void);

/* ChaCha20-Poly1305 and AES-256-GCM decrypt at ct_len == 0: the
 * accept/reject pair.  The class byte's LOW BIT selects the tag —
 * bit 0 = valid tag (accept, AMA_SUCCESS), bit 1 = flipped tag
 * (reject, AMA_ERROR_VERIFY_FAILED) — so the standard eight key
 * classes sample both outcomes and every cross-class delta that
 * matters is an accept-vs-reject pair.
 *
 * The property under test is the one the dudect tag-verify lanes time
 * statistically: at ct_len == 0 the Poly1305/GHASH recompute, the
 * constant-time tag compare, the shared scrub, the masked zero-length
 * decrypt, AND the masked return-code selection are a single
 * instruction sequence for both outcomes.  gcc 13 on aarch64 compiled
 * the previous ternary return in ama_chacha20poly1305.c into a branch
 * whose reject arm was one instruction longer; amplified over the
 * iteration count below, that regression is a ~ITERS-instruction
 * cross-class delta, two orders of magnitude above the threshold.
 *
 * The driver itself must be class-symmetric, in what it executes and
 * in WHERE its data is: one tag buffer serves both verdicts, its first
 * byte XORed with the class bit, and the per-call return codes are
 * folded into an accumulator (compared against the class's expected
 * code, itself derived by mask arithmetic) so verifying correctness
 * adds no class-dependent branch inside the measured loops.  Until
 * 2026-12-06 there were two tag buffers and a pointer chosen between
 * them by mask: no branch, and still two addresses (_STACK_OFFSETS).
 *
 * 500 iterations: a one-instruction-per-call regression amplifies to a
 * 500-instruction cross-class delta, far above the measured same-class
 * floor, while keeping the check (ten runs at each of four starts of the
 * stack) inside the ARM job's budget under valgrind.  The amplification is
 * no longer what carries the sensitivity —
 * this target's limit is 0, so a single retired instruction of cross-class
 * difference fails it — but it still separates a real per-call divergence
 * from anything that could enter the count once, outside the loops. */
enum { ITERS = 500 };

int main(int argc, char **argv) {
    uint8_t key[32], nonce[12], aad[32], tag[16];
    unsigned cls = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    unsigned bit = cls & 1u;
    /* AMA_SUCCESS == 0, so expected = VERIFY_FAILED iff bit is set. */
    unsigned expected = (unsigned)AMA_ERROR_VERIFY_FAILED & (0u - bit);
    unsigned acc = 0;

    for (unsigned i = 0; i < sizeof key; i++)
        key[i] = (uint8_t)(0x5Eu * 31u + i * 167u + i * i * 13u);
    memset(nonce, 0x24, sizeof nonce);
    memset(aad, 0x7Bu, sizeof aad);

    ama_test_force_aes_gcm_scalar();

    /* --- ChaCha20-Poly1305 --- */
    if (ama_chacha20poly1305_encrypt(key, nonce, NULL, 0,
                                     aad, sizeof aad, NULL, tag) != AMA_SUCCESS)
        return 1;
    tag[0] = (uint8_t)(tag[0] ^ bit);
    for (int i = 0; i < ITERS; i++) {
        ama_error_t rc = ama_chacha20poly1305_decrypt(
            key, nonce, NULL, 0, aad, sizeof aad, tag, NULL);
        acc |= (unsigned)rc ^ expected;
    }

    /* --- AES-256-GCM (scalar path forced above) --- */
    if (ama_aes256_gcm_encrypt(key, nonce, NULL, 0,
                               aad, sizeof aad, NULL, tag) != AMA_SUCCESS)
        return 1;
    tag[0] = (uint8_t)(tag[0] ^ bit);
    for (int i = 0; i < ITERS; i++) {
        ama_error_t rc = ama_aes256_gcm_decrypt(
            key, nonce, NULL, 0, aad, sizeof aad, tag, NULL);
        acc |= (unsigned)rc ^ expected;
    }

    /* One check, after all measured loops: a wrong return code on any
     * iteration makes the run non-zero, so a driver that measured the
     * wrong thing cannot be reported as a pass. */
    return acc != 0;
}
"""

_ASCON_HASH_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* Ascon-Hash256 (NIST SP 800-232) over a fixed 64-byte input, with the class
 * byte spread across that input.
 *
 * Why this target exists.  The wall-clock lane in
 * tools/constant_time/dudect_crypto.c reported |t| = 19.0 for Ascon-Hash256
 * in 5 of 5 rounds, consistently signed, on a CI runner — while the SAME
 * binary is a null on other hardware (t = +2.16 / -1.57 / -1.18 at 50,000 /
 * 200,000 / 800,000 iterations: no sqrt(n) growth, sign flipping).  That
 * lane's construction is already symmetric — both inputs built before the
 * loop, branchless pointer select, nothing class-dependent before the timer
 * — so the disagreement is between two machines, not two harnesses.
 *
 * Retired instruction counts settle which half of that is AMA's.  They are
 * deterministic and immune to the microarchitecture, so if the count is
 * input-independent then the implementation is data-independent and the
 * wall-clock difference belongs to the CPU (the data-operand-dependent
 * execution that Intel's DOITM and ARM's PSTATE.DIT exist to control) rather
 * than to src/c/ama_ascon.c.  That is the same method that settled
 * ama_consttime_memcmp: delta 0 across all eight classes, noise floor 0.
 *
 * Which specific inputs the classes carry does not matter for THIS question:
 * any two distinct inputs expose a data-dependent path in the instruction
 * stream.  The dudect lane deliberately uses the 0x00 / 0xFF extremes because
 * maximal Hamming contrast is where an operand-dependent HARDWARE effect is
 * most visible, which is a different question and not one callgrind can
 * answer.
 *
 * No class-dependent branch in the driver itself — see the consttime driver:
 * a driver for a constant-time check has to be constant-time too. */
int main(int argc, char **argv) {
    enum { N = 64 };
    static uint8_t input[N];
    uint8_t digest[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* Spread the class byte, as the ecdsa driver does: a repeated-byte input
     * is a poor sample, and the check's power comes from classes landing on
     * different sides of any input-dependent predicate. */
    for (unsigned i = 0; i < (unsigned)N; i++)
        input[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);

    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        if (ama_ascon_hash256(input, sizeof input, digest) != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ digest[0]);
    }
    return 0;
}
"""

_ASCON_ENCRYPT_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* Ascon-AEAD128 encryption (NIST SP 800-232 Algorithm 3) over a fixed 64-byte
 * plaintext, with the class byte spread across the KEY.  The key is the secret
 * here, so it is the key that has to be varied — the Ascon-Hash256 target above
 * varies the message because for a hash the message is the input under test.
 *
 * Why this target exists.  The wall-clock lane
 * `Ascon-AEAD128 encrypt (key-independent)` in tests/c/test_dudect.c crossed
 * the threshold on shared runners with a per-class difference of about
 * +0.6 ns — under a quarter of the effect-size floor — and, across two runs of
 * the SAME binary at the SAME measurement count, it was consistently signed in
 * one (3/3, +0.596 ns) and direction-inconsistent in the other (2+/1-,
 * +0.607 ns).  A quantity whose SIGN is not reproducible between two machines
 * executing identical instructions is not a property of the code.
 *
 * That is exactly the range dudect's verdict rule declines to adjudicate, on
 * the stated grounds that the deterministic instruction-count gates own it.
 * For Ascon-AEAD128 ENCRYPT that was not true: `ascon-hash` covers
 * Ascon-Hash256 and `aead-verify` covers the AEAD accept/reject pair, and
 * neither covers this call.  The sub-floor exemption was making a claim about
 * coverage that did not exist, so the coverage is added rather than the claim
 * softened.
 *
 * Retired instruction counts settle it deterministically: if the count does not
 * depend on the key then the implementation is key-independent, and a residual
 * wall-clock difference belongs to the CPU's data-operand-dependent execution
 * (what Intel's DOITM and ARM's PSTATE.DIT exist to control) rather than to
 * src/c/ama_ascon.c.  Same method, same standard as ghash / ecdsa /
 * ed25519-sign / aead-verify: cross-class delta 0, noise floor 0.
 *
 * No class-dependent branch in the driver itself — a driver for a
 * constant-time check has to be constant-time too. */
int main(int argc, char **argv) {
    uint8_t key[AMA_ASCON_AEAD128_KEY_LEN];
    uint8_t nonce[AMA_ASCON_AEAD128_NONCE_LEN];
    uint8_t pt[64], ct[64], tag[AMA_ASCON_AEAD128_TAG_LEN];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* Spread the class byte across the key, as the ecdsa and ascon-hash
     * drivers do: a repeated-byte key is a poor sample, and the check's power
     * comes from classes landing on different sides of any key-dependent
     * predicate. */
    for (unsigned i = 0; i < (unsigned)sizeof key; i++)
        key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);

    /* Nonce and plaintext are FIXED across classes: the question is whether
     * the KEY changes the instruction stream, so everything else must be held
     * constant or a delta would not localise to the key. */
    memset(nonce, 0x5A, sizeof nonce);
    memset(pt, 0xA5, sizeof pt);

    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        if (ama_ascon_aead128_encrypt(key, nonce, pt, sizeof pt,
                                      NULL, 0, ct, tag) != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ ct[0] ^ tag[0]);
    }
    return 0;
}
"""

_AGENT_BINDING_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_agent_binding_check on an ACCEPTING and a REJECTING binding.
 *
 * Unlike every other target here the two classes are not two secrets, they are
 * two VERDICTS: class 'A' checks an authorization that verifies, every other
 * class checks one whose first authorization byte has been flipped.  A verdict
 * oracle is the leak that matters for this call — if rejecting costs fewer
 * instructions than accepting, an attacker learns whether a forged
 * authorization was close, which is the same defect the AEAD accept/reject
 * target (`aead-verify`) exists to pin for the ciphers.
 *
 * Why this target exists.  The wall-clock lane `agent binding check
 * (verdict-independent)` in tests/c/test_dudect.c crossed the threshold on a
 * shared runner in 3 of 3 rounds at |t| = 41.72 with a per-class difference of
 * -1.141 ns — under the effect-size floor, in the range where a wall-clock
 * t-test on shared hardware cannot separate a source-level leak from the CPU's
 * data-operand-dependent execution.  dudect declines to adjudicate there on
 * the grounds that the deterministic instruction-count gates own the range;
 * for this call nothing did, so the exemption rested on coverage that did not
 * exist.  This is that coverage.
 *
 * Both classes must reach the same code path length for the count to be
 * comparable, so the driver checks the return value only against a sink and
 * never branches on it — a driver for a constant-time check has to be
 * constant-time too.  And both must reach the same ADDRESSES for the miss
 * counts to be comparable, so there is one binding, spoiled in place for the
 * rejecting classes (until 2026-12-06 there were two and a pointer chosen
 * between them; _STACK_OFFSETS). */
int main(int argc, char **argv) {
    ama_agent_binding_t binding;
    uint8_t instance_id[AMA_AGENT_INSTANCE_ID_BYTES];
    uint8_t profile[AMA_ETHICAL_PROFILE_BYTES];
    uint8_t authority_key[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* Fixed across classes: the question is whether the VERDICT changes the
     * instruction stream, so the binding's contents must be held constant. */
    for (unsigned i = 0; i < (unsigned)sizeof instance_id; i++)
        instance_id[i] = (uint8_t)(0x5Au + i * 167u);
    for (unsigned i = 0; i < (unsigned)sizeof profile; i++)
        profile[i] = (uint8_t)(0xA5u + i * 13u);
    for (unsigned i = 0; i < (unsigned)sizeof authority_key; i++)
        authority_key[i] = (uint8_t)(0x11u + i * 31u);

    if (ama_agent_binding_init(&binding, AMA_AGENT_LIFETIME_PERSISTENT,
                               (uint8_t)(AMA_AGENT_CAP_DATA_SIGN |
                                         AMA_AGENT_CAP_PERSISTENCE |
                                         AMA_AGENT_CAP_SELF_REPLICATE),
                               instance_id, profile) != AMA_SUCCESS) return 1;
    if (ama_agent_binding_authorize(&binding, authority_key,
                                    sizeof authority_key) != AMA_SUCCESS) return 1;

    /* Class 'A' is the accepting binding; every other class is the rejecting
     * one: the same object, its first authorization byte XORed with 1.  The
     * flip is arithmetic on the class byte, done ONCE, outside the measured
     * loop, so the driver contributes no per-class instructions of its own
     * and no per-class address. */
    unsigned differs = fill ^ 0x41u;
    unsigned flip = (differs | (0u - differs)) >> 31;
    binding.authorization[0] = (uint8_t)(binding.authorization[0] ^ flip);

    static volatile unsigned sink;
    for (int i = 0; i < 2000; i++) {
        ama_error_t rc = ama_agent_binding_check(&binding, authority_key,
                                                 sizeof authority_key);
        sink = sink ^ (unsigned)rc;
    }
    return 0;
}
"""

_ARGON2ID_VERIFY_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ama_argon2id_legacy_verify on a MATCHING and a MISMATCHING stored tag.
 *
 * Like `agent-binding`, the two classes are two VERDICTS rather than two
 * secrets: class 'A' verifies the tag the legacy derivation produces, every
 * other class verifies the same tag with its first byte flipped.  Accepting
 * and rejecting must retire the same instructions; a delta is a verdict
 * oracle on a password-hash check.
 *
 * Why this target exists.  The wall-clock lane `Argon2id legacy verify` in
 * tests/c/test_dudect.c failed main at 9bbb9f7 (|t| 14.86, 3 of 3 rounds,
 * reject slower in every round), and the call it times then ended in
 * `return (diff == 0) ? AMA_SUCCESS : AMA_ERROR_VERIFY_FAILED;`, which gcc 13
 * compiled to a conditional branch on the verdict: rejecting retired two more
 * instructions per call than accepting.  No deterministic instrument covered
 * the call, so the only witness was a timing lane on shared hardware.
 *
 * Minimal Argon2 cost (t = 1, m = 8 KiB, p = 1), as the wall-clock lane uses:
 * the property is the compare-and-return after the derivation, which the cost
 * parameters do not change.  The whole driver retires about 1.4 million
 * instructions (the setup derivation and four verifies), and four calls
 * amplify a one-instruction divergence to four.  The return value goes to a
 * sink and is never branched on.
 *
 * ONE TAG BUFFER, AND THAT IS LOAD-BEARING.  Until 2026-12-06 the accepting
 * class was handed `tag_good` and the others `tag_bad`, two adjacent 32-byte
 * arrays.  Each derivation walks 8 KiB and evicts them, so every verify
 * misses on the tag again, and how many lines a tag spans depends on where
 * the stack starts: the two classes then differed by 24 D1 misses at two of
 * the four alignments a frame can take in a cache line and by none at the
 * other two, with the instruction and data-reference counts identical.  CI
 * took the measurement at whichever alignment the runner's environment
 * gave it (_STACK_OFFSETS).  The classes now share one address. */
int main(int argc, char **argv) {
    static const uint8_t password[16] = "dudect-arg2pass";
    static const uint8_t salt[16] = "dudect-arg2salt!";
    uint8_t tag[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    unsigned differs = fill ^ 0x41u;
    unsigned flip = (differs | (0u - differs)) >> 31;

    if (ama_argon2id_legacy(password, sizeof password, salt, sizeof salt,
                            1, 8, 1, tag, sizeof tag) != AMA_SUCCESS)
        return 1;
    /* Arithmetic on the class byte, ONCE, outside the measured loop. */
    tag[0] = (uint8_t)(tag[0] ^ flip);

    static volatile unsigned sink;
    for (int i = 0; i < 4; i++) {
        ama_error_t rc = ama_argon2id_legacy_verify(password, sizeof password,
                                                    salt, sizeof salt, 1, 8, 1,
                                                    tag, sizeof tag);
        sink = sink ^ (unsigned)rc;
    }
    return 0;
}
"""

_KYBER_DECAPS_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* ML-KEM-1024 decapsulation, with the class deciding the FO VERDICT.
 *
 * Class 'A' decapsulates a ciphertext whose re-encryption matches; every other
 * class decapsulates one whose first byte has been flipped, taking the FIPS 203
 * Sec 6.3 implicit-rejection path.  Like `aead-verify` and `agent-binding`, the
 * two classes here are two OUTCOMES rather than two secrets: a decapsulator
 * that is measurably faster on rejection hands an attacker the plaintext-checking
 * oracle the Fujisaki-Okamoto transform exists to deny, which is the whole
 * IND-CCA2 argument for the scheme.
 *
 * Why this target exists.  The wall-clock lane `Kyber-1024 decaps (CT reject)`
 * in tests/c/test_dudect.c crossed the threshold on a shared runner in 3 of 3
 * rounds at |t| = 11.81 with a per-class difference of +5.630 ns — ABOVE the
 * 2 ns effect-size floor, so the verdict rule correctly refused to excuse it and
 * failed the build.  A difference in that range is exactly what a mispredicted
 * branch (7-10 ns) looks like, so it could not be waved away as measurement
 * noise; it needed a deterministic answer.
 *
 * The deterministic answer, measured over 60 decapsulations per class on the
 * Release (-O3) library the wheel ships: retired instructions, data
 * references, D1 misses and LLd misses are all four byte-identical between
 * the valid and the rejected ciphertext, under gcc 13 and clang 18 alike.
 * Instructions rule out a branch or any skipped computation; the
 * data-reference and miss figures rule out a secret-dependent memory access,
 * which an instruction count alone cannot see.  (The absolute figures for the
 * measuring commit are in CHANGELOG.md; the zero deltas are the invariant.
 * An earlier revision of this comment quoted counts taken on an unoptimized
 * build and argued the 5.630 ns was "one part in 90,000" of a decapsulation —
 * withdrawn: a mispredicted branch costs a fixed 5-20 ns whatever surrounds
 * it, so the ratio excludes nothing.  The identity above is the argument.)
 * The residual wall-clock difference needs no exotic explanation and an
 * earlier revision's appeal to data-operand-dependent latency (Intel DOITM,
 * ARM PSTATE.DIT) is withdrawn.  The lane that produced it selected its
 * ciphertext with `class_idx ? ct_bad : ct`, a branch perfectly correlated
 * with the class sitting between the class draw and the opening timer.  Run
 * as a null experiment — byte-identical ciphertexts in both classes, true
 * effect exactly zero, 200,000 measurements, 5 runs — that construction is
 * over threshold in 3 of 5 runs at worst |t| = 6.99, every excursion one
 * sign; the masked-merge staging the lane now uses is 0 of 5.  The excursion
 * was the instrument's, not the primitive's.
 *
 * THE STAGING BELOW IS LOAD-BEARING.  Handing the timed call `ct` for one class
 * and `ct_bad` for the other confounds the class with the ciphertext's ADDRESS:
 * measured that way at -O3 this same driver reports a reproducible ~175-miss
 * D1 delta with the instruction count unchanged — a "finding" that belongs
 * entirely to the driver.  Copying the selected ciphertext into one aligned
 * buffer first collapses it to zero.  This is the same defect
 * tools/check_dudect_class_staging.py enforces against in the wall-clock
 * harnesses; a driver for a constant-time check has to be constant-time
 * too — and since the miss metrics landed, an unstaged driver can FAIL this
 * gate rather than merely misleading its reader.
 *
 * (Corrected 2026-12-06.  That sentence said such a driver "FAILS this
 * gate".  It fails where the two buffers split a cache line differently and
 * passes where they do not, and the gate measured one alignment of the
 * stack: three other drivers stayed unstaged and passed.  It measures four
 * now (_STACK_OFFSETS).  This driver also read its staged copy FROM one of
 * two static arrays, chosen by class; the copy is now made from the one
 * ciphertext and spoiled in place by a mask.) */
int main(int argc, char **argv) {
    static uint8_t pk[AMA_KYBER_1024_PUBLIC_KEY_BYTES];
    static uint8_t sk[AMA_KYBER_1024_SECRET_KEY_BYTES];
    static uint8_t ct[AMA_KYBER_1024_CIPHERTEXT_BYTES];
    static _Alignas(64) uint8_t stage[AMA_KYBER_1024_CIPHERTEXT_BYTES];
    uint8_t ss[AMA_KYBER_1024_SHARED_SECRET_BYTES];
    uint8_t d[32], z[32];
    size_t ct_len = sizeof ct;
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* A seeded keypair, so the secret key is identical across every class and a
     * delta can only be the verdict. */
    for (unsigned i = 0; i < 32; i++) {
        d[i] = (uint8_t)(0x11u + i);
        z[i] = (uint8_t)(0x77u + i);
    }
    if (ama_kyber_keypair_from_seed(d, z, pk, sk) != AMA_SUCCESS) return 1;
    if (ama_kyber_encapsulate(pk, sizeof pk, ct, &ct_len, ss, sizeof ss) != AMA_SUCCESS) return 1;

    /* One staged ciphertext for both verdicts: its first byte is XORed with
     * 0xFF for the rejecting classes and with 0 for the accepting one,
     * ONCE, outside the measured loop. */
    unsigned differs = fill ^ 0x41u;
    unsigned spoil = 0xFFu & (0u - ((differs | (0u - differs)) >> 31));
    memcpy(stage, ct, sizeof stage);
    stage[0] = (uint8_t)(stage[0] ^ spoil);

    static volatile unsigned sink;
    for (int i = 0; i < 60; i++) {
        /* Implicit rejection returns AMA_SUCCESS for BOTH classes by design —
         * an rc divergence would itself be the oracle — so this check is a
         * genuine error path, not a class-dependent branch. */
        if (ama_kyber_decapsulate(stage, ct_len, sk, sizeof sk, ss, sizeof ss)
                != AMA_SUCCESS) return 1;
        sink = sink ^ (unsigned)ss[0];
    }
    return 0;
}
"""

_SHA3_256_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* SHA3-256 (FIPS 202) over one full 136-byte rate block, class byte spread
 * across the input.
 *
 * Why this target exists.  The wall-clock lane in
 * tools/constant_time/dudect_crypto.c reported |t| = 12.05 for SHA3-256 in 3
 * of 5 rounds, consistently signed, on a CI runner — while the same commit's
 * previous run on the same runner class was a null (+2.42, and the harness
 * only escalates past round 1 when something trips).  Two commits apart, with
 * no C change between them: 09b2e51 changed Python and documentation only.
 *
 * The lane's own construction is not the suspect.  It builds both inputs
 * before the loop and selects between them with a branchless pointer select
 * outside the timer — the very defect it used to have, documented in that
 * file, and fixed.  So the disagreement is again between two machines rather
 * than between two harnesses, and the same instrument settles it.
 *
 * Retired instruction counts are deterministic and immune to the
 * microarchitecture.  Keccak-f[1600] has no lookup table and no
 * data-dependent branch (src/c/ama_sha3.c), so an input-independent count
 * means the implementation is data-independent and the wall-clock reading
 * belongs to the CPU's data-operand-dependent execution (what Intel's DOITM
 * and ARM's PSTATE.DIT exist to control).  A nonzero delta would mean the
 * opposite, and would make the dudect lane's finding AMA's.
 *
 * The dudect lane deliberately uses the 0x00 / 0xFF extremes because maximal
 * Hamming contrast is where an operand-dependent HARDWARE effect shows up.
 * That is a different question from this one and callgrind cannot answer it;
 * this driver spreads the class byte instead, which is the stronger probe for
 * an input-dependent instruction stream.
 *
 * No class-dependent branch in the driver itself — a driver for a
 * constant-time check has to be constant-time too. */
int main(int argc, char **argv) {
    enum { N = 136 };  /* one full SHA3-256 rate block, as the dudect lane uses */
    static uint8_t input[N];
    uint8_t digest[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    for (unsigned i = 0; i < (unsigned)N; i++)
        input[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);

    static volatile uint8_t sink;
    for (int i = 0; i < 2000; i++) {
        if (ama_sha3_256(input, sizeof input, digest) != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ digest[0]);
    }
    return 0;
}
"""

_ED25519_SIGN_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* Ed25519 signing with the SECRET KEY as the class variable.
 *
 * Why this target exists.  The wall-clock lane in
 * tools/constant_time/dudect_crypto.c reported t = -6.71 for Ed25519 sign in
 * 4 of 5 rounds, consistently signed, on the same CI run that flagged
 * SHA3-256 — and passed (-2.40) on the immediately preceding commit, which
 * differed by no C code at all.
 *
 * This is the lane that matters most of the three, because unlike a hash the
 * class variable here IS the long-term secret: a real input-dependence would
 * be a key-recovery surface, not a nuisance.  So it gets the deterministic
 * instrument rather than an argument from the wall clock.
 *
 * Ed25519 signing is deterministic (RFC 8032 §5.1.6 derives the nonce from
 * the key and message), so for a fixed message the retired-instruction count
 * is a pure function of the secret key.  Constant-time signing means that
 * function is constant.  The scalar multiplication is a fixed-window comb
 * over the base point and the SHA-512 core is branchless, so an
 * input-independent count is the expected result and a delta localises the
 * defect to src/c/ama_ed25519.c.
 *
 * The class byte becomes the 32-byte seed, mirroring the dudect lane's
 * all-zero vs all-0xFF seeds but spreading the byte so the classes land on
 * different sides of any secret-dependent predicate rather than only on the
 * two Hamming extremes.  The message is FIXED: varying it would make the
 * count vary for a legitimate reason (message length feeds the SHA-512 block
 * count) and mask the property under test. */
int main(int argc, char **argv) {
    uint8_t public_key[32];
    uint8_t secret_key[64];
    uint8_t signature[64];
    /* Fixed message — see above.  64 bytes, the width the dudect lane signs. */
    static const uint8_t message[64] = {
        0x41, 0x4d, 0x41, 0x20, 0x43, 0x72, 0x79, 0x70, 0x74, 0x6f, 0x67, 0x72,
        0x61, 0x70, 0x68, 0x79, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39,
        0x20, 0x69, 0x6e, 0x73, 0x74, 0x72, 0x75, 0x63, 0x74, 0x69, 0x6f, 0x6e,
        0x2d, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x20, 0x69, 0x6e, 0x76, 0x61, 0x72,
        0x69, 0x61, 0x6e, 0x63, 0x65, 0x20, 0x64, 0x72, 0x69, 0x76, 0x65, 0x72,
        0x2e, 0x00, 0x00, 0x00,
    };
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* The seed occupies secret_key[0..31]; ama_ed25519_keypair writes the
     * public key into [32..63].  See the contract in ama_cryptography.h. */
    for (unsigned i = 0; i < 32u; i++)
        secret_key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    if (ama_ed25519_keypair(public_key, secret_key) != AMA_SUCCESS) return 1;

    static volatile uint8_t sink;
    for (int i = 0; i < 200; i++) {
        if (ama_ed25519_sign(signature, message, sizeof message, secret_key) != AMA_SUCCESS)
            return 1;
        sink = (uint8_t)(sink ^ signature[0]);
    }
    return 0;
}
"""
_ED25519_SIGN_EXPANDED_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* Ed25519 signing through the EXPANDED form with the SECRET KEY as the class
 * variable.  Same message, same classes, same iteration count as the
 * ed25519-sign driver, so the two counts are directly comparable.
 *
 * Why this target exists.  The wall-clock lane in
 * tools/constant_time/dudect_crypto.c reported t = -6.71 for Ed25519 sign in
 * 4 of 5 rounds, consistently signed, on the same CI run that flagged
 * SHA3-256 — and passed (-2.40) on the immediately preceding commit, which
 * differed by no C code at all.
 *
 * This is the lane that matters most of the three, because unlike a hash the
 * class variable here IS the long-term secret: a real input-dependence would
 * be a key-recovery surface, not a nuisance.  So it gets the deterministic
 * instrument rather than an argument from the wall clock.
 *
 * Ed25519 signing is deterministic (RFC 8032 §5.1.6 derives the nonce from
 * the key and message), so for a fixed message the retired-instruction count
 * is a pure function of the secret key.  Constant-time signing means that
 * function is constant.  The scalar multiplication is a fixed-window comb
 * over the base point and the SHA-512 core is branchless, so an
 * input-independent count is the expected result and a delta localises the
 * defect to src/c/ama_ed25519.c.
 *
 * The class byte becomes the 32-byte seed, mirroring the dudect lane's
 * all-zero vs all-0xFF seeds but spreading the byte so the classes land on
 * different sides of any secret-dependent predicate rather than only on the
 * two Hamming extremes.  The message is FIXED: varying it would make the
 * count vary for a legitimate reason (message length feeds the SHA-512 block
 * count) and mask the property under test. */
int main(int argc, char **argv) {
    uint8_t public_key[32];
    uint8_t secret_key[64];
    uint8_t signature[64];
    uint8_t expanded[AMA_ED25519_EXPANDED_KEY_BYTES];
    /* Fixed message — see above.  64 bytes, the width the dudect lane signs. */
    static const uint8_t message[64] = {
        0x41, 0x4d, 0x41, 0x20, 0x43, 0x72, 0x79, 0x70, 0x74, 0x6f, 0x67, 0x72,
        0x61, 0x70, 0x68, 0x79, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39,
        0x20, 0x69, 0x6e, 0x73, 0x74, 0x72, 0x75, 0x63, 0x74, 0x69, 0x6f, 0x6e,
        0x2d, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x20, 0x69, 0x6e, 0x76, 0x61, 0x72,
        0x69, 0x61, 0x6e, 0x63, 0x65, 0x20, 0x64, 0x72, 0x69, 0x76, 0x65, 0x72,
        0x2e, 0x00, 0x00, 0x00,
    };
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* The seed occupies secret_key[0..31]; ama_ed25519_keypair writes the
     * public key into [32..63].  See the contract in ama_cryptography.h. */
    for (unsigned i = 0; i < 32u; i++)
        secret_key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    if (ama_ed25519_keypair(public_key, secret_key) != AMA_SUCCESS) return 1;
    /* The INVARIANT-51 derivation happens here, once; the loop below signs
     * with the expanded form and re-checks its tag on every call. */
    if (ama_ed25519_expand_secret_key(expanded, secret_key) != AMA_SUCCESS) return 1;

    static volatile uint8_t sink;
    for (int i = 0; i < 200; i++) {
        if (ama_ed25519_sign_expanded(signature, message, sizeof message, expanded) != AMA_SUCCESS)
            return 1;
        sink = (uint8_t)(sink ^ signature[0]);
    }
    return 0;
}
"""

_ED25519_SIGN_SSE2FOLD_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* Ed25519 signing with the SECRET KEY as the class variable.
 *
 * Why this target exists.  The wall-clock lane in
 * tools/constant_time/dudect_crypto.c reported t = -6.71 for Ed25519 sign in
 * 4 of 5 rounds, consistently signed, on the same CI run that flagged
 * SHA3-256 — and passed (-2.40) on the immediately preceding commit, which
 * differed by no C code at all.
 *
 * This is the lane that matters most of the three, because unlike a hash the
 * class variable here IS the long-term secret: a real input-dependence would
 * be a key-recovery surface, not a nuisance.  So it gets the deterministic
 * instrument rather than an argument from the wall clock.
 *
 * Ed25519 signing is deterministic (RFC 8032 §5.1.6 derives the nonce from
 * the key and message), so for a fixed message the retired-instruction count
 * is a pure function of the secret key.  Constant-time signing means that
 * function is constant.  The scalar multiplication is a fixed-window comb
 * over the base point and the SHA-512 core is branchless, so an
 * input-independent count is the expected result and a delta localises the
 * defect to src/c/ama_ed25519.c.
 *
 * The class byte becomes the 32-byte seed, mirroring the dudect lane's
 * all-zero vs all-0xFF seeds but spreading the byte so the classes land on
 * different sides of any secret-dependent predicate rather than only on the
 * two Hamming extremes.  The message is FIXED: varying it would make the
 * count vary for a legitimate reason (message length feeds the SHA-512 block
 * count) and mask the property under test. */
int main(int argc, char **argv) {
    uint8_t public_key[32];
    uint8_t secret_key[64];
    uint8_t signature[64];
    /* Fixed message — see above.  64 bytes, the width the dudect lane signs. */
    static const uint8_t message[64] = {
        0x41, 0x4d, 0x41, 0x20, 0x43, 0x72, 0x79, 0x70, 0x74, 0x6f, 0x67, 0x72,
        0x61, 0x70, 0x68, 0x79, 0x20, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39,
        0x20, 0x69, 0x6e, 0x73, 0x74, 0x72, 0x75, 0x63, 0x74, 0x69, 0x6f, 0x6e,
        0x2d, 0x63, 0x6f, 0x75, 0x6e, 0x74, 0x20, 0x69, 0x6e, 0x76, 0x61, 0x72,
        0x69, 0x61, 0x6e, 0x63, 0x65, 0x20, 0x64, 0x72, 0x69, 0x76, 0x65, 0x72,
        0x2e, 0x00, 0x00, 0x00,
    };
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* SSE2 fold forced before any Ed25519 work (measurement knob, see the
     * header): this target exists to measure the fold AVX2 hosts skip. */
    ama_ed25519_set_avx2_fold_override(0);

    /* The seed occupies secret_key[0..31]; ama_ed25519_keypair writes the
     * public key into [32..63].  See the contract in ama_cryptography.h. */
    for (unsigned i = 0; i < 32u; i++)
        secret_key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    if (ama_ed25519_keypair(public_key, secret_key) != AMA_SUCCESS) return 1;

    static volatile uint8_t sink;
    for (int i = 0; i < 200; i++) {
        if (ama_ed25519_sign(signature, message, sizeof message, secret_key) != AMA_SUCCESS)
            return 1;
        sink = (uint8_t)(sink ^ signature[0]);
    }
    return 0;
}
"""

_NISTP_ECDSA_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* NIST P-256 ECDSA signing, fixed digest, key varied by class.
 *
 * The `ecdsa` target above measures the secp256k1 scalar arithmetic.  The
 * NIST P-curves are a SEPARATE implementation — src/c/ama_nistp.c has its own
 * limb layout, its own Montgomery multiply and its own group law — and nothing
 * measured it.  That gap was not theoretical: with the library built at -O3
 * (which CI did not do until the same change that added this target), clang 18
 * made `nistp_mont_mul` key-dependent by 1,251 retired instructions over four
 * signatures, by branching on the Montgomery extra-reduction predicate that
 * `nistp_mask64` exists to keep branch-free.  P-256, P-384 and P-521 share
 * that arithmetic, so one target covers the family's scalar core.
 *
 * P-256 rather than P-521: it is the widely deployed one, it is the fastest to
 * measure, and the limb code under test is shared.  RFC 6979 makes signing
 * deterministic, so with a fixed digest the only moving input is the key.
 *
 * `ama_nistp_ecdsa_sign_raw`, NOT `ama_nistp_ecdsa_sign`.  The two run
 * identical arithmetic and differ only in how they encode the result, and
 * DER is length-variable on the leading-zero bytes of r and s — public
 * values, but the encoder's cost tracks them, so the DER form put a
 * key-dependent term into the count that the gate then had to tolerate:
 * measured 32 retired instructions over four signatures under gcc 13 -O3
 * and 16 under clang 18.  Tolerating it meant a limit no tighter than the
 * benign term, and with only four signatures of amplification that limit
 * admitted tens of instructions per signature of REAL divergence.  The raw
 * form writes a fixed 64 octets, so the encoding contributes nothing and the
 * limit for this target is 0. */
int main(int argc, char **argv) {
    uint8_t sk[32], pk[65], sig[64], digest[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* Spread the class byte across the key — see the ghash driver. */
    for (unsigned i = 0; i < sizeof sk; i++)
        sk[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    memset(digest, 0x11, sizeof digest);
    if (ama_nistp_pubkey_from_privkey(AMA_NIST_CURVE_P256, sk, pk) != AMA_SUCCESS) return 1;

    static volatile uint8_t sink;
    for (int i = 0; i < 4; i++) {
        memset(sig, 0, sizeof sig);
        if (ama_nistp_ecdsa_sign_raw(AMA_NIST_CURVE_P256, digest, sizeof digest,
                                     sk, sig) != AMA_SUCCESS) return 1;
        /* Fixed count over a fixed-width signature: the consumption is
         * identical for every class. */
        for (size_t j = 0; j < sizeof sig; j++) sink = (uint8_t)(sink ^ sig[j]);
    }
    return 0;
}
"""

_X25519_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* X25519, secret scalar varied by class against a FIXED peer point.
 *
 * The Montgomery ladder's conditional swap is the canonical place a
 * branch-free select gets compiled back into a branch, and the predicate is a
 * bit of the secret scalar — one bit per ladder step, 255 steps, which is the
 * whole key.  The dudect lane for this primitive is a wall-clock test on a
 * shared runner; this is its deterministic counterpart, the same pairing
 * `ecdsa` has with `secp256k1 ECDSA sign`.
 *
 * The peer point is fixed so the only moving input is the secret.  The scalar
 * is clamped by the implementation, so every class still yields a distinct
 * valid scalar.  Both the fe64 and fe51 field paths reach this entry point;
 * which one runs is a build-time choice reported by ama_x25519_field_path(),
 * and the wiring line in this tool's report records the dispatch state the
 * counts were taken under. */
int main(int argc, char **argv) {
    uint8_t sk[32], peer[32], out[32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    for (unsigned i = 0; i < sizeof sk; i++)
        sk[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    /* A fixed, valid peer public key. */
    for (unsigned i = 0; i < sizeof peer; i++)
        peer[i] = (uint8_t)(0x09u + i);

    static volatile uint8_t sink;
    for (int i = 0; i < 8; i++) {
        /* A non-SUCCESS return would be a contributory-behaviour rejection,
         * i.e. a different amount of work — the exit status keeps that from
         * being measured as if it were a completed exchange. */
        if (ama_x25519_key_exchange(sk, peer, out) != AMA_SUCCESS) return 1;
        for (int j = 0; j < 32; j++) sink = (uint8_t)(sink ^ out[j]);
    }
    return 0;
}
"""


_X25519_BATCH_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* Batched X25519, four secret scalars varied by class against FIXED peer
 * points.
 *
 * `ama_x25519_scalarmult_batch` is a separate public entry point from
 * `ama_x25519_key_exchange`, with its own code above the ladder: a
 * four-lane chunker, an AVX2 4-way kernel behind
 * AMA_DISPATCH_USE_X25519_AVX2, a scalar tail, and an aggregated
 * low-order rejection that zeroes EVERY output if ANY lane rejects.  None
 * of that is reached by the `x25519` target, which measures the
 * single-shot path.
 *
 * Its dudect lane (`X25519 scalarmult batch x4`) is info-only, and until
 * this target existed it was one of two info-only lanes with no blocking
 * deterministic counterpart at all — the pairing every other info-only
 * lane in that file cites as the reason it may be informational.  The
 * scalars ARE the secret here (255 conditional swaps each, one per bit),
 * so the property is exactly the one the `x25519` target states, over
 * different code.
 *
 * count = 4: the smallest batch that takes the full-chunk path rather than
 * the scalar fallback the header documents for N of 1, 2 and 3.  The four
 * scalars are distinct within a class so no lane can be a copy of another,
 * and the peer points are fixed so the only moving input is secret. */
int main(int argc, char **argv) {
    uint8_t sk[4][32], peer[4][32], out[4][32];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    for (unsigned lane = 0; lane < 4; lane++) {
        for (unsigned i = 0; i < 32; i++) {
            sk[lane][i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u + lane * 97u);
            /* Fixed, valid peer public keys — distinct per lane, class-independent. */
            peer[lane][i] = (uint8_t)(0x09u + i + lane * 5u);
        }
    }

    static volatile uint8_t sink;
    for (int r = 0; r < 8; r++) {
        /* A non-SUCCESS return is a low-order rejection, i.e. a different
         * amount of work — the exit status keeps that from being measured
         * as though it were a completed batch. */
        if (ama_x25519_scalarmult_batch(out, (const uint8_t (*)[32])sk,
                                        (const uint8_t (*)[32])peer, 4) != AMA_SUCCESS)
            return 1;
        for (int lane = 0; lane < 4; lane++)
            for (int j = 0; j < 32; j++) sink = (uint8_t)(sink ^ out[lane][j]);
    }
    return 0;
}
"""


_SECP256K1_SCALARMULT_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* secp256k1 Montgomery ladder, secret scalar varied by class against a FIXED
 * point (the generator).
 *
 * This target exists because `secp256k1 scalar multiplication`
 * (tests/c/test_dudect.c) was an info-only wall-clock lane with no blocking
 * counterpart, while its own in-source comment claimed one: "fail-loud
 * variants of this lane are intentionally surfaced separately via
 * tests/c/test_consttime.c".  That file contains no secp256k1 scalar-
 * multiplication case, so the claim was false and the primitive's
 * constant-time property rested on a lane that cannot fail CI.
 *
 * `ecdsa` does not cover it.  That target signs through
 * `ama_secp256k1_ecdsa_sign_raw`, whose ladder input is the RFC 6979 nonce
 * derived from a FIXED digest and the class key — so the ladder runs, but the
 * scalar it runs on is a hash output, not a controlled bit pattern, and the
 * lane's whole subject (a conditional swap whose predicate is a scalar bit)
 * is measured only incidentally.  Here the two classes are chosen for their
 * Hamming weight, the same contrast the dudect lane uses: every ladder step
 * takes the opposite cswap branch between classes.
 *
 * The point is fixed so the only moving input is the scalar.  Both scalars are
 * valid — in [1, n-1] — so neither class short-circuits on a range rejection,
 * which would be a different amount of work rather than a timing signal. */
int main(int argc, char **argv) {
    /* secp256k1 generator G, big-endian. */
    static const uint8_t Gx[32] = {
        0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,0x55,0xA0,0x62,0x95,0xCE,0x87,0x0B,0x07,
        0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,0x59,0xF2,0x81,0x5B,0x16,0xF8,0x17,0x98
    };
    static const uint8_t Gy[32] = {
        0x48,0x3A,0xDA,0x77,0x26,0xA3,0xC4,0x65,0x5D,0xA4,0xFB,0xFC,0x0E,0x11,0x08,0xA8,
        0xFD,0x17,0xB4,0x48,0xA6,0x85,0x54,0x19,0x9C,0x47,0xD0,0x8F,0xFB,0x10,0xD4,0xB8
    };
    /* Low Hamming weight: k = 1. */
    static const uint8_t k_low[32] = {
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1
    };
    /* High Hamming weight, just under the curve order n. */
    static const uint8_t k_high[32] = {
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFE,
        0xBA,0xAE,0xDC,0xE6,0xAF,0x48,0xA0,0x3B,
        0xBF,0xD2,0x5E,0x8C,0xD0,0x36,0x41,0x40,
        0xFE,0xFE,0xFE,0xFE,0xFE,0xFE,0xFE,0xFE
    };
    unsigned cls = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;

    /* STAGE the scalar into one aligned buffer, and let the LIBRARY do the
     * selecting.
     *
     * `const uint8_t *k = (cls & 1u) ? k_high : k_low;` measured a real,
     * class-correlated delta: I refs and D refs were byte-identical across all
     * eight classes (16,020,312 / 3,835,717), and the D1/LL miss counts split
     * exactly along the odd/even classes at 1,661 vs 1,660.  That is not the
     * library — it is this driver handing the ladder a different ADDRESS per
     * class, so the two constants sit in different cache lines.
     *
     * The first remedy was a select written here as arithmetic,
     * `k[i] = (k_high[i] & mask) | (k_low[i] & ~mask)`, and this comment
     * called it branchless.  It is, when gcc compiles the driver, which is
     * what CI does.  clang 18.1 at -O2 vectorises the loop and then BRANCHES
     * on the mask for its second half (a `jae` on the carry `neg` left): one
     * instruction more and one data reference fewer for an odd class, in
     * `main`.  With `--cc clang` this target therefore FAILED, on the gcc
     * archive and on the clang one, "I refs by 1, D refs by 1", with a remedy
     * that sends the reader to the ladder in src/c/ama_secp256k1.c — which
     * was never at fault (measured 2026-12-06; docs/constant-time-testing.md,
     * "Where a driver's stack starts").  A mask written as arithmetic is a
     * select to the optimiser, in a driver as in the library.
     *
     * So the driver no longer selects.  It copies one constant and has
     * ama_consttime_copy lay the other over it or not: a call into the
     * library, which the driver's compiler cannot see through, to a routine
     * the `consttime-copy` target and the secret-operand gate hold on its
     * own.  tests/test_ghash_constant_time_gate.py compiles this text with
     * every compiler the host has and counts it against a stub. */
    _Alignas(64) uint8_t k[32];
    memcpy(k, k_low, sizeof k);
    ama_consttime_copy((int)(cls & 1u), k, k_high, sizeof k);

    uint8_t out_x[32], out_y[32];
    static volatile uint8_t sink;
    for (int i = 0; i < 4; i++) {
        if (ama_secp256k1_point_mul(k, Gx, Gy, out_x, out_y) != AMA_SUCCESS) return 1;
        for (int j = 0; j < 32; j++) sink = (uint8_t)(sink ^ out_x[j] ^ out_y[j]);
    }
    return 0;
}
"""


# ===========================================================================
# Taint mode (``--taint``): secret-dependent branches and addresses, not counts
# ===========================================================================
#
# Callgrind's four metrics answer one question: does the retired-instruction
# stream, the number of data references and the number of simulated cache
# misses depend on the secret?  A secret-INDEXED load into a table that fits
# in the simulated L1 answers "no" on all four -- one load either way, no
# miss either way -- and so does a secret-selected indirect call between two
# equally long functions.  Both were planted into ML-KEM decapsulation in a
# scratch build and both passed the ``kyber-decaps`` gate above with every
# delta at zero.  The statement this file used to make, that "the
# data-reference and miss figures rule out a secret-dependent access", was
# therefore too strong, and is withdrawn: they rule out an access pattern that
# changes the COUNT of references or misses, which a cache-resident lookup
# does not.
#
# This mode asks the question directly, the way ctgrind (Adam Langley, 2010)
# did: mark the secret bytes UNDEFINED with a Memcheck client request and run
# the primitive.  Memcheck tracks definedness bit-for-bit through every
# arithmetic operation and reports the moment an undefined value decides a
# conditional jump, a conditional move, or a memory ADDRESS -- which is
# exactly the set of things a constant-time implementation must never let a
# secret decide.  No statistics, no threshold, no cache model: a single
# secret-indexed byte load is reported with a stack trace.  The same five
# plants that passed the instruction-count gate are all reported here.
#
# What it cannot see: data-operand-dependent LATENCY of an instruction whose
# operands are secret (a multiplier that is faster on small operands, a
# divider).  That is the KyberSlash class, covered by
# tools/check_secret_division.py reading the shipped object, and the
# deployment-mode question (Intel DOITM / ARM PSTATE.DIT) that no
# instruction-level tool answers.
#
# A driver in this mode taints ONLY the secret (a key, a seed, the parts of a
# decapsulation key that FIPS 203 calls secret) and marks the primitive's
# return code defined before branching on it, so the only reports are the
# library's own.  Memcheck flags a conditional MOVE on a secret as well as a
# conditional jump; a cmov is constant-time on x86-64, so a report of that
# shape is a finding about the code's shape (a secret decided a select) and
# is still worth reading, but it is reported with the instruction that raised
# it so the two can be told apart.

_TAINT_PRELUDE = r"""
#include <stdint.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "ama_cryptography.h"
#define TAINT(ptr, len) VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len))
#define UNTAINT(ptr, len) VALGRIND_MAKE_MEM_DEFINED((ptr), (len))
"""

_TAINT_DRIVERS: dict[str, str] = {
    "kyber-decaps": _TAINT_PRELUDE
    + r"""
/* dk = s || ek || H(ek) || z.  Secret: s (the 1536-byte NTT-domain secret
 * vector) and z (the implicit-rejection seed).  Both a valid and a corrupted
 * ciphertext are decapsulated, so the FO compare-and-select runs both ways
 * under taint. */
int main(void) {
    static uint8_t pk[AMA_KYBER_1024_PUBLIC_KEY_BYTES];
    static uint8_t sk[AMA_KYBER_1024_SECRET_KEY_BYTES];
    static uint8_t ct[AMA_KYBER_1024_CIPHERTEXT_BYTES];
    static uint8_t ct_bad[AMA_KYBER_1024_CIPHERTEXT_BYTES];
    uint8_t ss[AMA_KYBER_1024_SHARED_SECRET_BYTES];
    uint8_t d[32], z[32];
    size_t ct_len = sizeof ct;
    for (unsigned i = 0; i < 32; i++) { d[i] = (uint8_t)(0x11u + i); z[i] = (uint8_t)(0x77u + i); }
    if (ama_kyber_keypair_from_seed(d, z, pk, sk) != AMA_SUCCESS) return 1;
    if (ama_kyber_encapsulate(pk, sizeof pk, ct, &ct_len, ss, sizeof ss) != AMA_SUCCESS) return 1;
    memcpy(ct_bad, ct, sizeof ct_bad);
    ct_bad[0] ^= 0xFFu;
    TAINT(sk, 4 * 384);
    TAINT(sk + sizeof sk - 32, 32);
    static volatile unsigned sink;
    for (int i = 0; i < 2; i++) {
        ama_error_t rc = ama_kyber_decapsulate(
            i ? ct_bad : ct, ct_len, sk, sizeof sk, ss, sizeof ss);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        sink ^= (unsigned)ss[0];
    }
    return 0;
}
""",
    "ed25519-sign": _TAINT_PRELUDE
    + r"""
/* Secret: the 32-byte seed the expanded key is derived from; everything
 * derived from it (the clamped scalar, the prefix, the nonce, the public key
 * as it flows through the signature hash) inherits the taint. */
int main(void) {
    uint8_t public_key[32], secret_key[64], signature[64];
    static const uint8_t message[64] = "AMA Cryptography Ed25519 taint driver.";
    for (unsigned i = 0; i < 32u; i++)
        secret_key[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    TAINT(secret_key, 32);
    if (ama_ed25519_keypair(public_key, secret_key) != AMA_SUCCESS) return 1;
    static volatile uint8_t sink;
    for (int i = 0; i < 2; i++) {
        ama_error_t rc = ama_ed25519_sign(signature, message, sizeof message, secret_key);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ signature[0]);
    }
    return 0;
}
""",
    "ed25519-sign-expanded": _TAINT_PRELUDE
    + r"""
/* Secret: the 32-byte seed.  The expanded form (scalar, prefix, public key
 * and tag) is derived from it and inherits the taint, so the tag comparison
 * in ama_ed25519_sign_expanded is checked here for a branch on tainted data
 * exactly as the INVARIANT-51 comparison in ama_ed25519_sign is. */
int main(void) {
    uint8_t public_key[32], secret_key[64], signature[64];
    uint8_t expanded[AMA_ED25519_EXPANDED_KEY_BYTES];
    static const uint8_t message[64] = "AMA Cryptography Ed25519 taint driver.";
    for (unsigned i = 0; i < 32u; i++)
        secret_key[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    TAINT(secret_key, 32);
    if (ama_ed25519_keypair(public_key, secret_key) != AMA_SUCCESS) return 1;
    {
        ama_error_t rc = ama_ed25519_expand_secret_key(expanded, secret_key);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
    }
    static volatile uint8_t sink;
    for (int i = 0; i < 2; i++) {
        ama_error_t rc = ama_ed25519_sign_expanded(signature, message, sizeof message, expanded);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ signature[0]);
    }
    return 0;
}
""",
    "ed25519-sign-sse2fold": _TAINT_PRELUDE
    + r"""
/* Secret: the 32-byte seed the expanded key is derived from; everything
 * derived from it (the clamped scalar, the prefix, the nonce, the public key
 * as it flows through the signature hash) inherits the taint. */
int main(void) {
    ama_ed25519_set_avx2_fold_override(0);  /* measure the SSE2 fold */
    uint8_t public_key[32], secret_key[64], signature[64];
    static const uint8_t message[64] = "AMA Cryptography Ed25519 taint driver.";
    for (unsigned i = 0; i < 32u; i++)
        secret_key[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    TAINT(secret_key, 32);
    if (ama_ed25519_keypair(public_key, secret_key) != AMA_SUCCESS) return 1;
    static volatile uint8_t sink;
    for (int i = 0; i < 2; i++) {
        ama_error_t rc = ama_ed25519_sign(signature, message, sizeof message, secret_key);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ signature[0]);
    }
    return 0;
}
""",
    "x25519": _TAINT_PRELUDE
    + r"""
/* Secret: the scalar.  The ladder's conditional swap is driven by one secret
 * bit per step; a swap written as a branch or a cmov is reported here. */
int main(void) {
    uint8_t sk[32], peer[32], out[32];
    for (unsigned i = 0; i < sizeof sk; i++)
        sk[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    for (unsigned i = 0; i < sizeof peer; i++)
        peer[i] = (uint8_t)(0x09u + i);
    TAINT(sk, sizeof sk);
    static volatile uint8_t sink;
    for (int i = 0; i < 2; i++) {
        ama_error_t rc = ama_x25519_key_exchange(out, sk, peer);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ out[0]);
    }
    return 0;
}
""",
    "x25519-batch": _TAINT_PRELUDE
    + r"""
/* Secret: all four lane scalars.  The aggregated low-order rejection must be
 * a mask over the lanes, never a branch on any of them. */
int main(void) {
    uint8_t sk[4][32], peer[4][32], out[4][32];
    for (unsigned lane = 0; lane < 4; lane++)
        for (unsigned i = 0; i < 32; i++) {
            sk[lane][i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u + lane * 97u);
            peer[lane][i] = (uint8_t)(0x09u + i + lane * 5u);
        }
    TAINT(sk, sizeof sk);
    ama_error_t rc = ama_x25519_scalarmult_batch(out, (const uint8_t (*)[32])sk,
                                                 (const uint8_t (*)[32])peer, 4);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    static volatile uint8_t sink;
    for (int lane = 0; lane < 4; lane++) sink = (uint8_t)(sink ^ out[lane][0]);
    return 0;
}
""",
    "consttime": _TAINT_PRELUDE
    + r"""
/* Secret: both operands (a MAC tag and its recomputation).  An early exit on
 * the first differing byte is a branch on the difference and is reported. */
int main(void) {
    enum { N = 4096 };
    static uint8_t a[N], b[N];
    memset(a, 0x5a, sizeof a);
    memset(b, 0x5a, sizeof b);
    b[N / 2] ^= 0x01;
    TAINT(a, sizeof a);
    TAINT(b, sizeof b);
    int r = ama_consttime_memcmp(a, b, sizeof a);
    UNTAINT(&r, sizeof r);
    return r == 1 ? 0 : 1;
}
""",
    "ghash": _TAINT_PRELUDE
    + r"""
/* Secret: the AES-256 key, and through it the GHASH subkey H.  The scalar
 * (bitsliced AES + masked GHASH) path is forced, as in the count mode. */
void ama_test_force_aes_gcm_scalar(void);
int main(void) {
    uint8_t key[32], nonce[12], pt[512], aad[64], ct[512], tag[16];
    for (unsigned i = 0; i < sizeof key; i++)
        key[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    memset(nonce, 0, sizeof nonce);
    memset(pt, 0, sizeof pt);
    memset(aad, 0, sizeof aad);
    ama_test_force_aes_gcm_scalar();
    TAINT(key, sizeof key);
    ama_error_t rc = ama_aes256_gcm_encrypt(key, nonce, pt, sizeof pt, aad, sizeof aad, ct, tag);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    static volatile uint8_t sink;
    sink = (uint8_t)(sink ^ tag[0] ^ ct[0]);
    return 0;
}
""",
    "ascon-encrypt": _TAINT_PRELUDE
    + r"""
/* Secret: the Ascon-AEAD128 key. */
int main(void) {
    uint8_t key[AMA_ASCON_AEAD128_KEY_LEN], nonce[AMA_ASCON_AEAD128_NONCE_LEN];
    uint8_t pt[64], ct[64], tag[AMA_ASCON_AEAD128_TAG_LEN];
    for (unsigned i = 0; i < (unsigned)sizeof key; i++)
        key[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    memset(nonce, 0x5A, sizeof nonce);
    memset(pt, 0xA5, sizeof pt);
    TAINT(key, sizeof key);
    ama_error_t rc = ama_ascon_aead128_encrypt(key, nonce, pt, sizeof pt, NULL, 0, ct, tag);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    static volatile uint8_t sink;
    sink = (uint8_t)(sink ^ ct[0] ^ tag[0]);
    return 0;
}
""",
    "agent-binding": _TAINT_PRELUDE
    + r"""
/* Secret: the authority key, and the authorization the binding stores.  A
 * good and a tampered binding are both checked; the verdict must be
 * computed with masks, never selected by a branch on the comparison. */
int main(void) {
    ama_agent_binding_t good, bad;
    uint8_t instance_id[AMA_AGENT_INSTANCE_ID_BYTES];
    uint8_t profile[AMA_ETHICAL_PROFILE_BYTES];
    uint8_t authority_key[32];
    for (unsigned i = 0; i < (unsigned)sizeof instance_id; i++)
        instance_id[i] = (uint8_t)(0x5Au + i * 167u);
    for (unsigned i = 0; i < (unsigned)sizeof profile; i++)
        profile[i] = (uint8_t)(0xA5u + i * 13u);
    for (unsigned i = 0; i < (unsigned)sizeof authority_key; i++)
        authority_key[i] = (uint8_t)(0x11u + i * 31u);
    if (ama_agent_binding_init(&good, AMA_AGENT_LIFETIME_PERSISTENT,
                               (uint8_t)(AMA_AGENT_CAP_DATA_SIGN | AMA_AGENT_CAP_PERSISTENCE |
                                         AMA_AGENT_CAP_SELF_REPLICATE),
                               instance_id, profile) != AMA_SUCCESS) return 1;
    if (ama_agent_binding_authorize(
            &good, authority_key, sizeof authority_key) != AMA_SUCCESS)
        return 1;
    memcpy(&bad, &good, sizeof bad);
    bad.authorization[0] ^= 0x01u;
    TAINT(authority_key, sizeof authority_key);
    TAINT(good.authorization, sizeof good.authorization);
    TAINT(bad.authorization, sizeof bad.authorization);
    static volatile unsigned sink;
    ama_error_t rc_good = ama_agent_binding_check(&good, authority_key, sizeof authority_key);
    ama_error_t rc_bad = ama_agent_binding_check(&bad, authority_key, sizeof authority_key);
    UNTAINT(&rc_good, sizeof rc_good);
    UNTAINT(&rc_bad, sizeof rc_bad);
    sink ^= (unsigned)rc_good ^ (unsigned)rc_bad;
    return (rc_good == AMA_SUCCESS && rc_bad != AMA_SUCCESS) ? 0 : 1;
}
""",
    "argon2id-verify": _TAINT_PRELUDE
    + r"""
/* Secret: the stored tag, and so the comparison result derived from it.  A
 * matching and a mismatching tag are both verified; the verdict must be
 * selected arithmetically, never by a branch on the comparison.  The password
 * is NOT tainted: Argon2id's second half-pass indexes memory by the data it
 * has computed (RFC 9106 Sec 3.4.1.3), which is the algorithm's design, not a
 * defect this check could act on. */
int main(void) {
    static const uint8_t password[16] = "dudect-arg2pass";
    static const uint8_t salt[16] = "dudect-arg2salt!";
    uint8_t tag_good[32], tag_bad[32];
    if (ama_argon2id_legacy(password, sizeof password, salt, sizeof salt,
                            1, 8, 1, tag_good, sizeof tag_good) != AMA_SUCCESS)
        return 1;
    memcpy(tag_bad, tag_good, sizeof tag_bad);
    tag_bad[0] ^= 0x01u;
    TAINT(tag_good, sizeof tag_good);
    TAINT(tag_bad, sizeof tag_bad);
    ama_error_t rc_good = ama_argon2id_legacy_verify(password, sizeof password, salt,
                                                     sizeof salt, 1, 8, 1, tag_good,
                                                     sizeof tag_good);
    ama_error_t rc_bad = ama_argon2id_legacy_verify(password, sizeof password, salt,
                                                    sizeof salt, 1, 8, 1, tag_bad,
                                                    sizeof tag_bad);
    UNTAINT(&rc_good, sizeof rc_good);
    UNTAINT(&rc_bad, sizeof rc_bad);
    static volatile unsigned sink;
    sink ^= (unsigned)rc_good ^ (unsigned)rc_bad;
    return (rc_good == AMA_SUCCESS && rc_bad == AMA_ERROR_VERIFY_FAILED) ? 0 : 1;
}
""",
    "aead-verify": _TAINT_PRELUDE
    + r"""
/* Secret: the key.  The accept and the reject path are both driven; a branch
 * on the tag comparison (whose operands derive from the key) is reported. */
void ama_test_force_aes_gcm_scalar(void);
int main(void) {
    uint8_t key[32], nonce[12], aad[32], tag_good[16], tag_bad[16];
    for (unsigned i = 0; i < sizeof key; i++)
        key[i] = (uint8_t)(0x5Eu * 31u + i * 167u + i * i * 13u);
    memset(nonce, 0x24, sizeof nonce);
    memset(aad, 0x7Bu, sizeof aad);
    ama_test_force_aes_gcm_scalar();
    if (ama_chacha20poly1305_encrypt(
            key, nonce, NULL, 0, aad, sizeof aad, NULL, tag_good)
            != AMA_SUCCESS) return 1;
    memcpy(tag_bad, tag_good, sizeof tag_bad);
    tag_bad[0] ^= 0x01;
    TAINT(key, sizeof key);
    {
        ama_error_t ok = ama_chacha20poly1305_decrypt(
            key, nonce, NULL, 0, aad, sizeof aad, tag_good, NULL);
        ama_error_t bad = ama_chacha20poly1305_decrypt(
            key, nonce, NULL, 0, aad, sizeof aad, tag_bad, NULL);
        UNTAINT(&ok, sizeof ok);
        UNTAINT(&bad, sizeof bad);
        if (ok != AMA_SUCCESS || bad == AMA_SUCCESS) return 1;
    }
    UNTAINT(key, sizeof key);
    if (ama_aes256_gcm_encrypt(
            key, nonce, NULL, 0, aad, sizeof aad, NULL, tag_good)
            != AMA_SUCCESS) return 1;
    memcpy(tag_bad, tag_good, sizeof tag_bad);
    tag_bad[0] ^= 0x01;
    TAINT(key, sizeof key);
    {
        ama_error_t ok = ama_aes256_gcm_decrypt(
            key, nonce, NULL, 0, aad, sizeof aad, tag_good, NULL);
        ama_error_t bad = ama_aes256_gcm_decrypt(
            key, nonce, NULL, 0, aad, sizeof aad, tag_bad, NULL);
        UNTAINT(&ok, sizeof ok);
        UNTAINT(&bad, sizeof bad);
        if (ok != AMA_SUCCESS || bad == AMA_SUCCESS) return 1;
    }
    return 0;
}
""",
    "secp256k1-scalarmult": _TAINT_PRELUDE
    + r"""
/* Secret: the scalar k. */
int main(void) {
    static const uint8_t Gx[32] = {
        0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,0x55,0xA0,0x62,0x95,0xCE,0x87,0x0B,0x07,
        0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,0x59,0xF2,0x81,0x5B,0x16,0xF8,0x17,0x98 };
    static const uint8_t Gy[32] = {
        0x48,0x3A,0xDA,0x77,0x26,0xA3,0xC4,0x65,0x5D,0xA4,0xFB,0xFC,0x0E,0x11,0x08,0xA8,
        0xFD,0x17,0xB4,0x48,0xA6,0x85,0x54,0x19,0x9C,0x47,0xD0,0x8F,0xFB,0x10,0xD4,0xB8 };
    uint8_t k[32], out_x[32], out_y[32];
    for (unsigned i = 0; i < sizeof k; i++) k[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    k[0] &= 0x7Fu;
    TAINT(k, sizeof k);
    ama_error_t rc = ama_secp256k1_point_mul(k, Gx, Gy, out_x, out_y);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    static volatile uint8_t sink;
    sink = (uint8_t)(sink ^ out_x[0] ^ out_y[0]);
    return 0;
}
""",
    "ecdsa": _TAINT_PRELUDE
    + r"""
/* Secret: the secp256k1 private key.  The RFC 6979 nonce, the ladder, the
 * scalar arithmetic (Montgomery extra-reduction, carry folds, low-s
 * normalisation) and the r == 0 / s == 0 retry decision all derive from it.
 * The signature itself is public output, so the driver untaints only what
 * the API hands back. */
int main(void) {
    uint8_t sk[32], pk[33], sig[AMA_SECP256K1_ECDSA_RAW_SIG_LEN], msg[32];
    for (unsigned i = 0; i < sizeof sk; i++)
        sk[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    memset(msg, 0x11, sizeof msg);
    TAINT(sk, sizeof sk);
    static volatile uint8_t sink;
    {
        ama_error_t rc = ama_secp256k1_pubkey_from_privkey(sk, pk);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
    }
    for (int i = 0; i < 2; i++) {
        ama_error_t rc = ama_secp256k1_ecdsa_sign_raw(sig, msg, sk);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        UNTAINT(sig, sizeof sig);
        sink = (uint8_t)(sink ^ sig[0]);
    }
    return 0;
}
""",
    "nistp-ecdsa": _TAINT_PRELUDE
    + r"""
/* Secret: the private key, on each of the three curves in turn.  Same shape
 * as the secp256k1 driver: key derivation and two raw signatures under taint,
 * only the public outputs untainted.  ECDH then runs under the same tainted
 * key: it is the one entry point in ama_nistp.c that feeds a SECRET scalar to
 * the variable-base windowed multiplier (key derivation and signing use the
 * fixed-base comb), and its scalar-range verdict and at-infinity flag are
 * branches that nistp_jac_to_affine's comment says every secret-scalar caller
 * declassifies.  The shared secret is secret, so it is never untainted.
 *
 * All three curves, because each has its own field arithmetic (its own limb
 * count, reduction and, on x86-64, MULX kernels): P-256 passing says nothing
 * about P-384 or P-521.  This driver ran P-256 alone until 2026-12, while
 * CONSTANT_TIME_VERIFICATION.md credited it with all three; the first runs
 * of the other two under taint reported nothing (gcc 13.3, x86-64). */
static int run_curve(ama_nist_curve_t curve, size_t n, size_t digest_len) {
    uint8_t sk[66], pk[133], sig[132], digest[64];
    uint8_t peer_sk[66], peer_pk[132], shared[66];
    for (unsigned i = 0; i < n; i++)
        sk[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    for (unsigned i = 0; i < n; i++)
        peer_sk[i] = (uint8_t)(0x5Au + i * 29u);
    if (curve == AMA_NIST_CURVE_P521) {
        /* A P-521 scalar is 521 bits in 66 octets: only the low bit of the
         * first octet is in range.  Set before the key is tainted. */
        sk[0] &= 0x01u;
        peer_sk[0] &= 0x01u;
    }
    memset(digest, 0x11, sizeof digest);
    /* The peer key pair is public: derived before anything is tainted. */
    if (ama_nistp_pubkey_from_privkey(curve, peer_sk, peer_pk) != AMA_SUCCESS) return 1;
    TAINT(sk, n);
    static volatile uint8_t sink;
    {
        ama_error_t rc = ama_nistp_pubkey_from_privkey(curve, sk, pk);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
    }
    for (int i = 0; i < 2; i++) {
        ama_error_t rc = ama_nistp_ecdsa_sign_raw(curve, digest, digest_len, sk, sig);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        UNTAINT(sig, 2 * n);
        sink = (uint8_t)(sink ^ sig[0]);
    }
    {
        ama_error_t rc = ama_nistp_ecdh(curve, sk, peer_pk, shared);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
    }
    return 0;
}
int main(void) {
    if (run_curve(AMA_NIST_CURVE_P256, 32, 32)) return 1;
    if (run_curve(AMA_NIST_CURVE_P384, 48, 48)) return 1;
    if (run_curve(AMA_NIST_CURVE_P521, 66, 64)) return 1;
    return 0;
}
""",
    "base64": _TAINT_PRELUDE
    + r"""
/* Secret: a 65-octet private key, then every character of its encoding.
 * Encoding must not branch on or index by the key; decoding must not branch
 * on or index by the characters.  The decoder declassifies exactly two
 * values, both published by its own return: the '=' count (it fixes the
 * decoded length, returned in *out_len) and the accept/refuse verdict (the
 * return code).  Both variants, both directions. */
static int round_trip(uint8_t *key, size_t n, ama_base64_variant_t v) {
    char text[96];
    uint8_t back[72];
    size_t text_len = 0, back_len = 0;
    ama_error_t rc;
    TAINT(key, n);
    rc = ama_base64_encode(text, sizeof text, key, n, v, &text_len);
    UNTAINT(&rc, sizeof rc);
    UNTAINT(&text_len, sizeof text_len);
    if (rc != AMA_SUCCESS) return 1;
    rc = ama_base64_decode(back, sizeof back, text, text_len, v, &back_len);
    UNTAINT(&rc, sizeof rc);
    UNTAINT(&back_len, sizeof back_len);
    if (rc != AMA_SUCCESS || back_len != n) return 1;
    return 0;
}
int main(void) {
    uint8_t key[65];
    for (unsigned i = 0; i < sizeof key; i++)
        key[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    if (round_trip(key, 64, AMA_BASE64_STANDARD_PADDED)) return 1;
    if (round_trip(key, 65, AMA_BASE64_STANDARD_PADDED)) return 1;
    if (round_trip(key, 64, AMA_BASE64_URL_UNPADDED)) return 1;
    if (round_trip(key, 65, AMA_BASE64_URL_UNPADDED)) return 1;
    return 0;
}
""",
    "secp256k1-seckey": _TAINT_PRELUDE
    + r"""
/* Secret: the key and the tweak of BIP32's private child step.  Only the
 * verdicts are public (each entry point declassifies its own, which the
 * return code publishes); the sum is secret and never untainted. */
int main(void) {
    uint8_t key[32], tweak[32], out[32];
    for (unsigned i = 0; i < 32u; i++) {
        key[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
        tweak[i] = (uint8_t)(0x41u * 101u + i * 29u);
    }
    key[0] = (uint8_t)(0x40u | (key[0] & 0x7Fu));
    tweak[0] = (uint8_t)(0x80u | (tweak[0] & 0x3Fu));
    TAINT(key, sizeof key);
    TAINT(tweak, sizeof tweak);
    {
        ama_error_t rc = ama_secp256k1_seckey_verify(key);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
    }
    {
        ama_error_t rc = ama_secp256k1_seckey_tweak_add(out, key, tweak);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
    }
    return 0;
}
""",
    "slhdsa-sign": _TAINT_PRELUDE
    + r"""
/* Secret: SK.seed and SK.prf, for BOTH parameter sets the library ships
 * (SLH-DSA-SHA2-256f, the one the info-only dudect lane times, and
 * SLH-DSA-SHAKE-128s).  Key generation runs under taint too; the public key,
 * and the PK.seed || PK.root half of the secret key, are public outputs and
 * are untainted, as is the signature.
 *
 * SLH-DSA signing does variable work -- WOTS+ chain lengths, FORS and XMSS
 * leaf positions -- but every quantity that decides it is published in the
 * signature: R (its first n bytes) and the digest derived from it, the FORS
 * public key, and each layer's XMSS root, all of which verification
 * recomputes.  The library marks exactly those three as public at their
 * computation (AMA_CT_DECLASSIFY in src/c/ama_slhdsa.c, a no-op outside
 * AMA_TESTING_MODE).  Every other value derived from SK.seed or SK.prf --
 * the WOTS+ and FORS secrets, the tree nodes -- stays tainted, so a branch,
 * conditional move or address on any of them is reported. */
static int sign_one(ama_slhdsa_param_set_t ps, size_t n, size_t pk_len, size_t sig_len) {
    static uint8_t pk[AMA_SLHDSA_SHA2_256F_PUBLIC_KEY_BYTES];
    static uint8_t sk[AMA_SLHDSA_SHA2_256F_SECRET_KEY_BYTES];
    static uint8_t sig[AMA_SLHDSA_SHA2_256F_SIGNATURE_BYTES];
    static const uint8_t message[64] = "AMA Cryptography SLH-DSA taint driver.";
    uint8_t sk_seed[32], sk_prf[32], pk_seed[32];
    static volatile uint8_t sink;
    for (unsigned i = 0; i < 32u; i++) {
        sk_seed[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
        sk_prf[i] = (uint8_t)(0x29u + i * 101u);
        pk_seed[i] = (uint8_t)(0x07u + i);
    }
    TAINT(sk_seed, n);
    TAINT(sk_prf, n);
    {
        ama_error_t rc = ama_slhdsa_keygen_from_seed(ps, sk_seed, sk_prf, pk_seed, pk, sk);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
    }
    UNTAINT(pk, pk_len);
    UNTAINT(sk + 2 * n, 2 * n);
    {
        size_t len = sig_len;
        ama_error_t rc = ama_slhdsa_sign(ps, sig, &len, message, sizeof message, NULL, 0, sk);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        UNTAINT(sig, sig_len);
        sink = (uint8_t)(sink ^ sig[0]);
    }
    return 0;
}
int main(void) {
    if (sign_one(AMA_SLHDSA_SHA2_256F, 32, AMA_SLHDSA_SHA2_256F_PUBLIC_KEY_BYTES,
                 AMA_SLHDSA_SHA2_256F_SIGNATURE_BYTES) != 0) return 1;
    if (sign_one(AMA_SLHDSA_SHAKE_128S, 16, AMA_SLHDSA_SHAKE_128S_PUBLIC_KEY_BYTES,
                 AMA_SLHDSA_SHAKE_128S_SIGNATURE_BYTES) != 0) return 1;
    return 0;
}
""",
    "aead-bulk": _TAINT_PRELUDE
    + r"""
/* Secret: the key and the plaintext, through AES-256-GCM and
 * ChaCha20-Poly1305 encrypt and decrypt over 768 bytes, on the tier the
 * dispatcher selects (AES-NI + PCLMULQDQ GCM and the AVX2 ChaCha20 x8 kernel
 * on an x86-64 host under Valgrind; CI also pins aes-gcm-aesni).  768 bytes
 * because chacha20_xor enters the x8 kernel only for 512 bytes or more
 * (src/c/ama_chacha20poly1305.c): at 256 it never ran, so the kernel this
 * target names was not measured; 768 runs it once and the scalar tail four
 * times, and check_ct_operand.py requires the x8 kernel to consume taint.  The
 * ciphertext and tag are public outputs; the recovered plaintext stays
 * tainted. */
int main(void) {
    uint8_t key[32], nonce[12], aad[32], tag[16];
    static uint8_t pt[768], ct[768], back[768];
    for (unsigned i = 0; i < (unsigned)sizeof key; i++)
        key[i] = (uint8_t)(0x5Eu * 31u + i * 167u + i * i * 13u);
    for (unsigned i = 0; i < (unsigned)sizeof pt; i++) pt[i] = (uint8_t)(i * 7u + 1u);
    memset(nonce, 0x24, sizeof nonce);
    memset(aad, 0x7B, sizeof aad);
    TAINT(key, sizeof key);
    TAINT(pt, sizeof pt);
    static volatile uint8_t sink;
    ama_error_t rc = ama_aes256_gcm_encrypt(key, nonce, pt, sizeof pt, aad, sizeof aad, ct, tag);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(ct, sizeof ct);
    UNTAINT(tag, sizeof tag);
    rc = ama_aes256_gcm_decrypt(key, nonce, ct, sizeof ct, aad, sizeof aad, tag, back);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    sink = (uint8_t)(sink ^ back[1]);
    rc = ama_chacha20poly1305_encrypt(key, nonce, pt, sizeof pt, aad, sizeof aad, ct, tag);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(ct, sizeof ct);
    UNTAINT(tag, sizeof tag);
    rc = ama_chacha20poly1305_decrypt(key, nonce, ct, sizeof ct, aad, sizeof aad, tag, back);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    sink = (uint8_t)(sink ^ back[1]);
    return 0;
}
""",
    "ml-dsa-sign": _TAINT_PRELUDE
    + r"""
/* Secret: the key-generation seed xi, hence every secret the key holds
 * (rho', K, s1, s2, t0) and every signing intermediate, for each of the three
 * parameter sets in turn.  Key generation and two signatures run under taint:
 * the deterministic variant with an empty context, and the hedged variant
 * (FIPS 204 sec. 3.4) under a context string.  The library declassifies
 * exactly what FIPS 204 publishes or what decides only a discarded candidate:
 * rho (the public key's first field), c~ (the signature's first field), the
 * accepted attempt's hint bits, each per-attempt rejection decision (sec.
 * 3.6.1 note 3) and each RejBoundedPoly accept bit (src/c/ama_dilithium.c,
 * dil_eta_accept); z, r0, c*t0 and every coefficient stay tainted.
 *
 * All three sets, because they do not run the same code: eta is 2 for
 * ML-DSA-44 and -87 and 4 for -65 (a different RejBoundedPoly accept rule and
 * a different secret-key packing), gamma1 and gamma2 differ (a different z
 * packing and a different Decompose), and (k, l) set every loop bound.  This
 * driver ran ML-DSA-65's deterministic signer alone until 2026-12; the first
 * runs of the other sets and of the hedged signer reported nothing (gcc
 * 13.3, x86-64, AVX2 NTT). */
static int run_set(ama_ml_dsa_param_set_t ps, uint8_t *pk, size_t pk_len,
                   uint8_t *sk, uint8_t *sig, size_t sig_len) {
    static const uint8_t message[48] = "AMA Cryptography ML-DSA taint driver.";
    static const uint8_t ctx[32] = "AMA ML-DSA taint driver context";
    static volatile uint8_t sink;
    uint8_t xi[32];
    for (unsigned i = 0; i < 32u; i++) xi[i] = (uint8_t)(0x5Au + 37u * i);
    TAINT(xi, sizeof xi);
    ama_error_t rc = ama_ml_dsa_keypair_from_seed(ps, xi, pk, sk);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(pk, pk_len);
    size_t len = sig_len;
    rc = ama_ml_dsa_sign_ctx(ps, sig, &len, message, sizeof message, NULL, 0, sk);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(sig, sig_len);
    sink = (uint8_t)(sink ^ sig[0]);
    len = sig_len;
    rc = ama_ml_dsa_sign_hedged(ps, sig, &len, message, sizeof message, ctx, 31, sk);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(sig, sig_len);
    sink = (uint8_t)(sink ^ sig[0]);
    return 0;
}
int main(void) {
    static uint8_t pk[AMA_ML_DSA_87_PUBLIC_KEY_BYTES], sk[AMA_ML_DSA_87_SECRET_KEY_BYTES];
    static uint8_t sig[AMA_ML_DSA_87_SIGNATURE_BYTES];
    if (run_set(AMA_ML_DSA_44, pk, AMA_ML_DSA_44_PUBLIC_KEY_BYTES, sk, sig,
                AMA_ML_DSA_44_SIGNATURE_BYTES)) return 1;
    if (run_set(AMA_ML_DSA_65, pk, AMA_ML_DSA_65_PUBLIC_KEY_BYTES, sk, sig,
                AMA_ML_DSA_65_SIGNATURE_BYTES)) return 1;
    if (run_set(AMA_ML_DSA_87, pk, AMA_ML_DSA_87_PUBLIC_KEY_BYTES, sk, sig,
                AMA_ML_DSA_87_SIGNATURE_BYTES)) return 1;
    return 0;
}
""",
    "ml-kem-keygen": _TAINT_PRELUDE
    + r"""
/* AMA_TESTING_MODE seam (src/c/internal/ama_testing_exports.h). */
ama_error_t ama_kyber_test_encapsulate_derand(ama_ml_kem_param_set_t ps,
                                              const uint8_t *pk, size_t pk_len,
                                              const uint8_t m[32],
                                              uint8_t *ct, size_t *ct_len,
                                              uint8_t *ss, size_t ss_len);
/* Secret: the ML-KEM-1024 key-generation seeds d and z, then the
 * encapsulation randomness m.  (kyber-decaps keeps the decapsulation key
 * secret; this target covers the two other algorithms.)  rho, the
 * encapsulation key's trailing field, is declassified at its computation
 * because SampleNTT rejection-samples A from it; sigma, s, e, m and the
 * shared secret stay tainted. */
int main(void) {
    static uint8_t pk[AMA_ML_KEM_1024_PUBLIC_KEY_BYTES], sk[AMA_ML_KEM_1024_SECRET_KEY_BYTES];
    static uint8_t ct[AMA_ML_KEM_1024_CIPHERTEXT_BYTES];
    uint8_t d[32], z[32], m[32], ss[32];
    for (unsigned i = 0; i < 32u; i++) {
        d[i] = (uint8_t)(0x11u + 3u * i);
        z[i] = (uint8_t)(0x77u + i);
        m[i] = (uint8_t)(0xA5u ^ (7u * i));
    }
    TAINT(d, sizeof d);
    TAINT(z, sizeof z);
    ama_error_t rc = ama_kyber_keypair_from_seed(d, z, pk, sk);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(pk, sizeof pk);
    TAINT(m, sizeof m);
    size_t ct_len = sizeof ct;
    rc = ama_kyber_test_encapsulate_derand(AMA_ML_KEM_1024, pk, sizeof pk, m, ct, &ct_len,
                                           ss, sizeof ss);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(ct, sizeof ct);
    static volatile uint8_t sink;
    sink = (uint8_t)(sink ^ ss[0]);
    return 0;
}
""",
    "hkdf": _TAINT_PRELUDE
    + r"""
/* Secret: the input keying material, through ama_hkdf (SHA3-256) and HKDF
 * over HMAC-SHA-256/-384/-512, plus each HMAC called directly with a 300-byte
 * secret KEY.  In HKDF the IKM is HMAC's message (Extract is keyed by the
 * salt, Expand by the digest-sized PRK), so a long IKM never reached HMAC's
 * longer-than-a-block key path (the key hashed first); the direct calls do,
 * for every block size (64, 128 and 136 bytes).
 *
 * Then every public hash and XOF entry point over a 400-byte secret as its
 * MESSAGE, one-shot and incremental.  Four hundred bytes is more than two
 * blocks of the widest rate (SHAKE128's 168), so each absorb loop runs a
 * second time on a state the first block made secret and the padded last
 * block is XORed into one too, and the incremental calls split it at 77,
 * inside a block of every rate.  Until 2026-12-05 no driver did: the hashes
 * were reached as the KDFs and the signature schemes call them, and
 * ama_sha3_512 only ever saw one block.  The compiler that builds the Linux
 * wheels loaded that function's state two lanes at a time with MOVHPS,
 * which Intel's list does not name, and the instruction met a secret only
 * from the second block on (CMakeLists.txt, at the per-source options of
 * src/c/ama_sha3.c). */
#define RC_OK(call)                             \
    do {                                        \
        rc = (call);                            \
        UNTAINT(&rc, sizeof rc);                \
        if (rc != AMA_SUCCESS) return 1;        \
    } while (0)
int main(void) {
    uint8_t ikm[64], okm[96], salt[32], info[24];
    static uint8_t big[300];
    for (unsigned i = 0; i < (unsigned)sizeof ikm; i++)
        ikm[i] = (uint8_t)(0x41u * 31u + i * 167u + i * i * 13u);
    for (unsigned i = 0; i < (unsigned)sizeof big; i++) big[i] = (uint8_t)(i * 151u);
    memset(salt, 0x5A, sizeof salt);
    memset(info, 0x0F, sizeof info);
    TAINT(ikm, sizeof ikm);
    TAINT(big, sizeof big);
    ama_error_t rc;
    rc = ama_hkdf(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm, sizeof okm);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    rc = ama_hkdf_sha256(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm, sizeof okm);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    rc = ama_hkdf_sha384(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm, sizeof okm);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    rc = ama_hkdf_sha512(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm, sizeof okm);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    rc = ama_hkdf_sha256(NULL, 0, big, sizeof big, NULL, 0, okm, 32);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    ama_hmac_sha256(big, sizeof big, info, sizeof info, okm);
    rc = ama_hmac_sha3_256(big, sizeof big, info, sizeof info, okm);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    rc = ama_hmac_sha384(big, sizeof big, info, sizeof info, okm);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    rc = ama_hmac_sha512(big, sizeof big, info, sizeof info, okm);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    {
        static uint8_t msg[400];
        uint8_t dg[64], xof[200];
        ama_sha3_ctx ctx;
        for (unsigned i = 0; i < (unsigned)sizeof msg; i++) msg[i] = (uint8_t)(i * 113u + 7u);
        TAINT(msg, sizeof msg);
        RC_OK(ama_sha3_256(msg, sizeof msg, dg));
        RC_OK(ama_sha3_384(msg, sizeof msg, dg));
        RC_OK(ama_sha3_512(msg, sizeof msg, dg));
        RC_OK(ama_shake128(msg, sizeof msg, xof, sizeof xof));
        RC_OK(ama_shake256(msg, sizeof msg, xof, sizeof xof));
        ama_sha256(dg, msg, sizeof msg);
        RC_OK(ama_sha384(msg, sizeof msg, dg));
        RC_OK(ama_sha512(msg, sizeof msg, dg));
        ama_ed25519_sha512(msg, sizeof msg, dg);
        RC_OK(ama_ascon_hash256(msg, sizeof msg, dg));
        RC_OK(ama_sha3_init(&ctx));
        RC_OK(ama_sha3_update(&ctx, msg, 77));
        RC_OK(ama_sha3_update(&ctx, msg + 77, sizeof msg - 77));
        RC_OK(ama_sha3_final(&ctx, dg));
        RC_OK(ama_sha3_512_init(&ctx));
        RC_OK(ama_sha3_512_update(&ctx, msg, 77));
        RC_OK(ama_sha3_512_update(&ctx, msg + 77, sizeof msg - 77));
        RC_OK(ama_sha3_512_final(&ctx, dg));
        RC_OK(ama_shake256_inc_init(&ctx));
        RC_OK(ama_shake256_inc_absorb(&ctx, msg, 77));
        RC_OK(ama_shake256_inc_absorb(&ctx, msg + 77, sizeof msg - 77));
        RC_OK(ama_shake256_inc_finalize(&ctx));
        RC_OK(ama_shake256_inc_squeeze(&ctx, xof, sizeof xof));
        RC_OK(ama_shake128_inc_init(&ctx));
        RC_OK(ama_shake128_inc_absorb(&ctx, msg, 77));
        RC_OK(ama_shake128_inc_absorb(&ctx, msg + 77, sizeof msg - 77));
        RC_OK(ama_shake128_inc_finalize(&ctx));
        RC_OK(ama_shake128_inc_squeeze(&ctx, xof, sizeof xof));
        okm[1] = (uint8_t)(dg[0] ^ xof[0]);
    }
    static volatile uint8_t sink;
    sink = (uint8_t)(sink ^ okm[0] ^ okm[1]);
    return 0;
}
""",
    "frost-sign": _TAINT_PRELUDE
    + r"""
/* Secret: the FROST group secret (hence every share) and each signer's nonce
 * pair.  The group public key, the public halves of the shares and the
 * round-1 commitments are public and untainted.  The library branches only
 * on verdicts it returns (src/c/ama_frost.c; internal/ama_ct_declassify.h). */
int main(void) {
    uint8_t secret[32], gpk[32], shares[3 * AMA_FROST_SHARE_BYTES];
    uint8_t nonce[2][AMA_FROST_NONCE_BYTES], comm[2 * AMA_FROST_COMMITMENT_BYTES];
    uint8_t sig[AMA_FROST_SIG_SHARE_BYTES];
    static const uint8_t idx[2] = {1, 2};
    static const uint8_t message[32] = "AMA FROST taint driver message";
    for (unsigned i = 0; i < 32u; i++) secret[i] = (uint8_t)(0x21u + 5u * i);
    secret[31] &= 0x0F;
    TAINT(secret, sizeof secret);
    ama_error_t rc = ama_frost_keygen_trusted_dealer(2, 3, gpk, shares, secret);
    UNTAINT(&rc, sizeof rc);
    if (rc != AMA_SUCCESS) return 1;
    UNTAINT(gpk, sizeof gpk);
    for (int p = 0; p < 3; p++) UNTAINT(shares + p * AMA_FROST_SHARE_BYTES + 32, 32);
    for (int p = 0; p < 2; p++) {
        rc = ama_frost_round1_commit(nonce[p], comm + p * AMA_FROST_COMMITMENT_BYTES,
                                     shares + p * AMA_FROST_SHARE_BYTES);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        UNTAINT(comm + p * AMA_FROST_COMMITMENT_BYTES, AMA_FROST_COMMITMENT_BYTES);
        TAINT(nonce[p], sizeof nonce[p]);
    }
    static volatile uint8_t sink;
    for (int p = 0; p < 2; p++) {
        rc = ama_frost_round2_sign(sig, message, sizeof message,
                                   shares + p * AMA_FROST_SHARE_BYTES, idx[p], nonce[p],
                                   comm, idx, 2, gpk);
        UNTAINT(&rc, sizeof rc);
        if (rc != AMA_SUCCESS) return 1;
        UNTAINT(sig, sizeof sig);
        sink = (uint8_t)(sink ^ sig[0]);
    }
    return 0;
}
""",
    "api-surface": _TAINT_PRELUDE
    + r"""
/* Every public entry point that takes secret material and that no other
 * taint driver reached (2026-11-22 sweep of include/ama_cryptography.h).
 * Before the declassification points this driver relies on existed, six of
 * these sections failed: Ascon-AEAD128 decrypt (1 report), the DER-encoding
 * ECDSA signers -- P-256 hedged and _ex, secp256k1 -- (4 each), ML-DSA and
 * ML-KEM pubkey_from_privkey / privkey_check (3 and 1 each), every one a
 * branch on a value the call publishes (a returned verdict, or the r and s it
 * encodes) that nothing declassified.  Each section taints only the secret
 * half of its input; a public half (an ML-DSA rho or tr, an ML-KEM ek and
 * H(ek)) is left defined because the library may branch on it. */
#define RC(x)                                                     \
    do {                                                          \
        ama_error_t rc_ = (x);                                    \
        UNTAINT(&rc_, sizeof rc_);                                \
        if (rc_ != AMA_SUCCESS) return 1;                         \
    } while (0)
int main(void) {
    static volatile uint8_t sink;
    uint8_t key[64], out[256], salt[16], msg[48];
    for (unsigned i = 0; i < (unsigned)sizeof key; i++) key[i] = (uint8_t)(0x31u + 7u * i);
    memset(salt, 0x5A, sizeof salt);
    memset(msg, 0x17, sizeof msg);

    /* HMAC over a split message; PBKDF2 over both hashes (password secret). */
    uint8_t pw[40];
    memcpy(pw, key, sizeof pw);
    TAINT(pw, sizeof pw);
    ama_hmac_sha256_2(pw, sizeof pw, msg, 20, msg + 20, 28, out);
    RC(ama_pbkdf2_hmac_sha256(pw, sizeof pw, salt, sizeof salt, 3, out, 70));
    RC(ama_pbkdf2_hmac_sha512(pw, sizeof pw, salt, sizeof salt, 3, out, 130));
    sink = (uint8_t)(sink ^ out[0]);

    /* Ed25519 fixed-base multiple of a secret scalar. */
    {
        uint8_t sc[32];
        memcpy(sc, key, 32);
        sc[31] &= 0x0F;
        TAINT(sc, sizeof sc);
        RC(ama_ed25519_point_from_scalar(out, sc));
        sink = (uint8_t)(sink ^ out[0]);
    }

    /* Ascon-AEAD128 decrypt under a secret key (verify-then-decrypt). */
    {
        uint8_t k[AMA_ASCON_AEAD128_KEY_LEN], n[AMA_ASCON_AEAD128_NONCE_LEN];
        uint8_t ct[48], tag[AMA_ASCON_AEAD128_TAG_LEN], pt[48];
        memcpy(k, key, sizeof k);
        memset(n, 1, sizeof n);
        RC(ama_ascon_aead128_encrypt(k, n, msg, sizeof msg, salt, sizeof salt, ct, tag));
        TAINT(k, sizeof k);
        RC(ama_ascon_aead128_decrypt(k, n, ct, sizeof ct, salt, sizeof salt, tag, pt));
        sink = (uint8_t)(sink ^ pt[0]);
    }

    /* P-256: public key, and the three signers not reached elsewhere. */
    {
        uint8_t d[32], pk[AMA_NISTP_MAX_PUBKEY_BYTES + 1], sig[80], raw[64];
        size_t sl = sizeof sig;
        memcpy(d, key, 32);
        d[0] &= 0x7F;
        TAINT(d, sizeof d);
        RC(ama_nistp_pubkey_from_privkey(AMA_NIST_CURVE_P256, d, pk));
        RC(ama_nistp_ecdsa_sign_hedged(AMA_NIST_CURVE_P256, msg, 32, d, sig, &sl));
        sl = sizeof sig;
        RC(ama_nistp_ecdsa_sign_ex(AMA_NIST_CURVE_P256, msg, 32, d, sig, &sl, 0));
        RC(ama_nistp_ecdsa_sign_raw_ex(AMA_NIST_CURVE_P256, msg, 32, d, raw, 0));
        sink = (uint8_t)(sink ^ sig[0] ^ raw[0]);
    }

    /* secp256k1: compressed public key, and the DER signer. */
    {
        uint8_t d[32], pub[33], sig[AMA_SECP256K1_ECDSA_MAX_SIG_LEN];
        size_t sl = sizeof sig;
        memcpy(d, key, 32);
        d[0] &= 0x7F;
        TAINT(d, sizeof d);
        RC(ama_secp256k1_pubkey_from_privkey(d, pub));
        RC(ama_secp256k1_ecdsa_sign(sig, &sl, msg, d));
        sink = (uint8_t)(sink ^ sig[0] ^ pub[0]);
    }

    /* AES-256 constant-time S-box, key schedule and block cipher. */
    {
        uint8_t k[32], rk[240], blk[16], x = key[3];
        memcpy(k, key, sizeof k);
        TAINT(k, sizeof k);
        TAINT(&x, 1);
        ama_aes256_key_expansion_consttime(k, rk);
        ama_aes256_encrypt_block_consttime(rk, msg, blk);
        sink = (uint8_t)(sink ^ blk[0] ^ ama_aes_sbox_consttime(x));
    }

    /* Agent binding: context derivation and the bound HKDF, authority key
     * secret. */
    {
        ama_agent_binding_t b;
        uint8_t id[AMA_AGENT_INSTANCE_ID_BYTES], prof[AMA_ETHICAL_PROFILE_BYTES];
        uint8_t ak[32], ctx[AMA_AGENT_BINDING_CONTEXT_BYTES], okm[48];
        memset(id, 0x5A, sizeof id);
        memset(prof, 0xA5, sizeof prof);
        memcpy(ak, key + 8, sizeof ak);
        RC(ama_agent_binding_init(&b, AMA_AGENT_LIFETIME_PERSISTENT,
                                  (uint8_t)AMA_AGENT_CAP_DATA_SIGN, id, prof));
        RC(ama_agent_binding_authorize(&b, ak, sizeof ak));
        TAINT(ak, sizeof ak);
        RC(ama_agent_binding_context(&b, ak, sizeof ak, ctx));
        RC(ama_hkdf_agent_bound(&b, ak, sizeof ak, salt, sizeof salt, key, 32, msg, 16, okm,
                                sizeof okm));
        sink = (uint8_t)(sink ^ ctx[0] ^ okm[0]);
    }

    /* ML-DSA-65: hedged signing, then the two private-key checks.  sk =
     * rho || K || tr || s1 || s2 || t0; rho and tr are public. */
    {
        static uint8_t pk[AMA_ML_DSA_65_PUBLIC_KEY_BYTES], sk[AMA_ML_DSA_65_SECRET_KEY_BYTES];
        static uint8_t sig[AMA_ML_DSA_65_SIGNATURE_BYTES];
        size_t sl = sizeof sig;
        uint8_t xi[32];
        memcpy(xi, key, sizeof xi);
        TAINT(xi, sizeof xi);
        RC(ama_ml_dsa_keypair_from_seed(AMA_ML_DSA_65, xi, pk, sk));
        UNTAINT(pk, sizeof pk);
        RC(ama_ml_dsa_sign_hedged(AMA_ML_DSA_65, sig, &sl, msg, sizeof msg, NULL, 0, sk));
        UNTAINT(sig, sizeof sig);
        UNTAINT(sk, 32);
        UNTAINT(sk + 64, 64);
        RC(ama_ml_dsa_pubkey_from_privkey(AMA_ML_DSA_65, sk, pk));
        RC(ama_ml_dsa_privkey_check(AMA_ML_DSA_65, sk));
        sink = (uint8_t)(sink ^ pk[40] ^ sig[0]);
    }

    /* ML-KEM-1024 through the ml_kem_* API: keygen from seed, the two
     * private-key checks, and decapsulation of a rejected ciphertext.
     * dk = s || ek || H(ek) || z; s and z are secret. */
    {
        static uint8_t pk[AMA_ML_KEM_1024_PUBLIC_KEY_BYTES], sk[AMA_ML_KEM_1024_SECRET_KEY_BYTES];
        static uint8_t ct[AMA_ML_KEM_1024_CIPHERTEXT_BYTES];
        uint8_t ss[32], d[32], z[32];
        size_t cl = sizeof ct;
        memcpy(d, key, 32);
        memcpy(z, key + 32, 32);
        TAINT(d, sizeof d);
        TAINT(z, sizeof z);
        RC(ama_ml_kem_keypair_from_seed(AMA_ML_KEM_1024, d, z, pk, sizeof pk, sk, sizeof sk));
        UNTAINT(pk, sizeof pk);
        UNTAINT(sk + 1536, sizeof sk - 1536 - 32);
        RC(ama_ml_kem_pubkey_from_privkey(AMA_ML_KEM_1024, sk, sizeof sk, pk, sizeof pk));
        RC(ama_ml_kem_privkey_check(AMA_ML_KEM_1024, sk, sizeof sk));
        RC(ama_ml_kem_encapsulate(AMA_ML_KEM_1024, pk, sizeof pk, ct, &cl, ss, sizeof ss));
        UNTAINT(ct, sizeof ct);
        ct[5] ^= 1u;
        RC(ama_ml_kem_decapsulate(AMA_ML_KEM_1024, ct, cl, sk, sizeof sk, ss, sizeof ss));
        sink = (uint8_t)(sink ^ ss[0]);
    }

    /* SLH-DSA-SHA2-256f key generation from a secret SK.seed and SK.prf. */
    {
        uint8_t pk[64], sk[128], sks[32], skp[32], pks[32];
        memcpy(sks, key, 32);
        memcpy(skp, key + 32, 32);
        memset(pks, 3, sizeof pks);
        TAINT(sks, sizeof sks);
        TAINT(skp, sizeof skp);
        RC(ama_slhdsa_keygen_from_seed(AMA_SLHDSA_SHA2_256F, sks, skp, pks, pk, sk));
        sink = (uint8_t)(sink ^ pk[40]);
    }
    return 0;
}
""",
}

#: Targets that have a taint driver and NO instruction-count driver, each with
#: the reason a count cannot be the blocking instrument.  A count target
#: demands that every key class retire the same instructions; for these the
#: standard itself makes the work vary with published values, so a correct
#: implementation would fail it.  Taint asks the question that remains -- does
#: any branch, conditional move or address depend on a value that is NOT
#: published -- and answers it without a threshold.  ``main`` refuses to run
#: one of these without ``--taint`` rather than falling back to anything.
_TAINT_ONLY: dict[str, str] = {
    "api-surface": (
        "A union of entry points that do different work on published values by "
        "construction: ML-DSA key generation (RejBoundedPoly and ExpandA consume "
        "a seed-dependent number of XOF bytes), DER signature encoding (its "
        "length follows the leading zero octets of r and s), and PBKDF2, HMAC "
        "and HKDF over lengths a count would conflate with the key. The taint "
        "driver checks that nothing unpublished decides a branch or an address."
    ),
    "ml-dsa-sign": (
        "ML-DSA signing is a rejection-sampling loop (FIPS 204 Algorithm 7): the "
        "number of attempts, and so the instruction count, varies with the key "
        "and message by construction, and key generation's RejBoundedPoly and "
        "ExpandA consume a seed-dependent number of XOF bytes. FIPS 204 sec. "
        "3.6.1 note 3 places that timing in the message, not the private key. "
        "The taint driver checks that nothing else -- no coefficient, no "
        "rejected candidate's value -- decides a branch or an address."
    ),
    "frost-sign": (
        "FROST binding factors rho_i = H(i, msg, commitments, group public key) "
        "are public, but the group public key is the image of the secret, so "
        "every key class has different binding factors, and rho_i * E_i is "
        "computed by the variable-time public-point multiply "
        "(ama_ed25519_scalarmult_public): measured, the classes retire 69,544 "
        "(gcc 13) and 85,028 (clang 18) different instructions with the "
        "nonces and commitments held fixed, all of it in that public "
        "arithmetic. The taint driver checks that no secret -- share or "
        "nonce -- decides a branch or an address."
    ),
    "ml-kem-keygen": (
        "ML-KEM key generation expands A by rejection sampling (SampleNTT, FIPS "
        "203 Algorithm 7) from rho, which derives from the seed d, so two key "
        "classes consume different numbers of XOF bytes and retire different "
        "counts by construction; rho is published in the encapsulation key. "
        "The taint driver checks that nothing else derived from d, z or the "
        "encapsulation randomness m decides a branch or an address."
    ),
    "slhdsa-sign": (
        "SLH-DSA signing does a different amount of work per (key, message) BY "
        "CONSTRUCTION: WOTS+ chain lengths are the base-w digits of the FORS "
        "public key and of each XMSS root, which derive from SK.seed, so no two "
        "key classes retire the same count (the callgrind spread is recorded "
        "in tests/c/test_dudect.c). Every such value is published in the signature; the taint "
        "driver checks that nothing else decides a branch or an address."
    ),
}

_TAINT_REPORT_RE = re.compile(
    r"^==\d+== (Conditional jump or move depends on uninitialised value|"
    r"Use of uninitialised value|Syscall param .* uninitialised|"
    r"Invalid (read|write)|Jump to the invalid address)"
)


#: Dispatch slot to pin for this run, or None to let the dispatcher choose.
#:
#: KCT-3.  Every deterministic lane measured whatever the dispatcher selected
#: on the runner, which on x86 CI is the AVX2 Keccak and the AVX2 Kyber NTT.
#: The SCALAR implementations -- the ones a pre-AVX2 host, a container with
#: AVX2 masked off, or an AMA_DISPATCH_NO_*_AVX2 opt-out actually runs -- were
#: never measured by these gates at all, and the BMI/MULX tier could not be
#: selected from here either.  `--dispatch-only <slot>` pins the tier through
#: the dispatcher's own AMA_DISPATCH_ONLY contract, so a lane can state which
#: implementation its numbers describe instead of inheriting the host's.
_DISPATCH_ONLY: Optional[str] = None

#: Select the MULX+ADX kernels Valgrind's CPUID hides (``--assume-adx``).
#: Valgrind 3.22 executes ADCX/ADOX but reports CPUID ADX clear, so the X25519
#: MULX ladder and the P-curve MULX Montgomery multiply -- what production runs
#: on every ADX-capable x86-64 CPU -- were never selected under any Valgrind
#: lane.  The AMA_TESTING_MODE archive honours AMA_TESTING_ASSUME_ADX=1 (see
#: detect_x86_features in src/c/ama_cpuid.c); the run is trusted only when the
#: library confirms it.
_ASSUME_ADX: bool = False

#: The library's confirmation, and its refusal, of AMA_TESTING_ASSUME_ADX=1.
_ASSUME_ADX_HONOURED = "AMA_TESTING_ASSUME_ADX=1 honored"
_ASSUME_ADX_REFUSED = "AMA_TESTING_ASSUME_ADX=1 refused"


#: The dispatcher's own refusal line for an unrecognised AMA_DISPATCH_ONLY.
#: Matched rather than parsed: it is the dispatcher that decides which names
#: exist, and duplicating that list here would go stale.
_DISPATCH_ONLY_REFUSED = "ERROR: AMA_DISPATCH_ONLY="

#: The dispatcher's own confirmation that a pin took, printed under
#: AMA_DISPATCH_VERBOSE=1 (which the wiring probe sets) by
#: ``dispatch_init_internal`` in src/c/dispatch/ama_dispatch.c:
#: ``[AMA Dispatch] AMA_DISPATCH_ONLY='<slot>' honored — every other slot is
#: scalar fallback.``  ``{slot}`` is the resolved label, which for every entry
#: in the dispatcher's inventory is the name that was asked for.
_DISPATCH_ONLY_HONOURED = "AMA_DISPATCH_ONLY='{slot}' honored"


def _dispatch_pin_was_honoured(wiring: list[str]) -> Optional[str]:
    """None when the dispatcher CONFIRMED the pin, else why it cannot be trusted.

    Without this the flag was decorative in the worst way: an unrecognised
    slot name left EVERY kernel at its scalar fallback and the gate reported
    a clean PASS, so a lane could claim to measure a tier it never selected.

    The confirmation is required, not merely the absence of a refusal.  The
    first version returned None unless it saw the refusal line, so a wiring
    probe that printed nothing at all — valgrind unable to start the driver,
    the probe's OSError path, a library built without the verbose lines —
    passed as "honoured", which is not what ``--dispatch-only``'s help says
    ("The run FAILS if the dispatcher does not report the pin as honoured").
    """
    if _ASSUME_ADX:
        for line in wiring:
            if _ASSUME_ADX_REFUSED in line:
                return line
        if not any(_ASSUME_ADX_HONOURED in line for line in wiring):
            return (
                f"the library never reported {_ASSUME_ADX_HONOURED!r}: the archive "
                f"is not an AMA_TESTING_MODE build, or the target never read CPUID, "
                f"so the MULX+ADX kernels were not selected"
            )
    if _DISPATCH_ONLY is None:
        return None
    for line in wiring:
        if _DISPATCH_ONLY_REFUSED in line:
            return line
    honoured = _DISPATCH_ONLY_HONOURED.format(slot=_DISPATCH_ONLY)
    if any(honoured in line for line in wiring):
        return None
    if not wiring:
        # Measured on this tree: `--target consttime --dispatch-only
        # kyber-ntt-avx2` probes 0 lines — the target never initialises the
        # dispatcher — and the previous revision printed PASSED (exit 0)
        # for a tier nothing selected.
        return (
            f"the dispatcher never reported {honoured!r}: the wiring probe "
            f"returned 0 dispatch line(s) — the target never initialised the "
            f"dispatcher (a scalar-only target has no tier to pin), or the "
            f"probe could not run — so the pin was not exercised"
        )
    return (
        f"the dispatcher never reported {honoured!r}: the wiring probe returned "
        f"{len(wiring)} dispatch line(s) and none confirms the pin, so which "
        f"tier this run measured is unknown"
    )


#: Kernels a target exists to measure: by dispatcher pin (``None`` is "as
#: dispatched") and by ISA.  A run of such a target is INCONCLUSIVE unless
#: every kernel named for its pin executed, in each lane by that lane's own
#: evidence: callgrind's per-function record in the count lane, a callgrind
#: replay of the same driver in the taint lane, and a site where the secret
#: was consumed in ``tools/check_ct_operand.py``.
#:
#: The dispatcher confirming a pin (:func:`_dispatch_pin_was_honoured`) says
#: which function it WIRED.  It says nothing about whether the workload
#: reached it, and that is the gap this closes: ``aead-bulk`` ran 256-byte
#: messages, below the 512 bytes at which ``chacha20_xor`` enters the x8
#: kernel, so its count and taint lanes passed over the scalar ChaCha20 while
#: naming the AVX2 and NEON kernels (Copilot review, 2026-11-08).  The operand
#: gate was given the check then; these two lanes were not until 2026-11-10.
#:
#: As dispatched, only the ChaCha20 kernel is named on x86-64: which AES-GCM
#: tier the dispatcher selects depends on the CPUID Valgrind reports (AES-NI
#: here, VAES on a host and release that expose it), and the pinned run names
#: that tier instead.  Measured 2026-11-10, x86-64 under Valgrind 3.22, both
#: drivers: as dispatched ``ama_chacha20_block_x8_avx2`` and the two
#: ``ama_aes256_gcm_*_avx2`` functions execute; pinned to ``aes-gcm-aesni``
#: the two GCM functions do and no x8 ChaCha20 does, because every other slot
#: is left at its scalar fallback.
#:
#: On AArch64 the NEON x8 entry point is two calls to the x4 kernel and
#: consumes nothing itself (CI's first AArch64 operand run with the check,
#: 4831936, found no site in ``ama_chacha20_block_x8_neon``), so the x4 kernel
#: is the one named.
_REQUIRED_KERNELS: dict[str, dict[Optional[str], dict[str, tuple[str, ...]]]] = {
    "aead-bulk": {
        None: {
            "x86_64": ("ama_chacha20_block_x8_avx2",),
            "aarch64": ("ama_chacha20_block_x4_neon",),
        },
        "aes-gcm-aesni": {
            "x86_64": ("ama_aes256_gcm_encrypt_avx2", "ama_aes256_gcm_decrypt_avx2"),
        },
    },
}

#: The MULX+ADX kernels ``--assume-adx`` exists to select, by target.  A run
#: under that flag is INCONCLUSIVE unless every kernel named for its target
#: executed, by the same function record :data:`_REQUIRED_KERNELS` is held
#: to, and a target with no row here cannot be run under the flag at all.
#:
#: The library's "AMA_TESTING_ASSUME_ADX=1 honored" line
#: (:func:`_dispatch_pin_was_honoured`) is a statement about CPUID.  It says
#: nothing about which code the workload then ran, and until 2026-12-04 it was
#: all these two lanes asked: ``--target kyber-decaps --taint --assume-adx``,
#: a target with no MULX kernel anywhere in its path, printed the honoured
#: line and PASSED, where ``tools/check_ct_operand.py`` on the same target and
#: flag is INCONCLUSIVE ("no MULX instruction consumed the secret").  So a
#: change that stopped X25519 or P-256 from reaching its MULX kernel would
#: have left both lanes green over the portable path.
#:
#: Measured 2026-12-04 (x86-64, Valgrind 3.22, gcc 13.3, both lanes' drivers,
#: under callgrind): with the flag ``x25519`` executes both
#: ``ama_x25519_fe64_*_mulx`` functions and ``nistp-ecdsa`` executes
#: ``ama_nistp_mont_mul4_mulx``; without it neither target executes any
#: function with "mulx" in its name.  The P-curve kernel is the four-limb
#: Montgomery multiply, which is P-256's; P-384 and P-521 have no MULX kernel.
_ASSUME_ADX_KERNELS: dict[str, tuple[str, ...]] = {
    "x25519": ("ama_x25519_fe64_mul_mulx", "ama_x25519_fe64_sq_mulx"),
    "nistp-ecdsa": ("ama_nistp_mont_mul4_mulx",),
}


def needs_function_record(target: str) -> bool:
    """Whether a run of ``target`` is judged on which functions executed."""
    return _ASSUME_ADX or required_kernels(target, _DISPATCH_ONLY, host_isa()) != ()


def host_isa() -> str:
    """This host's ISA as :data:`_REQUIRED_KERNELS` spells it."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    return machine


def required_kernels(target: str, pin: Optional[str], isa: str) -> Optional[tuple[str, ...]]:
    """The kernels a run of ``target`` under ``pin`` must reach on ``isa``.

    ``()`` for a target that names none.  ``None`` for a target that names
    kernels and has no row for this pin: such a run has stated which tier it
    measures and nothing can say whether it reached it, so the caller must
    refuse the run and not treat the missing row as nothing to check.
    """
    rows = _REQUIRED_KERNELS.get(target)
    if rows is None:
        return ()
    if pin not in rows:
        return None
    return rows[pin].get(isa, ())


_CALLGRIND_FUNCTION = re.compile(r"^c?fn=\(\d+\) (\S+)", re.MULTILINE)


def executed_functions(profile: Path) -> set[str]:
    """Every function a callgrind profile records as having run.

    Callgrind writes a name once, where the function first appears as the
    subject (``fn=``) or the callee (``cfn=``) of a cost line, and writes
    neither for a function that never executed.  A ``'N`` suffix marks a
    recursion level, not another function.
    """
    text = profile.read_text(encoding="utf-8", errors="replace")
    return {name.split("'", 1)[0] for name in _CALLGRIND_FUNCTION.findall(text)}


def _replay_functions(driver: Path, workdir: Path) -> Optional[set[str]]:
    """The functions ``driver`` executes, from one more run under callgrind.

    For the taint lane, whose own run is under Memcheck and records no
    functions.  The driver, its arguments and its environment are the same,
    and Memcheck's client requests are no-ops under any other tool, so the
    replay takes the path the taint run took.
    """
    profile = workdir / "replay.callgrind.out"
    proc = subprocess.run(
        ["valgrind", "--tool=callgrind", f"--callgrind-out-file={profile}", str(driver)],
        capture_output=True,
        text=True,
        check=False,
        env=_driver_env(),
    )
    if proc.returncode != 0 or not profile.is_file():
        return None
    return executed_functions(profile)


def _kernels_refusal(target: str, executed: Optional[set[str]]) -> Optional[str]:
    """Why this run did not measure the kernels it exists for, or ``None``."""
    required = required_kernels(target, _DISPATCH_ONLY, host_isa())
    if required is None:
        return (
            f"{target!r} names the kernels it measures, and none for "
            f"--dispatch-only={_DISPATCH_ONLY!r}: add the row to _REQUIRED_KERNELS "
            "with the kernel that pin selects."
        )
    if _ASSUME_ADX:
        assumed = _ASSUME_ADX_KERNELS.get(target)
        if assumed is None:
            return (
                f"--assume-adx selects the MULX+ADX kernels, and {target!r} names none in "
                "_ASSUME_ADX_KERNELS: nothing can show this run measured one. Add the row "
                "with the kernel the target reaches under the flag, or drop the flag."
            )
        required = required + assumed
    if not required:
        return None
    if executed is None:
        return (
            "the function record of the run could not be read, so nothing shows which kernel ran."
        )
    missing = [kernel for kernel in required if kernel not in executed]
    if missing:
        return (
            f"the kernel(s) this target exists to measure did not execute: "
            f"{', '.join(missing)}. Either the workload no longer reaches them or the "
            "dispatcher did not wire them, and the verdict would describe whatever ran "
            "in their place."
        )
    return None


def _driver_env() -> dict[str, str]:
    """The environment every driver invocation runs under.

    One place, so the auto-tune opt-out and any --dispatch-only pin cannot
    drift between the callgrind path, the taint path and the wiring probe --
    which is how the AVX2-only coverage went unnoticed.
    """
    env = dict(os.environ)
    env["AMA_DISPATCH_NO_AUTOTUNE"] = "1"
    env[_STACK_PAD_VARIABLE] = "x" * _STACK_OFFSET
    if _DISPATCH_ONLY is not None:
        env["AMA_DISPATCH_ONLY"] = _DISPATCH_ONLY
    if _ASSUME_ADX:
        env["AMA_TESTING_ASSUME_ADX"] = "1"
    return env


#: The longest run of guest instructions Valgrind translates as one
#: superblock on an AArch64 host (``--vex-guest-max-insns``; its own default
#: is 50), for the Memcheck run below and for the operand gate's tool run
#: (tools/check_ct_operand.py ``run_tool``).
#:
#: Valgrind's AArch64 back end reaches a spilled 128-bit register with
#: ``ADD x9, x21, #imm12``, so it can spill a vector only into the first 4,096
#: bytes of its register block (VEX ``host_arm64_defs.c``, ``genSpill_ARM64``:
#: ``vassert(offsetB < 4096)``; a 64-bit float may go to 32,768).  The guest
#: state and its two shadows take the first 2,784 of those, which leaves 82
#: vector slots, shared with every integer temporary, for one superblock.
#: Memcheck with origin tracking keeps a value, a definedness shadow and an
#: origin for each live vector, and a superblock of fifty NEON instructions
#: that keeps most of the register file live does not fit: clang 18.1.3's
#: ``ama_dilithium_invntt_neon`` aborted Valgrind 3.22 with that assertion
#: (dudect.yml ``secret-operand-check-arm64``, job 145903748599 on
#: ``f2275a3``), and the gate reported INCONCLUSIVE for ``ml-dsa-sign`` and
#: ``api-surface`` because its instrument could not run, not because it saw
#: anything.
#:
#: The bound changes how much Valgrind translates at a time and nothing
#: about what either tool tracks: a shadow is propagated per IR statement and
#: carried between superblocks in the shadow guest state, so a branch on a
#: tainted value is reported at any superblock length, and the taint canary
#: runs under this same command line and must still be reported.  How 12 was
#: chosen is measured, and docs/constant-time-testing.md ("What Valgrind can
#: translate on AArch64") records the method and the figures: of the lengths
#: tried it is the longest at which the densest superblock of four AArch64
#: builds of the whole library needs under half of those 82 slots.
_VALGRIND_AARCH64_GUEST_MAX_INSNS = 12

#: What Valgrind prints when a superblock needs a vector spill slot its
#: AArch64 back end cannot address.  Matched so the failure is named for what
#: it is: the instrument stopping, with the setting that governs it.
_VEX_VECTOR_SPILL_ABORT = re.compile(r"genSpill_ARM64\): Assertion `offsetB < 4096' failed")


def valgrind_translation_args(isa: str) -> list[str]:
    """Options that decide whether Valgrind can translate the driver on ``isa``.

    Empty on x86-64, whose back end addresses the whole spill area and whose
    command lines are the ones every x86-64 figure in this tree was measured
    under.
    """
    if isa == "aarch64":
        return [f"--vex-guest-max-insns={_VALGRIND_AARCH64_GUEST_MAX_INSNS}"]
    return []


def vex_spill_abort_note(log: str) -> Optional[str]:
    """What to say about a Valgrind log that holds the back end's abort, or None."""
    if not _VEX_VECTOR_SPILL_ABORT.search(log):
        return None
    return (
        "  That is Valgrind stopping, not the driver: a superblock needed a vector "
        "spill slot its AArch64 back end cannot address.  Nothing was measured.  "
        "_VALGRIND_AARCH64_GUEST_MAX_INSNS (tools/check_ghash_constant_time.py) bounds "
        "the superblock; docs/constant-time-testing.md says how its value was measured."
    )


def _run_taint(driver: Path, workdir: Path) -> Optional[tuple[int, str]]:
    """Run the taint driver under Memcheck; return (report count, stderr)."""
    env = _driver_env()
    proc = subprocess.run(
        [
            "valgrind",
            "--tool=memcheck",
            "-q",
            "--undef-value-errors=yes",
            "--track-origins=yes",
            "--error-exitcode=99",
            "--num-callers=12",
            *valgrind_translation_args(host_isa()),
            f"--log-file={workdir / 'memcheck.log'}",
            str(driver),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    log = (
        (workdir / "memcheck.log").read_text(encoding="utf-8", errors="replace")
        if (workdir / "memcheck.log").is_file()
        else ""
    )
    if proc.returncode not in (0, 99):
        print(
            f"  driver exited {proc.returncode} — the measured workload did not "
            "run to completion.\n" + log[-2000:],
            file=sys.stderr,
        )
        note = vex_spill_abort_note(log)
        if note is not None:
            print(note, file=sys.stderr)
        return None
    reports = sum(1 for line in log.splitlines() if _TAINT_REPORT_RE.match(line))
    if proc.returncode == 99 and reports == 0:
        # Memcheck said "errors" but none of the shapes above matched: report
        # the log rather than a false clean.
        reports = 1
    return reports, log


#: The taint lane's positive control.  A clean Memcheck run is evidence only
#: if Memcheck would have reported a branch on the secret had there been one,
#: and a zero count is exactly what a broken instrument produces: a TAINT
#: macro that marks nothing, a Valgrind that tracks no definedness, a log that
#: is written somewhere else.  So before a driver's clean run is accepted, this
#: program -- the same prelude, the same compiler, the same library, the same
#: Memcheck command line -- branches on a value the library derived from a
#: tainted byte, and must be reported.  If it is not, the run is
#: INCONCLUSIVE, never a pass.
_TAINT_CANARY = _TAINT_PRELUDE + r"""
int main(void) {
    uint8_t secret[4] = {1, 2, 3, 4}, known[4] = {1, 2, 3, 4};
    static volatile int sink;
    TAINT(secret, sizeof secret);
    if (ama_consttime_memcmp(secret, known, sizeof secret) != 0) sink++;
    return 0;
}
"""


def taint_canary_reports(lib: Path, include: Path, cc: str, workdir: Path) -> Optional[int]:
    """Reports Memcheck makes on :data:`_TAINT_CANARY`, or None if it could not run."""
    canary_dir = workdir / "canary"
    canary_dir.mkdir(exist_ok=True)
    driver, _ = build_driver(_TAINT_CANARY, lib, include, cc, canary_dir)
    if driver is None:
        return None
    result = _run_taint(driver, canary_dir)
    return None if result is None else result[0]


_HKDF_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* HKDF with the INPUT KEYING MATERIAL as the class variable, through every
 * construction the library ships: ama_hkdf (SHA3-256) and HKDF over
 * HMAC-SHA-256/-384/-512.  The hybrid KEM combiner, the agent binding and
 * every key schedule in ama_cryptography derive keys through these, and no
 * deterministic instrument measured them on their own before.  Salt, info
 * and lengths are FIXED: they feed the block count for a legitimate reason.
 * A 300-byte IKM covers a multi-block HMAC message; HMAC's
 * longer-than-a-block KEY path (the key hashed first) is reached by calling
 * each HMAC directly with that 300-byte buffer as the key, since in HKDF the
 * IKM is the message and the keys are the salt and the digest-sized PRK.
 * Invariant by construction: cross-class delta 0, noise floor 0. */
int main(int argc, char **argv) {
    uint8_t ikm[64], okm[96], salt[32], info[24];
    static uint8_t big[300];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    for (unsigned i = 0; i < (unsigned)sizeof ikm; i++)
        ikm[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    for (unsigned i = 0; i < (unsigned)sizeof big; i++)
        big[i] = (uint8_t)(fill * 29u + i * 151u);
    memset(salt, 0x5A, sizeof salt);
    memset(info, 0x0F, sizeof info);

    static volatile uint8_t sink;
    for (int i = 0; i < 50; i++) {
        if (ama_hkdf(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm, sizeof okm)
            != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ okm[0]);
        if (ama_hkdf_sha256(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm,
                            sizeof okm) != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ okm[0]);
        if (ama_hkdf_sha384(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm,
                            sizeof okm) != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ okm[0]);
        if (ama_hkdf_sha512(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, okm,
                            sizeof okm) != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ okm[0]);
        if (ama_hkdf_sha256(NULL, 0, big, sizeof big, NULL, 0, okm, 32) != AMA_SUCCESS)
            return 1;
        sink = (uint8_t)(sink ^ okm[0]);
        ama_hmac_sha256(big, sizeof big, info, sizeof info, okm);
        sink = (uint8_t)(sink ^ okm[0]);
        if (ama_hmac_sha3_256(big, sizeof big, info, sizeof info, okm) != AMA_SUCCESS)
            return 1;
        sink = (uint8_t)(sink ^ okm[0]);
        if (ama_hmac_sha384(big, sizeof big, info, sizeof info, okm) != AMA_SUCCESS)
            return 1;
        sink = (uint8_t)(sink ^ okm[0]);
        if (ama_hmac_sha512(big, sizeof big, info, sizeof info, okm) != AMA_SUCCESS)
            return 1;
        sink = (uint8_t)(sink ^ okm[0]);
    }
    return 0;
}
"""

_AEAD_BULK_DRIVER = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdint.h>
#include <string.h>
#include "ama_cryptography.h"

/* AES-256-GCM and ChaCha20-Poly1305 over a 768-byte message, encrypt and
 * decrypt, with the KEY as the class variable, on whatever tier the
 * dispatcher selects.  768: chacha20_xor enters the x8 kernel only at 512
 * bytes or more, so a 256-byte message never ran it; 768 is one x8 call and
 * four scalar-tail blocks.  On whatever tier the
 * dispatcher selects.  The ghash and aead-verify targets force the scalar
 * AES (ama_test_force_aes_gcm_scalar) and run no bulk ChaCha, so the AES-NI
 * + PCLMULQDQ GCM kernel and the AVX2 ChaCha20 x8 kernel -- the code nearly
 * every x86-64 host runs -- were measured by no deterministic instrument.
 * CI runs this target as dispatched and again pinned with --dispatch-only
 * aes-gcm-aesni, which the dispatcher must confirm.  Nonce, AAD and message
 * are FIXED: the question is whether the key changes the instruction
 * stream.  Cross-class delta 0. */
int main(int argc, char **argv) {
    uint8_t key[32], nonce[12], aad[32], tag[16];
    static uint8_t pt[768], ct[768], back[768];
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    for (unsigned i = 0; i < (unsigned)sizeof key; i++)
        key[i] = (uint8_t)(fill * 31u + i * 167u + i * i * 13u);
    memset(nonce, 0x24, sizeof nonce);
    memset(aad, 0x7B, sizeof aad);
    for (unsigned i = 0; i < (unsigned)sizeof pt; i++) pt[i] = (uint8_t)(i * 7u + 1u);

    static volatile uint8_t sink;
    for (int i = 0; i < 100; i++) {
        if (ama_aes256_gcm_encrypt(key, nonce, pt, sizeof pt, aad, sizeof aad, ct, tag)
            != AMA_SUCCESS) return 1;
        if (ama_aes256_gcm_decrypt(key, nonce, ct, sizeof ct, aad, sizeof aad, tag, back)
            != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ back[0] ^ tag[0]);
        if (ama_chacha20poly1305_encrypt(key, nonce, pt, sizeof pt, aad, sizeof aad, ct, tag)
            != AMA_SUCCESS) return 1;
        if (ama_chacha20poly1305_decrypt(key, nonce, ct, sizeof ct, aad, sizeof aad, tag, back)
            != AMA_SUCCESS) return 1;
        sink = (uint8_t)(sink ^ back[0] ^ tag[0]);
    }
    return 0;
}
"""


_DRIVERS = {
    "ghash": _DRIVER,
    "ecdsa": _ECDSA_DRIVER,
    "consttime": _CONSTTIME_DRIVER,
    "aead-verify": _AEAD_VERIFY_DRIVER,
    "ascon-hash": _ASCON_HASH_DRIVER,
    "ascon-encrypt": _ASCON_ENCRYPT_DRIVER,
    "agent-binding": _AGENT_BINDING_DRIVER,
    "argon2id-verify": _ARGON2ID_VERIFY_DRIVER,
    "kyber-decaps": _KYBER_DECAPS_DRIVER,
    "sha3-256": _SHA3_256_DRIVER,
    "ed25519-sign": _ED25519_SIGN_DRIVER,
    "ed25519-sign-sse2fold": _ED25519_SIGN_SSE2FOLD_DRIVER,
    "ed25519-sign-expanded": _ED25519_SIGN_EXPANDED_DRIVER,
    "nistp-ecdsa": _NISTP_ECDSA_DRIVER,
    "x25519": _X25519_DRIVER,
    "x25519-batch": _X25519_BATCH_DRIVER,
    "secp256k1-scalarmult": _SECP256K1_SCALARMULT_DRIVER,
    "consttime-lookup": _CONSTTIME_LOOKUP_DRIVER,
    "consttime-swap": _CONSTTIME_SWAP_DRIVER,
    "consttime-copy": _CONSTTIME_COPY_DRIVER,
    "secure-memzero": _SECURE_MEMZERO_DRIVER,
    "base64": _BASE64_DRIVER,
    "secp256k1-seckey": _SECP256K1_SECKEY_DRIVER,
    "hkdf": _HKDF_DRIVER,
    "aead-bulk": _AEAD_BULK_DRIVER,
}


#: Standalone program that asks the library under test whether it was compiled
#: with optimization.  Kept separate from the measurement drivers so every
#: target gets the guard without ten copies of the same declaration.
_OPT_PROBE = r"""
/* Generated by tools/check_ghash_constant_time.py — do not edit. */
#include <stdio.h>

/* AMA_TESTING_MODE export from src/c/ama_consttime.c; declared in
 * src/c/internal/ama_testing_exports.h, which is not on this driver's
 * include path.  Same convention as ama_test_force_aes_gcm_scalar above. */
int ama_build_optimization_probe(void);

int main(void) {
    printf("%d\n", ama_build_optimization_probe());
    return 0;
}
"""


#: The four callgrind figures this tool compares across classes.
#:
#: Instruction counts alone cannot see a secret-dependent *memory access*: a
#: table lookup indexed by a secret retires exactly the same instructions
#: whichever entry it touches, and that is the AES S-box leak in its classic
#: form.  The data-reference count catches a differing NUMBER of accesses; the
#: two miss counts catch differing ADDRESSES, because a different address
#: stream through a fixed cache produces a different miss count.  All four are
#: simulated, so all four are deterministic — no statistics, no quiet machine.
_METRICS = {
    "I refs": re.compile(r"I\s+refs:\s+([\d,]+)"),
    "D refs": re.compile(r"D\s+refs:\s+([\d,]+)"),
    "D1 misses": re.compile(r"D1\s+misses:\s+([\d,]+)"),
    "LLd misses": re.compile(r"LLd\s+misses:\s+([\d,]+)"),
}

#: Metrics counted in operations, which a legitimately public-data-dependent
#: step can move (DER encoding of r and s in the ecdsa target).  They share the
#: per-target threshold.
_COUNT_METRICS = ("I refs", "D refs")

#: Cache geometry, PINNED.  Callgrind otherwise reads the host's cache
#: configuration out of CPUID, which makes every miss figure a property of the
#: runner rather than of the code — and a number quoted as evidence that only
#: reproduces on one CPU model is not evidence.  Pinning a plain 32 KiB 8-way
#: L1 / 8 MiB 16-way LL takes the CPU out of the miss counts.  The verdict
#: never depended on the geometry (a delta between two classes on one host is
#: a delta whatever the cache), but the published numbers do, and those are
#: what a reader checks.
#:
#: (Corrected 2026-12-06.  This said the pinning "makes the miss counts
#: reproducible anywhere the tool runs".  It does not: they also move with
#: where the driver's stack starts, which is the length of the environment
#: and of the driver's path, and until that date the VERDICT moved with it
#: for one target.  See _STACK_OFFSETS.)
_CACHE_GEOMETRY = ("--I1=32768,8,64", "--D1=32768,8,64", "--LL=8388608,16,64")


#: Where the driver's stack starts, SWEPT.  The geometry above is pinned so
#: that a miss count is a property of the code and not of the runner's CPU.
#: One thing was still the runner's: a process's stack begins below its
#: environment and argument strings, so how many bytes of environment a job
#: happens to have decides which bytes of the driver's frame share a 64-byte
#: cache line.  A driver that hands its two classes two different stack
#: buffers then has a miss count that depends on the class at some alignments
#: and not at others, with the instruction and data-reference counts equal.
#:
#: Measured 2026-12-06.  ``argon2id-verify`` compared ``tag_good`` for one
#: class and ``tag_bad`` for the others, two adjacent 32-byte arrays.  It
#: passed on ``f2275a3`` and failed on ``3a7bd9a`` (dudect.yml ``Scalar
#: AES-GCM instruction-count invariance``, job 145941029524: 2,601 D1 misses
#: against 2,605, reproduced in reverse order), a commit that changed neither
#: the library nor the driver.  On one host and one gcc 13.3 archive, 0, 16,
#: 32 and 48 bytes of added environment gave PASS, FAIL by 24, FAIL by 24,
#: PASS.  The other twenty-four targets were equal at all four, on that
#: archive and on a clang 18.1 one, among them two more drivers of the same
#: two-buffer shape (``aead-verify``, ``agent-binding``) and one that chose
#: the source of its staging copy by class (``kyber-decaps``): confounded,
#: and not visibly so.  All four now give both classes one object, changed in
#: place by a mask.
#:
#: So every class is measured at each of these starts, and one breach at any
#: of them is the verdict.  Sixteen bytes is the stack's alignment on x86-64
#: and on AArch64, so the four values are the four positions a frame can take
#: within a 64-byte line: whatever the runner's environment is, the same four
#: alignments are measured, and the verdict no longer depends on it.  What
#: this does not cover is the cache SET a line falls in, which is the stack's
#: position modulo 4,096 against the heap's and the image's: that is sampled
#: at four points of 256, not swept.
_STACK_OFFSETS = (0, 16, 32, 48)

#: The environment variable whose value is the padding.  It is set at every
#: offset, empty at 0, so the environment has the same number of entries each
#: time and only the length of one of them moves.
_STACK_PAD_VARIABLE = "AMA_CT_STACK_PAD"

#: The offset the next driver run starts at; main() walks _STACK_OFFSETS and
#: _driver_env() reads it, as it reads the dispatch pin.
_STACK_OFFSET = 0


def _limit_for(metric: str, count_threshold: int) -> int:
    """The limit that applies to one metric: the per-target count threshold
    for instruction and data-reference counts, MISS_THRESHOLD for the two
    cache-miss metrics.  Factored out because the sweep, the confirmation
    sweep and the report must all apply the SAME rule; three transcriptions of
    a threshold is how a gate ends up enforcing three different things."""
    return count_threshold if metric in _COUNT_METRICS else MISS_THRESHOLD


#: Miss-count threshold.  Zero, and that is measured rather than aspirational:
#: across all twenty-five targets at gcc 13 -O3 and clang 18 -O3, every
#: cross-class miss delta and every same-class noise floor is exactly 0.  (An
#: earlier revision of this note said "all ten targets" and cited ecdsa as
#: "the one target with a legitimate public-data spread ... 24 instructions
#: and 8 data references".  Both were stale: the inventory is twenty-five, and
#: ecdsa's spread went to zero when the target moved to
#: `ama_secp256k1_ecdsa_sign_raw`.)  A non-zero delta here means the two
#: classes walked different addresses, which is the finding this metric exists
#: to make — so there is no benign band to reserve.
MISS_THRESHOLD = 0


def _dispatch_wiring(driver: Path) -> list[str]:
    """The kernel wiring these counts were taken against, as the library reports it.

    A count is only evidence about the code it actually executed.  Because the
    dispatch table picks between a SIMD and a scalar kernel for the same slot,
    a report that does not name the wiring leaves the reader unable to tell
    which of the two the delta covers — and before `AMA_DISPATCH_NO_AUTOTUNE`
    was set above, that choice was made by a wall-clock benchmark of whatever
    machine happened to run the gate.  So the wiring is printed beside the
    counts rather than assumed.

    Run UNDER VALGRIND, which is not incidental.  Valgrind emulates CPUID and
    reports only the ISA extensions it implements, so a capability the host has
    and Valgrind does not is invisible to the dispatcher inside the
    measurement.  Measured on an AVX-512 host: natively the library reports
    ``AVX2=1 AVX-512F=1 AVX-512-Keccak=1``, and under callgrind the same binary
    reports ``AVX2=1 AVX-512F=0 AVX-512-Keccak=0``.  This function used to run
    the driver natively and print that first line beside counts taken with the
    second, i.e. it named a wiring the numbers did not cover — the exact defect
    its own docstring says it exists to prevent.

    The consequence is worth stating rather than hiding, because it bounds what
    this gate can claim: with ``-DAMA_ENABLE_AVX512=ON`` the library wires
    ``keccak_f1600_x4`` to the AVX-512 kernel on capable silicon, and no run of
    this tool can execute that kernel.  The report now says so in the wiring
    line instead of leaving the reader to assume otherwise.  (In the shipped
    configuration the question is moot: ``AMA_ENABLE_AVX512`` defaults OFF and
    ``setup.py`` never sets it, so wheels carry the AVX2 4-way kernel that the
    measurement does cover.)

    Best-effort: a driver that cannot report its wiring still produces a valid
    measurement, so a failure here returns nothing rather than failing the
    check.  The counts themselves are what the verdict rests on.  The one
    exception is a ``--dispatch-only`` run: there these lines are the only
    evidence the pin took, so :func:`_dispatch_pin_was_honoured` treats an
    empty probe as unconfirmed and the run is INCONCLUSIVE.
    """
    env = _driver_env()
    env["AMA_DISPATCH_VERBOSE"] = "1"
    try:
        proc = subprocess.run(
            # --tool=none: the cheapest tool that still runs under Valgrind's
            # CPUID emulation, which is the property that matters here.
            ["valgrind", "--tool=none", str(driver), KEY_CLASSES[0]],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
    except OSError:
        return []
    return [
        line.strip()
        # Valgrind prefixes its own output with "==PID==", so the dispatch
        # lines no longer start the line; match on the tag itself.
        for line in proc.stderr.splitlines()
        if "[AMA Dispatch]" in line and "Auto-tune" not in line
    ]


def _cmake_build_type(cache: Path) -> Optional[str]:
    """``CMAKE_BUILD_TYPE`` recorded in a CMakeCache.txt, or None."""
    try:
        text = cache.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r"^CMAKE_BUILD_TYPE:\w+=(.*)$", text, re.M)
    return match.group(1).strip() if match else None


def _library_is_optimized(lib: Path, cc: str, include: Path, workdir: Path) -> Optional[int]:
    """Whether the library under test was compiled with optimization.

    1 = yes, 0 = no, None = the probe could not be built or run (which
    includes an older library that does not export it).

    This is the guard that makes the whole instrument honest about its
    subject.  Everything these targets look for is a transformation the
    OPTIMIZER performs — see the module docstring, and
    src/c/internal/ama_ct_barrier.h.  At -O0 no such transformation exists to
    find, so every target reports PASS over code that is not the code that
    ships, and the report reads exactly as it would over a clean optimized
    build.  Asking the library removes the assumption from the caller.
    """
    source = workdir / "optprobe.c"
    source.write_text(_OPT_PROBE, encoding="utf-8")
    binary = workdir / "optprobe"
    compile_cmd = [
        cc,
        "-O2",
        str(source),
        f"-I{include}",
        "-o",
        str(binary),
        str(lib),
        "-lpthread",
        "-lm",
    ]
    if ".so" in lib.name or lib.suffix in (".dylib", ".so"):
        compile_cmd.append(f"-Wl,-rpath,{lib.resolve().parent}")
    built = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
    if built.returncode != 0:
        return None
    proc = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return None
    try:
        return int(proc.stdout.strip())
    except ValueError:
        return None


def _measure(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
    """The four :data:`_METRICS` for one *successful* run of the driver, else None.

    The exit-status check is load-bearing, not defensive tidiness.  Callgrind
    prints an ``I refs:`` line for any process it supervises, including one
    that never reached ``main`` — and this tool used to accept that line as a
    measurement.  Handing ``--lib`` a shared object rather than the static
    archive produced exactly that: the driver linked, failed at load with
    ``cannot open shared object file``, and every key class returned the same
    ~109,000 instructions of dynamic-loader work.  All four agreed, so the
    delta was zero, and the gate printed ``PASSED — count is key-independent``
    over a program that had not performed a single cryptographic operation.
    It gave that verdict identically for a build carrying two live
    secret-dependent branches and for one with none.

    ``main`` returns 0 only after every crypto call has succeeded and the
    measured loop has run to completion, so the exit status is a precise
    witness that the thing under measurement actually executed.  No arbitrary
    instruction floor is needed on top of it.

    ``AMA_DISPATCH_NO_AUTOTUNE=1`` is not a convenience, and it fixes two
    separate defects in this instrument.

    On its first call into the dispatch table the library runs the SIMD-vs-
    scalar auto-tune: a best-of-N **wall-clock** benchmark of the Keccak,
    Kyber-NTT and Dilithium-NTT kernels.

    First, it destroys the baseline.  Measured here, the auto-tune costs
    6,950,175,736 retired instructions against the 319,561 the same program
    retires with it off — 21,700x — and because its loop counts are driven by
    a clock it is not reproducible: two runs of one driver on one identical
    input differed by 9 instructions, and eight runs of identical inputs spread
    over 27.  That is a wall-clock measurement smuggled into the baseline of a
    check whose whole premise is that it needs neither statistics nor a quiet
    machine, and on a loaded runner it could consume the per-target threshold
    on its own.  With the auto-tune off the count is bit-identical run to run.

    Second, and worse, it chooses the SUBJECT.  On the host this was measured
    on the auto-tune found the SIMD Keccak slower than the scalar one
    (simd=12,724,814 ns vs generic=1,063,456 ns) and reverted the slot — so the
    gate measured ``keccak_f1600 -> scalar (BMI1/BMI2)`` at 19,416 instructions
    per SHA3-256 call.  With the auto-tune off the same program dispatches
    ``keccak_f1600 -> SIMD`` at 146,748.  Which kernel any given run of this
    gate actually tested was therefore decided by a timing measurement on
    whatever machine happened to run it, and was recorded nowhere.

    Disabling the auto-tune pins the subject to the library's default wiring
    — a fixed, named target rather than a host-dependent one — and the report
    below prints that wiring so the evidence says what it covers.  The Keccak
    paragraph above records the state this defect was found in; since the
    twenty-third maintenance pass the single-state AVX2 Keccak is no longer
    installed by the dispatcher at all (it retired about three times the
    instructions of the BMI2 scalar kernel and every measured host's
    auto-tune reverted it), so on x86-64 the default wiring the gate measures
    for ``keccak_f1600`` IS the scalar BMI2 kernel production runs.  Kyber and
    Dilithium NTTs still measure the default AVX2 wiring; ``AMA_DISPATCH_ONLY``
    pins other slots, and the scalar AES-GCM invariance job in dudect.yml
    covers that fallback directly.
    """
    env = _driver_env()
    proc = subprocess.run(
        [
            "valgrind",
            "--tool=callgrind",
            "--cache-sim=yes",
            *_CACHE_GEOMETRY,
            f"--callgrind-out-file={workdir / 'callgrind.out'}",
            str(driver),
            key_class,
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    if proc.returncode != 0:
        print(
            f"  driver exited {proc.returncode} for key class {key_class!r} — "
            "the measured workload did not run to completion.\n"
            f"  {proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else ''}",
            file=sys.stderr,
        )
        return None
    measured: dict[str, int] = {}
    for name, pattern in _METRICS.items():
        match = pattern.search(proc.stderr)
        if match is None:
            # A missing figure is a broken measurement, not a zero.
            return None
        measured[name] = int(match.group(1).replace(",", ""))
    return measured


def build_driver(
    source_text: str, lib: Path, include: Path, cc: str, workdir: Path
) -> tuple[Optional[Path], str]:
    """Compile a measurement driver against ``lib``; ``(path, "")`` or ``(None, why)``.

    One function, shared with ``tools/check_ct_operand.py``, so that the
    secret-operand gate links exactly the program the taint and count lanes
    link: same flags, same rpath rule, same libraries.
    """
    source = workdir / "driver.c"
    source.write_text(source_text, encoding="utf-8")
    driver = workdir / "driver"
    compile_cmd = [
        cc,
        "-O2",
        str(source),
        f"-I{include}",
        "-o",
        str(driver),
        str(lib),
        "-lpthread",
        "-lm",
    ]
    # A shared library named on the command line links fine but is not
    # found at load time without an rpath, which is how this check came to
    # report PASS over a driver that never started.  The exit-status check
    # in _measure() now catches that; embedding the rpath means
    # the caller does not hit it in the first place.  CI passes the static
    # archive, for which this is a no-op.
    if ".so" in lib.name or lib.suffix in (".dylib", ".so"):
        compile_cmd.append(f"-Wl,-rpath,{lib.resolve().parent}")
    compiled = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
    if compiled.returncode != 0:
        return None, f"{' '.join(compile_cmd)}\n{compiled.stderr}"
    return driver, ""


class _Sweep(NamedTuple):
    """One pass over every key class, at one start of the stack."""

    measured: dict[str, dict[str, int]]
    floors: dict[str, int]
    drift: dict[str, int]
    worst: dict[str, int]
    breached: list[str]
    confirm: Optional[dict[str, dict[str, int]]]
    confirm_breached: list[str]


def _sweep(driver: Path, workdir: Path, target: str, threshold: int) -> Union[_Sweep, int]:
    """Measure every key class once at the current :data:`_STACK_OFFSET`.

    Returns the measurements, or the exit status of a run that could not
    produce them, having said why.  A breach is not decided here: the caller
    reports it, with the offset it was taken at.
    """
    # Noise floor first: the same key twice.  If the environment cannot
    # even reproduce itself to within the threshold, no verdict about a
    # smaller effect would mean anything.
    floor_a = _measure(driver, KEY_CLASSES[0], workdir)
    floor_b = _measure(driver, KEY_CLASSES[0], workdir)
    if floor_a is None or floor_b is None:
        print(
            "CONSTANT-TIME CHECK INCONCLUSIVE — callgrind produced no measurement.",
            file=sys.stderr,
        )
        return 2
    # The profile of the measurement just taken: what ran, not what was wired.
    profile = workdir / "callgrind.out"
    refusal = _kernels_refusal(target, executed_functions(profile) if profile.is_file() else None)
    if refusal is not None:
        print(f"CONSTANT-TIME CHECK INCONCLUSIVE — {refusal}", file=sys.stderr)
        return 2
    floors = {name: abs(floor_a[name] - floor_b[name]) for name in _METRICS}
    for name, value in floors.items():
        limit = threshold if name in _COUNT_METRICS else MISS_THRESHOLD
        if value > limit:
            print(
                f"CONSTANT-TIME CHECK INCONCLUSIVE — the same key twice "
                f"differed by {value} in {name!r}, above the {limit} "
                f"threshold. The measurement cannot resolve the effect it "
                f"is looking for.",
                file=sys.stderr,
            )
            return 2

    measured: dict[str, dict[str, int]] = {KEY_CLASSES[0]: floor_a}
    for key_class in KEY_CLASSES[1:]:
        one = _measure(driver, key_class, workdir)
        if one is None:
            print(
                "CONSTANT-TIME CHECK INCONCLUSIVE — callgrind produced "
                f"no measurement for key class {key_class!r}.",
                file=sys.stderr,
            )
            return 2
        measured[key_class] = one

    # Close the floor at the END of the sweep as well as the start.
    #
    # The floor above establishes that the instrument could reproduce
    # itself at the moment the sweep began.  It says nothing about the
    # moment it ended, and the sweep is one process per class in strict
    # order — so any one-time cost that falls away after the first few
    # processes (a cache directory created on first use, a page-cache warm
    # up, an ASLR layout that changes the simulated cache sets) lands
    # entirely on the classes measured first and reads as a cross-class
    # delta.  That is not hypothetical: on this tree, with every threshold
    # at 0, a run of `--target aead-verify` reported 456 I refs of
    # "key-dependent measurement" whose split followed the ORDER of
    # measurement (the first three high, the last six low) and not the
    # accept/reject split the driver actually varies — 1 false FAIL in 6
    # runs, on a tree whose driver, compiled standalone and run 24 times,
    # showed zero variance.
    #
    # Re-measuring class 0 last turns that from an invisible bias into a
    # visible number: `drift` is the same-class difference across the whole
    # sweep, printed in the report next to `floor`.
    floor_c = _measure(driver, KEY_CLASSES[0], workdir)
    if floor_c is None:
        print(
            "CONSTANT-TIME CHECK INCONCLUSIVE — callgrind produced no "
            "closing floor measurement.",
            file=sys.stderr,
        )
        return 2
    drift = {name: abs(floor_c[name] - floor_a[name]) for name in _METRICS}

    # Decide provisionally, then CONFIRM before failing.
    #
    # A real leak is deterministic under callgrind: the same driver, the
    # same inputs and the same simulated cache produce the same counts, so
    # it reproduces in any order.  An artefact of measurement order does
    # not.  Only a breach pays for the second sweep, so a green run costs
    # exactly what it did before.
    baseline_1 = measured[KEY_CLASSES[0]]
    worst_1 = {
        name: max(abs(values[name] - baseline_1[name]) for values in measured.values())
        for name in _METRICS
    }
    breached_1 = [name for name in _METRICS if worst_1[name] > _limit_for(name, threshold)]

    confirm: Optional[dict[str, dict[str, int]]] = None
    breached_2: list[str] = []
    if breached_1:
        confirm = {}
        for key_class in reversed(KEY_CLASSES):
            one = _measure(driver, key_class, workdir)
            if one is None:
                print(
                    "CONSTANT-TIME CHECK INCONCLUSIVE — callgrind produced "
                    f"no confirmation measurement for key class {key_class!r}.",
                    file=sys.stderr,
                )
                return 2
            confirm[key_class] = one
        baseline_2 = confirm[KEY_CLASSES[0]]
        worst_2 = {
            name: max(abs(values[name] - baseline_2[name]) for values in confirm.values())
            for name in _METRICS
        }
        breached_2 = [name for name in _METRICS if worst_2[name] > _limit_for(name, threshold)]

    return _Sweep(measured, floors, drift, worst_1, breached_1, confirm, breached_2)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lib",
        required=True,
        type=Path,
        help="Path to libama_cryptography_test.a (the AMA_TESTING_MODE static "
        "library, which exports ama_test_force_aes_gcm_scalar).",
    )
    parser.add_argument(
        "--include",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "include",
        help="Path to the public header directory.",
    )
    parser.add_argument("--cc", default="cc", help="Compiler for the driver.")
    parser.add_argument(
        "--target",
        choices=sorted(set(_DRIVERS) | set(_TAINT_DRIVERS)),
        default="ghash",
        help="Which constant-time property to measure.",
    )
    parser.add_argument(
        "--threshold",
        type=int,
        default=None,
        help="Override the per-target default in THRESHOLDS.",
    )
    parser.add_argument(
        "--dispatch-only",
        default=None,
        metavar="SLOT",
        help="Pin the dispatcher to SLOT for this run via AMA_DISPATCH_ONLY "
        "(a SIMD slot name such as sha3-avx512x4 or kyber-ntt-avx2; the "
        "dispatcher lists the valid names when given a bad one, and every "
        "OTHER slot is left at its scalar fallback, which is how a scalar "
        "tier gets measured). Without this the numbers describe whatever the "
        "host happened to select, so the implementations a pre-AVX2 host runs "
        "were never measured by these gates at all (KCT-3). The run FAILS "
        "if the dispatcher does not report the pin as honoured.",
    )
    parser.add_argument(
        "--assume-adx",
        action="store_true",
        help="Select the MULX+ADX kernels (X25519 ladder, P-curve Montgomery "
        "multiply) that Valgrind's CPUID hides, via the AMA_TESTING_MODE-only "
        "AMA_TESTING_ASSUME_ADX=1. The run FAILS if the library does not "
        "report the assumption as honoured.",
    )
    parser.add_argument(
        "--taint",
        action="store_true",
        help="Run the target's TAINT driver under Memcheck instead of the "
        "instruction-count driver under callgrind: the secret is marked "
        "undefined and any conditional jump, conditional move or memory "
        "address that depends on it is reported (see _TAINT_DRIVERS).",
    )
    parser.add_argument(
        "--optimized-witness",
        type=Path,
        default=None,
        help="A CMakeCache.txt proving the build type of a library that does "
        "not export ama_build_optimization_probe() (the shipped shared object "
        "is built without AMA_TESTING_MODE).  Accepted only if it records an "
        "optimizing CMAKE_BUILD_TYPE; the report names it as the witness.",
    )
    args = parser.parse_args(argv)

    # Apply the tier pin before any driver runs, so the callgrind path, the
    # taint path and the wiring probe all measure the same implementation.
    global _DISPATCH_ONLY, _ASSUME_ADX
    _DISPATCH_ONLY = args.dispatch_only
    _ASSUME_ADX = bool(args.assume_adx)

    if args.taint and args.target not in _TAINT_DRIVERS:
        print(
            f"CONSTANT-TIME CHECK INCONCLUSIVE — no taint driver exists for "
            f"{args.target!r}; taint targets: {', '.join(sorted(_TAINT_DRIVERS))}",
            file=sys.stderr,
        )
        return 2
    if not args.taint and args.target in _TAINT_ONLY:
        print(
            f"CONSTANT-TIME CHECK INCONCLUSIVE — {args.target!r} has no "
            f"instruction-count driver; run it with --taint.\n"
            f"  {_TAINT_ONLY[args.target]}",
            file=sys.stderr,
        )
        return 2
    if args.threshold is None and not args.taint:
        args.threshold = THRESHOLDS[args.target]

    for tool in ("valgrind", args.cc):
        if shutil.which(tool) is None:
            print(
                f"CONSTANT-TIME CHECK INCONCLUSIVE — {tool!r} is not installed.",
                file=sys.stderr,
            )
            return 2
    if not args.lib.is_file():
        print(
            f"CONSTANT-TIME CHECK INCONCLUSIVE — {args.lib} does not exist.\n"
            "Build it with: cmake -B build -DAMA_USE_NATIVE_PQC=ON -DAMA_BUILD_TESTS=ON",
            file=sys.stderr,
        )
        return 2

    with tempfile.TemporaryDirectory(prefix="ama-ghash-ct-") as tmp:
        workdir = Path(tmp)
        driver, build_error = build_driver(
            _TAINT_DRIVERS[args.target] if args.taint else _DRIVERS[args.target],
            args.lib,
            args.include,
            args.cc,
            workdir,
        )
        if driver is None:
            print(
                "CONSTANT-TIME CHECK INCONCLUSIVE — the driver did not build.\n" + build_error,
                file=sys.stderr,
            )
            return 2

        # Refuse to measure an unoptimized library.  This runs BEFORE any
        # measurement, because a verdict from an -O0 build is worse than no
        # verdict: it is indistinguishable, in its own output, from a verdict
        # over the code that ships.
        optimized = _library_is_optimized(args.lib, args.cc, args.include, workdir)
        witness_note = ""
        if optimized is None and args.optimized_witness is not None:
            # The shipped shared object carries no AMA_TESTING_MODE export, so
            # the probe cannot be linked; a CMakeCache.txt from the build that
            # produced it is the next-best witness of its optimization level,
            # and it is named in the report so the reader knows the verdict
            # rests on it rather than on the library's own word.
            build_type = _cmake_build_type(args.optimized_witness)
            if build_type in ("Release", "RelWithDebInfo", "MinSizeRel"):
                optimized = 1
                witness_note = (
                    f"optimization witness: {args.optimized_witness} "
                    f"(CMAKE_BUILD_TYPE={build_type}; the library exports no probe)"
                )
        if optimized != 1:
            reason = {
                0: (
                    "the library was compiled WITHOUT optimization "
                    "(`__OPTIMIZE__` is not defined in it)."
                ),
                None: (
                    "the library does not export ama_build_optimization_probe(), "
                    "so its optimization level could not be established. Rebuild "
                    "the AMA_TESTING_MODE archive from this tree."
                ),
                -1: (
                    "the compiler that built the library does not report an "
                    "optimization level, so it could not be established."
                ),
            }[optimized]
            print(
                f"CONSTANT-TIME CHECK INCONCLUSIVE — {reason}\n"
                "Every target here looks for a transformation the OPTIMIZER "
                "makes; at -O0 there is none to find and a PASS would mean "
                "nothing. Configure with an optimizing build type, e.g.\n"
                "  cmake -B build -DCMAKE_BUILD_TYPE=Release "
                "-DAMA_USE_NATIVE_PQC=ON -DAMA_BUILD_TESTS=ON -DAMA_ENABLE_LTO=OFF\n"
                "(this project sets no default CMAKE_BUILD_TYPE for a bare "
                "configure, so omitting it yields no -O flag at all).",
                file=sys.stderr,
            )
            return 2

        # The wiring these counts will be taken against, captured while the
        # driver still exists — the report below runs after this temporary
        # directory is gone.
        wiring = _dispatch_wiring(driver)

        refusal = _dispatch_pin_was_honoured(wiring)
        if refusal is not None:
            print(
                f"CONSTANT-TIME CHECK INCONCLUSIVE — the library refused, or "
                f"did not confirm, --dispatch-only={_DISPATCH_ONLY!r} / "
                f"--assume-adx={_ASSUME_ADX}, so this run could have measured the "
                f"default wiring while claiming to measure that tier.\n  {refusal}",
                file=sys.stderr,
            )
            return 2

        if args.taint:
            canary = taint_canary_reports(args.lib, args.include, args.cc, workdir)
            if not canary:
                print(
                    "CONSTANT-TIME CHECK INCONCLUSIVE — the taint canary, which "
                    "branches on a value the library derived from a tainted byte, "
                    + (
                        "could not be built or run"
                        if canary is None
                        else "was NOT reported by Memcheck"
                    )
                    + ". A clean run from an instrument that cannot see a planted "
                    "branch clears nothing.",
                    file=sys.stderr,
                )
                return 2
            taint = _run_taint(driver, workdir)
            if taint is None:
                print(
                    "CONSTANT-TIME CHECK INCONCLUSIVE — the taint driver did not "
                    "run to completion under Memcheck.",
                    file=sys.stderr,
                )
                return 2
            reports, log = taint
            refusal = (
                _kernels_refusal(args.target, _replay_functions(driver, workdir))
                if needs_function_record(args.target)
                else None
            )
            if refusal is not None:
                print(f"CONSTANT-TIME CHECK INCONCLUSIVE — {refusal}", file=sys.stderr)
                return 2
            print(f"[{args.target}] secret-taint analysis under Memcheck:")
            for line in wiring:
                print(f"  wiring: {line}")
            if witness_note:
                print(f"  {witness_note}")
            if reports:
                print(
                    f"  {reports} report(s) of a conditional jump/move or memory address "
                    "depending on the secret:"
                )
                shown = 0
                for line in log.splitlines():
                    print("  " + line)
                    shown += 1
                    if shown >= 80:
                        print("  ... (memcheck log truncated)")
                        break
                print(
                    f"\n{args.target.upper()} SECRET-TAINT CHECK FAILED — a control-flow "
                    "decision or a memory address depends on the secret."
                )
                return 1
            print(
                f"\n{args.target.upper()} SECRET-TAINT CHECK PASSED — no conditional jump, "
                "conditional move or memory address depends on the secret."
            )
            return 0

        # The same sweep at each start of the stack (_STACK_OFFSETS).  It stops
        # at the first breach: that sweep is the finding, and the offsets after
        # it would only say whether it has company.
        global _STACK_OFFSET
        sweeps: dict[int, _Sweep] = {}
        try:
            for offset in _STACK_OFFSETS:
                _STACK_OFFSET = offset
                outcome = _sweep(driver, workdir, args.target, args.threshold)
                if isinstance(outcome, int):
                    if offset:
                        print(
                            f"  (that was the sweep with the stack started {offset} "
                            "bytes lower)",
                            file=sys.stderr,
                        )
                    return outcome
                sweeps[offset] = outcome
                if outcome.breached:
                    break
        finally:
            _STACK_OFFSET = 0

    last = max(sweeps)
    at = last if sweeps[last].breached else _STACK_OFFSETS[0]
    table = sweeps[at]
    measured, floors, drift = table.measured, table.floors, table.drift
    worst_1, breached_1 = table.worst, table.breached
    confirm, breached_2 = table.confirm, table.confirm_breached
    clean_before = [offset for offset in sweeps if offset < at]

    print(f"[{args.target}] deterministic measurements by key class:")
    for line in wiring:
        print(f"  wiring: {line}")
    if witness_note:
        print(f"  {witness_note}")
    if not wiring:
        print("  wiring: no dispatch table involved (scalar-only implementation)")
    print("  cache geometry: " + " ".join(flag.lstrip("-") for flag in _CACHE_GEOMETRY))
    if at:
        print(
            f"  stack: this table is the sweep started {at} bytes lower; at "
            + ", ".join(f"+{offset}" for offset in clean_before)
            + " the classes measured equal"
        )
    header = "  key    " + "".join(f"{name:>16s}" for name in _METRICS)
    print(header)
    for key_class, values in measured.items():
        row = "".join(f"{values[name]:>16,d}" for name in _METRICS)
        print(f"  0x{ord(key_class):02x}   {row}")

    worst = worst_1
    print("  floor  " + "".join(f"{floors[name]:>16,d}" for name in _METRICS))
    print("  drift  " + "".join(f"{drift[name]:>16,d}" for name in _METRICS))
    print("  worst  " + "".join(f"{worst[name]:>16,d}" for name in _METRICS))
    print("  limit  " + "".join(f"{_limit_for(name, args.threshold):>16,d}" for name in _METRICS))
    print(
        "  worst cross-class delta with the stack started this many bytes lower "
        "(_STACK_OFFSETS):"
    )
    for offset, sweep in sweeps.items():
        print(f"  +{offset:<6d}" + "".join(f"{sweep.worst[name]:>16,d}" for name in _METRICS))

    if confirm is not None:
        print("\n  confirmation sweep (classes measured in reverse order):")
        for key_class in KEY_CLASSES:
            row = "".join(f"{confirm[key_class][name]:>16,d}" for name in _METRICS)
            print(f"  0x{ord(key_class):02x}   {row}")

    breached = breached_1
    if breached and sorted(breached_2) != sorted(breached_1):
        # The two sweeps disagree about WHICH metrics carry a key-dependent
        # delta.  A leak is deterministic under callgrind, so it cannot appear
        # in one ordering and vanish in the other; a measurement-order artefact
        # can and does.  Classify rather than collapse — the same rule the
        # dudect verdict logic applies to a sign-flipping t-statistic.  Both
        # outcomes still stop the run; what changes is the diagnosis, and that
        # a clean tree is no longer told it has a leak.
        print(
            f"\n{args.target.upper()} CONSTANT-TIME CHECK INCONCLUSIVE — the two "
            f"sweeps disagree" + (f" (stack started {at} bytes lower)" if at else "") + ".\n"
            f"  forward sweep breached: {', '.join(breached_1) or 'nothing'}\n"
            f"  reverse sweep breached: {', '.join(breached_2) or 'nothing'}\n"
            f"  same-class drift across the sweep: "
            + ", ".join(f"{name}={drift[name]:,}" for name in _METRICS)
            + "\n"
            "A key-dependent measurement is deterministic under callgrind and "
            "reproduces in either order; a delta that follows the ORDER of "
            "measurement does not. Re-run on a quiet host. If it persists, the "
            "instrument — not the library — is what to fix.",
            file=sys.stderr,
        )
        return 2

    if breached:
        detail = ", ".join(f"{name} by {worst[name]:,}" for name in breached)
        print(
            f"\n{args.target.upper()} CONSTANT-TIME CHECK FAILED — a key-dependent "
            f"measurement was taken ({detail}), reproduced in a second sweep with "
            f"the classes in reverse order.\n"
            + (
                "A data-reference or cache-miss delta with an unchanged instruction "
                "count is a secret-dependent memory ACCESS rather than a branch: "
                "look for an index derived from the secret, not for a jump.\n"
                if "I refs" not in breached
                else ""
            )
            + (
                f"It was taken with the stack started {at} bytes lower; at "
                + ", ".join(f"+{offset}" for offset in clean_before)
                + " the same classes measured equal.\n"
                "A delta that comes and goes with the stack's alignment is two "
                "classes reaching data at different ADDRESSES:\n"
                "an index or a pointer derived from the secret in the library, "
                "or a driver that hands its classes different buffers.\n"
                if at
                else ""
            )
            + _REMEDY[args.target],
            file=sys.stderr,
        )
        return 1

    print(
        f"\n{args.target.upper()} CONSTANT-TIME CHECK PASSED — instruction count, "
        "data references and cache misses are all key-independent, at each of "
        f"{len(sweeps)} starts of the stack."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
