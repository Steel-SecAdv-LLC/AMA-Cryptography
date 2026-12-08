# Constant-Time Testing Guide

## Overview

AMA Cryptography uses two complementary approaches to verify constant-time properties:

1. **Structural tests** (`tests/c/test_consttime.c`) — Unit tests that verify functional correctness of constant-time primitives
2. **Empirical timing tests** (`tests/c/test_dudect.c` and `tools/constant_time/`) — Statistical analysis that detects actual timing leakage using the dudect methodology

Both are essential: structural tests catch logic bugs, while empirical tests catch timing leaks that may arise from compiler optimizations, CPU microarchitecture effects, or implementation errors.

## What is dudect?

**dudect** ("Dude, is my code constant time?") is a methodology for empirically verifying that code runs in constant time. It was introduced by:

> Reparaz, O., Balasch, J., & Verbauwhede, I. (2017).
> "Dude, is my code constant time?"
> Design, Codes and Cryptography, 86(12), 2497-2508.
> https://eprint.iacr.org/2016/1123.pdf

### How It Works

1. **Define two input classes**: Class 0 (e.g., fixed/known input) and Class 1 (e.g., random input)
2. **Measure execution times**: For many iterations, randomly select a class, prepare the input, and time the computation
3. **Apply Welch's t-test**: Compare the timing distributions of the two classes
4. **Crop and reduce**: Cut the pooled samples at a ladder of 20 percentile thresholds and take the signed t of largest magnitude over those rungs and the uncropped one. Cropping is what lets a systematic shift in the *bulk* survive the heavy right tail that preemption and frequency changes add.
5. **Evaluate**: If |t| exceeds the calibrated threshold, the timing distributions are statistically distinguishable at 99.999% confidence — indicating timing leakage.

The threshold is **5.0, not 4.5**. 4.5 is the critical value of a *single* Welch t; step 4 reports the maximum of 21 correlated t-values, whose null distribution is wider. Measured over 6,000,000 null replicates: E|t| = 1.618 and sd = 1.717, against 0.798 and 1.000 for one t; `P(|t| >= 4.5)` = 7.2e-5 where the stated confidence asserts 1e-5, and `P(|t| >= 5.0)` = 6.5e-6.

The key insight is that if code is truly constant-time, the execution time should be independent of the input class, and Welch's t-test will show no significant difference.

## Running Tests Locally

### CMake-based dudect tests

```bash
# Build with dudect enabled
cmake -B build -DAMA_ENABLE_DUDECT=ON -DAMA_USE_NATIVE_PQC=ON
cmake --build build

# Run all dudect tests
./build/bin/test_dudect

# Run with more measurements for higher confidence
./build/bin/test_dudect --measurements 10000000

# Run with timeout
./build/bin/test_dudect --measurements 5000000 --timeout 300

# For best results, pin to a single core and elevate priority
taskset -c 0 nice -n -20 ./build/bin/test_dudect --measurements 10000000
```

### Runner script

```bash
# Run the full dudect suite with defaults (1M measurements)
./tools/run_dudect.sh

# Customize
./tools/run_dudect.sh --measurements 5000000 --timeout 600

# Build only (useful for CI integration)
./tools/run_dudect.sh --build-only
```

### Legacy harnesses (tools/constant_time/)

```bash
cd tools/constant_time
make all

# Quick test (100K iterations)
make test-all

# Full test (1M iterations)
make test-full
make test-crypto-full
```

## Functions Under Test

### Utility Functions (always tested)

| Function | Test Description | Input Classes |
|----------|-----------------|---------------|
| `ama_consttime_memcmp` | Memory comparison timing | Class 0: identical buffers / Class 1: differing buffers |
| `ama_consttime_swap` | Conditional swap timing | Class 0: condition=0 / Class 1: condition=1 |
| `ama_secure_memzero` | Memory zeroing timing | Class 0: all-zero buffer / Class 1: all-0xFF buffer |
| `ama_consttime_lookup` | Table lookup timing | Class 0: first half index / Class 1: second half index |
| `ama_consttime_copy` | Conditional copy timing | Class 0: condition=0 / Class 1: condition=1 |

### Cryptographic Primitives

| Function | Test Description | Input Classes |
|----------|-----------------|---------------|
| Ed25519 sign | Key-independent timing | Class 0: zero-seed key / Class 1: 0xFF-seed key |
| AES-GCM tag verify | Tag match-independent timing | Class 0: valid tag / Class 1: invalid tag |
| HKDF-SHA3-256 | IKM-independent timing | Class 0: zero IKM / Class 1: 0xFF IKM |
| HMAC-SHA256 verify | MAC comparison timing | Class 0: valid MAC / Class 1: invalid MAC |

### Post-Quantum Cryptography (when `AMA_USE_NATIVE_PQC=ON`)

| Function | Test Description | Input Classes |
|----------|-----------------|---------------|
| ML-KEM-1024 decaps | Implicit rejection timing | Class 0: valid ciphertext / Class 1: corrupted ciphertext |
| ML-DSA-65 sign | Message-independent timing | Class 0: zero message / Class 1: 0xFF message |

## Interpreting Results

### PASS (|t| < 5.0)

No statistically significant timing difference detected between the two input classes. The implementation is empirically constant-time at the 99.999% confidence level.

### OVER THRESHOLD (|t| >= 5.0)

A single round over the threshold is not a verdict. A lane fails only if it exceeds the threshold in a **majority of rounds with a consistent sign, and the per-class mean difference is at least 2 ns**; excursions that disagree about direction are classified `UNUSABLE` rather than as a leak finding — but `UNUSABLE` still FAILS the build, because a gate that cannot measure has not cleared anything; what changes is the diagnosis and the operator's next action (re-run on a quiet host, versus audit the primitive). Excursions below 2 ns are reported as `SUB-FLOOR` and do NOT fail. `SUB-FLOOR` means the excursion is not adjudicable by a wall-clock test on shared hardware — not that a difference was shown to be absent. The deterministic instruction-count gates in `.github/workflows/dudect.yml` cover the part of that range that changes the instruction *sequence*, for the calls they target; a difference living only in operand-dependent latency is measured by neither instrument.

The magnitude condition is load-bearing, not a rounding rule. Measured on one host, five consecutive runs of the same binary at 100,000 measurements: of the eleven lanes whose mean difference stayed under 2 ns, ten changed sign at least once. A sign-consistency test is meaningless where the sign is not reproducible — which is exactly the range the floor covers. Read the per-class mean difference the harness prints beside the t-value: |t| grows as sqrt(n), so at high measurement counts the statistic reaches the threshold on differences well under one CPU cycle, and the nanosecond figure is what says whether a difference is exploitable.

A statistically significant timing difference was detected. This could indicate:

1. **Actual timing leakage** — the implementation is not constant-time
2. **Environmental noise** — shared CI machines, CPU frequency scaling, interrupts, etc.

### INFO results

Some tests are marked as "INFO" rather than strict pass/fail:

- **AES-GCM tag verify**: The table-based AES S-box backend has inherent cache-timing variation. Use `AMA_AES_CONSTTIME=ON` for the bitsliced backend.
- **ML-DSA-65 sign**: Dilithium uses rejection sampling, which has intentional timing variation by design.

### Reducing False Positives

For the most accurate results:

```bash
# Pin to single CPU core (avoid migration noise)
taskset -c 0 \
# Elevate scheduling priority
nice -n -20 \
# Use many measurements
./build/bin/test_dudect --measurements 10000000
```

The test suite runs up to 3 rounds — a single passing round is sufficient.

## Adding New Functions

To add a new function to the dudect test suite:

1. **Edit `tests/c/test_dudect.c`**:

<!-- example: pseudocode: a template for a new lane inside tests/c/test_dudect.c, where my_function is a placeholder -->
```c
static double test_my_function(int iterations) {
    dudect_ctx_t ctx;
    dudect_ctx_init(&ctx, "my_function_name");

    for (int i = 0; i < iterations && !g_timeout_hit; i++) {
        int class_idx = rand() & 1;

        // Prepare class-specific input
        // Class 0: one category of input
        // Class 1: another category of input

        uint64_t start = dudect_get_time_ns();
        // Call the function under test
        my_function(...);
        uint64_t end = dudect_get_time_ns();

        dudect_record(&ctx, class_idx, (double)(end - start));
    }

    dudect_print_result(&ctx);
    return dudect_get_t(&ctx);
}
```

2. **Add to `run_all_tests()`** in the same file

3. **Rebuild and test**:
```bash
cmake --build build
./build/bin/test_dudect
```

## Relationship to test_consttime.c

| Aspect | test_consttime.c | test_dudect.c |
|--------|-----------------|---------------|
| **What it tests** | Functional correctness | Timing behavior |
| **Method** | Assertions on return values | Statistical timing analysis |
| **Catches** | Logic bugs, wrong return values | Timing leaks, compiler issues |
| **Speed** | Fast (milliseconds) | Slow (minutes with enough measurements) |
| **False positives** | None | Possible on noisy hardware |
| **CI integration** | Always runs | Runs on schedule and src/c/ changes |

Both test suites should pass before deploying constant-time code to production.

## CI Integration

The dudect tests run via `.github/workflows/dudect.yml`:

- **Trigger**: Push/PR touching `src/c/`, weekly schedule, manual dispatch
- **Jobs**: Utility functions, PQC primitives, legacy harnesses
- **Noise mitigation**: `taskset -c 0 nice -n -10` for CPU pinning
- **Timeout**: 5-10 minutes per job to prevent hanging

## Deterministic gates: instruction counting and secret taint

The wall-clock lanes above measure *time*; the two gates in this section
measure *what the program did*, so they need no quiet machine and no
significance threshold.  Both live in `tools/check_ghash_constant_time.py`
and run on every pull request from the `ghash-scalar-invariance` job of
`.github/workflows/dudect.yml`.

### What each instrument can and cannot see

| Instrument | Sees | Blind to |
|---|---|---|
| callgrind instruction / data-reference / cache-miss counts (`--target <t>`) | any secret-dependent difference in the **instruction sequence**: an early exit, a data-dependent loop bound, a branch whose arms differ in length | a branch whose two arms retire the same count; a conditional move; a secret-indexed load that stays cache-resident (the simulated D1 has 32 KiB — a 4 KiB table never misses, so its miss counts are identical for every index) |
| Memcheck secret taint (`--target <t> --taint`) | every **conditional jump, conditional move and memory address** that depends on the secret, wherever the dependency flows (the ctgrind construction: the secret is marked undefined and Memcheck's definedness tracking does the rest) | a secret **operand** of an arithmetic instruction (Memcheck propagates definedness through a `div` without reporting it); the *magnitude* of a leak it reports |
| secret-operand gate (`tools/check_ct_operand.py`, below) | every instruction that **consumes** a secret-derived operand, by mnemonic, and whether the operand reached a division, floating-point or square-root operation | whether the CPU is running in the vendor's data-independent-timing mode (that is the runtime half: `ama_ct_hw_mode_status`); the paths no driver executes |

None of the three sees a difference that lives only in the CPU's
data-dependent execution *of an instruction its vendor lists as
data-independent*; that is the deployment-mode question (Intel DOITM, Arm
PSTATE.DIT) answered at the end of this guide, and it is why the dudect
lanes stay strict.

The miss figures the instruction-count gate prints therefore do **not** by
themselves rule out a secret-dependent memory access; the taint gate is the
instrument for that claim.  An earlier revision of this guide let the count
gate's "cache misses are all invariant" line stand for more than it measures.
Planted defects were used to check both instruments: a secret-indexed
4 KiB table lookup passed every callgrind metric and was reported by the
taint gate at the load; a balanced two-arm branch on a secret bit passed the
instruction count and was reported by the taint gate at the jump.

### Taint targets and what they found

`--taint` drivers exist for `x25519`, `x25519-batch`, `ed25519-sign`,
`ed25519-sign-expanded`, `ed25519-sign-sse2fold`, `secp256k1-scalarmult`,
`ecdsa`, `nistp-ecdsa`, `kyber-decaps`, `consttime`, `ghash`, `ascon-encrypt`,
`agent-binding`, `argon2id-verify`, `slhdsa-sign`, `base64`,
`secp256k1-seckey`, `ml-dsa-sign`, `ml-kem-keygen`, `hkdf`, `frost-sign`,
`aead-bulk`, `api-surface` and `aead-verify`.
Five targets have a taint driver and no instruction-count driver, each for a
reason in `_TAINT_ONLY`: ML-DSA signing's rejection loop and ML-KEM key
generation's SampleNTT do seed-dependent work by construction, FROST's
binding factors hash the group public key into variable-time public-point
arithmetic, and `api-surface` is a union of entry points (DER signers, ML-DSA
key generation, PBKDF2) whose work follows published values.

`api-surface` (added 2026-11-22) runs every public entry point that takes
secret material and that no other taint driver reached, found by sweeping
the parameter lists of `include/ama_cryptography.h` against the drivers'
call sets.  Its first run reported 23 sites in seven entry-point families,
every one a branch on a value the call publishes that nothing declassified:
the Ascon-AEAD128 tag verdict (1), the DER encoders of three signing entry
points -- P-256 hedged and `_ex`, secp256k1 -- (4 each), the ML-DSA and ML-KEM private-key checks
(3 and 1 per entry point) and the agent-binding verdict inside
`ama_agent_binding_context` and `ama_hkdf_agent_bound` (1 each).  Each is
now declassified at the point it becomes public -- the ML-DSA check after its
three predicates were folded into one branch-free verdict, so that its timing
no longer separates a t0 mismatch from a tr mismatch that return the same
code -- and removing any one of the six new points makes the target fail
again (1 to 8 reports).  The oldest of them, `slhdsa-sign`, has no instruction-count
driver because SLH-DSA signing does different work per key by construction (the
WOTS+ chain lengths are digits of values derived from SK.seed), so a count
target would fail a correct implementation, and the tool refuses to run it
without `--taint`.
On its first run over the tree the gate reported, and the tree then removed:

- the RFC 7748 all-zero-output branch in `ama_x25519_key_exchange` and its
  batch counterpart (now a mask over the outputs and a masked return code);
- the safegcd product re-check in `fe_invert_ct`, a conditional on a value
  derived from the projective Z of `[r]B` on every Ed25519 keygen and sign
  (removed; the divstep bound and `tests/c/test_ed25519_safegcd.c` carry the
  correctness argument);
- the zero-scalar and point-at-infinity branches in
  `ama_secp256k1_point_mul` (now masks);
- a conditional move gcc made of the AES-GCM verify mask at `-O2` (the mask
  now passes through `ama_ct_value_barrier_u64`, as in ChaCha20-Poly1305);
- in `ama_nistp_ecdh`, once the `nistp-ecdsa` driver was extended to run ECDH
  under the same tainted key (ECDH is the only P-curve entry point that feeds
  a secret scalar to the variable-base windowed multiplier), six reports: the
  scalar-range verdict and the at-infinity flag were undeclassified branches
  on the key, and the compiler had reused the range check's zero result as
  the multiplier's loop-counter start, so that loop's bound, its scalar-byte
  address and its nibble select read as key-dependent too.  Both values are
  now declassified exactly as on the key-derivation and signing paths, and
  the driver reports none.
- nothing, in P-384 and P-521: the `nistp-ecdsa` driver ran P-256 alone
  until 2026-12-04, while each curve has its own limb count, reduction and
  MULX kernels.  It now runs key derivation, two raw signatures and ECDH on
  all three, and the first runs of the other two reported nothing.  That the
  old driver could not have (a key-dependent branch planted in
  `nistp_mont_mul` for six limbs only, then nine only, passed it and fails
  this one) is the measurement the extension rests on.

The branches that remain on secret-derived values are in ECDSA, ECDH and
SLH-DSA signing, on values the function returns.  In SLH-DSA they are the
randomizer R (the signature's first n bytes), the FORS public key and each
layer's XMSS root, all of which verification recomputes from the signature, and
from which every chain length and leaf position is computed.  In ECDSA and ECDH
they are an out-of-range private key (the verdict is the return code), `r == 0`
/ `s == 0` (the emitted signature), a scalar multiple at infinity (impossible
for a key in range, on the fixed generator or on a validated prime-order peer
point), and the RFC 6979 candidate rejection that every conforming signer
shares.  Each is declassified at its
site with `AMA_CT_DECLASSIFY` (`src/c/internal/ama_ct_declassify.h`), a
no-op in production and a Memcheck client request in `AMA_TESTING_MODE`
builds — the construction libsecp256k1 and BoringSSL use.
`grep -rn AMA_CT_DECLASSIFY src/c` is the complete list; adding a site is a
review item.

### Which machine code is measured

Every count and taint run above links its driver against the
`AMA_TESTING_MODE` static archive built with LTO off.  The wheel ships
`libama_cryptography.so` built with LTO on, and a driver linked against the
archive re-optimises it at link time, so those runs measure code of the same
source but not the same bytes.  The job therefore also builds the shared
object the way the wheel does and runs the taint gate against it
(`--optimized-witness build-shared/CMakeCache.txt`) for every target that
can run on one: thirteen on x86-64.  The other twelve are measured on the
archive only (corrected per AGENTS.md section 6.6 on 2026-12-05: this
paragraph named four).  The drivers of `ghash`, `aead-verify` and
`ml-kem-keygen` call a test-only symbol the shared object does not export,
and do not link; `ecdsa`, `nistp-ecdsa`, `base64`, `secp256k1-seckey`,
`slhdsa-sign`, `ml-dsa-sign`, `frost-sign`, `aead-bulk` and `api-surface`
carry declassification points that are no-ops outside `AMA_TESTING_MODE`
and are reported there by design (measured on the wheel compiler's shared
object: 1 to 955 Memcheck reports each).  `ed25519-sign-sse2fold` was left
off the shared-object lists with them until that day and needs neither:
its override is a public symbol, it passes on the shared objects of both
compilers, and the SSE2 fold is now measured as shipped.

On x86-64 the Keccak permutation the gates measure is the one production
runs: the single-state AVX2 kernel is no longer installed by the dispatcher
(it retired about three times the instructions of the BMI2 scalar kernel and
the auto-tune reverted it on every host measured), so `sha3-256`,
`kyber-decaps` and every other SHA3-consuming target measure the BMI2 path
that `ama_get_dispatch_info()` reports.  The 4-way AVX2 kernel remains for
batched callers and is auto-tuned on its own.

### Where a driver's stack starts (2026-12-06)

The count gate pins the simulated cache's geometry so that a miss count is a
property of the code and not of the runner's CPU.  One thing was still the
runner's.  A process's stack begins below its environment and argument
strings, so how many bytes of environment a job has decides which bytes of
a frame share a 64-byte line, and a driver that hands its two classes two
different stack buffers has a miss count that depends on the class at some
alignments and not at others.

**How it was found.**  `argon2id-verify` passed on `f2275a3` and failed on
`3a7bd9a` (`Scalar AES-GCM instruction-count invariance`, job 145941029524):
2,601 D1 misses for the accepting class and 2,605 for the other seven,
instructions and data references equal, reproduced with the classes in
reverse order.  That commit changed neither the library nor the driver.  The
driver verified `tag_good` for one class and `tag_bad` for the others, two
adjacent 32-byte arrays; each derivation walks 8 KiB and evicts them, so
every verify misses on the tag again, once for each line it touches.

**Measured** on x86-64 (Valgrind 3.22, the `AMA_TESTING_MODE` archive, LTO
off, the driver compiled by gcc 13.3 against each), each target at 0, 16,
32 and 48 bytes of added environment, the gate otherwise as it was on
`3a7bd9a`:

| Archive | `argon2id-verify` at +0, +16, +32, +48 | The other twenty-four targets |
|---|---|---|
| gcc 13.3 | PASS, FAIL by 24 D1 misses, FAIL by 24, PASS | equal at all four |
| clang 18.1 | PASS, FAIL by 21, FAIL by 21, PASS | equal at all four |

The finding was the driver's, and the gate's for reporting one of four
alignments as the property.  Among the twenty-four that showed nothing were
two more drivers of the same shape (`aead-verify`, whose pointer was merged
from two by mask, with no branch and two addresses all the same, and
`agent-binding`) and one that chose the *source* of its staging copy by
class (`kyber-decaps`, whose comment said an unstaged driver "FAILS this
gate"; it fails at the alignments where the two buffers split a line
differently).

**What holds it now.**

- All four drivers give both classes one object, changed in place by
  arithmetic on the class byte.
- The gate takes its whole sweep (the floor, eight classes, the closing
  floor, and the reverse-order confirmation on a breach) at each of four
  starts of the stack, by adding 0, 16, 32 and 48 bytes to one environment
  variable, and a breach at any of them is the verdict; its report prints
  the worst cross-class delta at each.  Sixteen bytes is the stack's
  alignment on x86-64 and AArch64, so those are the four positions a frame
  can take in a line whatever the runner's environment is.  With the old
  `argon2id-verify` driver put back, the gate as it is now fails at +16
  (D1 misses by 24) on the gcc archive above.
- A control with no library in it
  (`tests/test_ghash_constant_time_gate.py`, `_ADDRESS_CONTROL`) runs under
  Callgrind in the two jobs that install Valgrind for the test suite, one
  on each architecture: a driver reading one of two stack buffers by class
  must be seen at one of the four starts at least, the same driver reading
  one buffer must be equal at all four, and the four starts must be four
  different places in a line.

**Mutation.**  Thirteen, each failing a named test: no padding, half the
padding, the variable absent at 0, one offset swept, four offsets of one
alignment, a later breach not the verdict, an unmeasurable sweep skipped,
the offset left set, the count of starts not reported, and each of the four
drivers put back.  The four driver mutations are caught by a test that
knows the two shapes a class-chosen address has had here (RANGE); a third
shape would have to be seen by the sweep.

**A driver its compiler branched in.**  Replaying the changed gate with
the drivers compiled by clang (`--cc clang`; every CI step uses `cc`, which
is gcc) failed one target on both archives: `secp256k1-scalarmult`, I refs
by 1 and D refs by 1 the other way, on this gate and on `3a7bd9a`'s alike.
The driver staged one of two scalars with a select it wrote as arithmetic,
`(k_high[i] & mask) | (k_low[i] & ~mask)`; clang 18.1 at `-O2` vectorises
the loop and branches on the mask for its second half, in the driver's
`main`.  That is the secret-select class of "The adversarial build" above,
in the instrument, and the gate's remedy text sent the reader to a ladder
that was clean.  The driver now copies one scalar and has
`ama_consttime_copy` lay the other over it, a library call its compiler
cannot see through.  `TestADriverDoesNotSelectItsOwnSecret` compiles the
driver's text with gcc and with clang, links it to a stub of its two
library calls built at `-O0`, and holds its instruction and data-reference
counts equal for all eight classes under Callgrind: a PIN under clang 18.1
on x86-64 (245,901 against 245,900 instructions with the select put back)
and SMOKE under gcc 13.3, which never made the branch.  Four mutations,
each failing a named test: the select put back, the select with its
complement spelled as an exclusive-or (which the structural test does not
see and the measurement does), `security-checks` installing Valgrind
without clang, and a compiler the host lacks where the lane requires both.

**Not covered.**  The cache *set* a line falls in depends on the stack's
position modulo 4,096 against the heap's and the image's; four of those 256
positions are measured, not all.  Static and heap addresses do not move
with the environment, so a class-chosen address there is measured at the
one layout the link gives.  On AArch64 nothing was run here; the control in
`secret-operand-check-arm64` and the `aead-verify-invariance` job on this
commit are that measurement.  No CI step compiles a count driver with
clang: one driver's own code is held under both compilers by the stub
test, and the other twenty-four were run that way once, on x86-64, on the
clang archive (equal at all four starts).

## Secret-operand gate: instructions whose latency may depend on their operands

### Leakage model, and what this gate claims within it

A **violation** is a secret-derived value that reaches (a) a conditional
branch, (b) a memory address, or (c) an instruction whose latency may depend
on its operands on a supported target. Supported targets are the ISAs this
repository builds for, x86-64 and AArch64, with the SIMD tiers the
dispatcher selects. (a) and (b) are the Memcheck taint lane above. This
section is (c), and it claims nothing beyond it.

"May depend on its operands" is decided by the CPU vendors, not by this
repository. An instruction is admitted only if Intel's *Data Operand
Independent Timing Instructions* list (x86-64) or Arm's DIT list (AArch64)
names it. Both lists, with their URLs, retrieval dates (2026-11-07) and the
way each was read and cross-checked, are in
`tools/ct_operand/allowlists.json`: 594 Intel mnemonics, 651 Arm mnemonics
(the SME groups are left out because this library contains no SME code). No
entry was written from memory. Intel's page refuses non-browser clients, so
its bytes could not be pinned by digest; the table was read twice through a
rendering fetcher with independent prompts and the two readings agree
exactly. Arm's page was read from a mirror of Arm's own released XHTML
(2026-03 release) three times; the second reading dropped four entries the
first carried, and a third, targeted reading quoted each of the four from
its category. Re-verify both against a browser copy when the vendors next
update them.

What the lists say about the classes this gate exists for:

| Class | Intel DOIT list | Arm DIT list |
|---|---|---|
| Division | no `DIV`, `IDIV` or SSE/AVX divide | no `SDIV`, `UDIV`, `FDIV` |
| Floating point (subnormal operands included) | no FP arithmetic; only data movement such as `MOVAPS`, `MOVSS`, `XORPS`. Intel's ISA guidance adds that MXCSR may need configuring for some listed instructions | of scalar FP, only `FCSEL` |
| Square root | none | no `FSQRT` |
| Multiply (early termination) | `MUL`, `IMUL`, `MULX`, `PMULUDQ`, `VPMADD52LUQ` … **listed** | `MADD`, `UMULH`, `SMULH`, `UMADDL`, NEON `MUL`/`UMULL`/`PMULL`, SVE `MUL` … **listed** (`SQDMULL` is not) |

So an early-terminating multiply is excluded by the vendor contract, but
only while the vendor's timing mode is in force; see *Runtime modes* below.

### Method, and why this instrument

`tools/ct_operand/ctoperand.c` is a Valgrind tool on VEX IR, built by the
gate from the installed Valgrind headers and archives. Of the three
candidate approaches (a Valgrind tool, a DynamoRIO or Pin client, static
relational analysis such as Binsec/Rel) it is the only one that runs the
existing taint drivers unmodified: it implements Memcheck's
`MAKE_MEM_UNDEFINED` / `MAKE_MEM_DEFINED` client requests, so every driver
in `check_ghash_constant_time._TAINT_DRIVERS` and every `AMA_CT_DECLASSIFY`
site in `src/c` means exactly what it means to the Memcheck lane, and its
coverage is the Memcheck lane's coverage by construction. It needs nothing
`dudect.yml` does not already install.

The tool keeps a byte-granular taint shadow of memory and of the guest
register file and a one-bit shadow per IR temporary, propagated
pessimistically (an operation's result is tainted if any operand is; the
zero idioms `x ^ x` and `x - x` are the only exceptions). At the end of every
guest instruction it records the instruction if any value the instruction
USED as an operand was tainted. Two rules make "used" precise, and each was
forced by a measured false report: a value no register write, store, exit or
helper call consumes is not an operand (the ignored effective address of a
multi-byte `nop`), and a fetch is not a use, so the charge goes to the
instruction that operates on the value rather than to the one whose register
read VEX happened to share (a clang padding `nop [rax+rax]` and the
`and r9b, al` after it read `rax` through one IR temporary). Guest IR is not
optimised before instrumentation (`--vex-iropt-level=0`), so an
instruction's computation stays attached to its own address. Each record
carries class bits taken from the VEX operation that consumed the taint:
DIV, FP and SQRT, generated from the installed Valgrind VEX IR header by
`check_ct_operand.op_class` (the op names say what they compute); BRANCH when
a tainted value the instruction used flows, through IR temporaries, into an
exit guard or an indirect target; and OTHER when one flows anywhere else (a
register, memory, a helper). BRANCH is a property of that data flow, not of
which instruction owns the exit statement: CI's gcc 15.2.0 build put a `je`
in `poly_basemul` whose consumption was recorded with no exit of its own, and
the first version of the tool, which tagged only the exit's instruction,
printed it as an ordinary unlisted instruction. A site is labelled a class (a)
branch only with BRANCH and without OTHER, so an unlisted instruction whose
result also feeds a branch keeps its operand-latency question. The gate
disassembles every recorded address with objdump (Intel syntax on x86-64,
`-M no-aliases` on AArch64, so mnemonics are the architectural names the lists
use; condition code synonyms such as `CMOVZ`/`cmove` are learned by
assembling both spellings, each probe read back by its own label so that
section padding cannot shift the pairing — positional pairing broke on
MinGW's COFF output — and checked on ELF, COFF and Mach-O objects) and
reports `symbol+offset`, the object, the execution count and the call chain.

### The verdict: blocking, with no exemption

* **Every consuming instruction must be on the vendor list.** The run FAILS
  if a secret-derived operand reaches a division, floating-point or
  square-root operation, or any instruction Intel's DOIT list (x86-64) or
  Arm's DIT list (AArch64) does not name. There is no exemption list.
* **A branch is decided by the bit-exact instrument, in the same run.** A
  site whose only tainted use is a conditional exit or an indirect target
  (BRANCH without OTHER) is leakage class (a), and this tool's byte-granular
  shadow over-approximates it. When a run has any such site, the gate runs
  the same driver under Memcheck and FAILS on any conditional jump or move on
  the secret; it never passes a branch on the strength of its label.
* **`--inventory`** reports unlisted sites without failing. It is a
  measurement mode for bringing up a new target; CI never uses it
  (`tests/test_ct_operand_gate.py` fails if a CI step does).
* **A failing site explains itself.** For each consuming instruction outside
  the list, the gate re-runs the driver with `--ct-dump-ir-at` and prints the
  VEX IR under that instruction's IMark: which statement read the secret. It
  exists because the first AArch64 verdict named an `mrs` of DCZID_EL0, which
  VEX lifts to a constant and which takes no data operand. Its first output
  (CI, `fbefa4c`) answered that: VEX had chased a conditional branch in glibc's
  memset and lifted the `mrs` as `PUT(x5) = ITE(guard, 0x10, GET(x5))`, and the
  tool charged the unchanged arm, which held a secret from the caller.
* **The tool is shown only what ran.** VEX's branch chasing joins two
  conditional branches that share a destination into one exit and lifts what
  lies between them into the block under the first one's guard: a register
  write there becomes `PUT(r) = ITE(guard, new, GET(r))` and is evaluated
  whether or not the instruction runs. The tool's shadow of an ITE is the OR
  of its operands, so that is what the `mrs` above was charged for. The tool
  turns chasing off itself, after its command line is read
  (`ct_post_clo_init`), so no option brings it back; a statement under an
  instruction's IMark is then something that instruction did. A CMOV or CSEL
  computes its condition under its own IMark and every arm of it is an
  operand, as before.
  `test_the_tool_is_shown_no_instruction_that_did_not_run` is the pin on
  both architectures: a probe of that shape, the tool, and the tool built
  without the line, which is shown the ITE and charges the write.
  (Corrected 2026-12-06, section 6.6. Until then the tool kept chasing and
  carried a rule for one shape of it, a write of `ITE(guard, v, GET(r))`
  charged for `v` alone. The rule answered the report that prompted it and
  not its cause; "What the translator may not add", below, is the
  measurement. Corrected 2026-11-10: the paragraph before that one said
  amd64 VEX does not chase conditional branches. It does; Valgrind 3.22 on
  x86-64 lifts the probe's `mov $16, %ecx` as `ITE(t11,t15,t24)`.)
* **`--static`** is the same rule, taken over every instruction of named
  archive members, for kernels Valgrind cannot execute (AVX-512, VAES): each
  must be on the list, a control transfer, or padding. Without taint it
  cannot tell secret from public, so it holds both to the rule.

### What the gate found, and how each was cured (2026-11-08)

The first version of this gate reported unlisted instructions as an open
inventory. Every row was then removed at source, the verdict made blocking,
and the targets extended. Each cure's pin is the blocking gate itself: on
the tree before the cure the same command fails with the row named.

| Row | Cause | Cure |
|---|---|---|
| `REP MOVSQ`, `REP STOSQ` (SHA-2, SHA-3 state and buffer copies) | gcc's inline `memcpy`/`memset` expansion; Intel lists the REP forms only at byte, word and doubleword width | `CMakeLists.txt`: GCC on x86-64 builds with `-mmemcpy-strategy=`/`-mmemset-strategy=unrolled_loop:256,rep_byte:-1` (unrolled `MOV` up to 256 bytes, listed `REP MOVSB`/`STOSB` above, public count). Configure fails if GCC rejects the flags. |
| `SHUFPS` (`ama_shake256`, x4 squeeze) | byte-wise `store64_le` vectorised across lanes | `src/c/ama_sha3.c`: one 64-bit store, as `ama_ascon_store64` already was |
| `SHUFPS`, `CWDE` (Kyber compress, Montgomery reduction) | vectorised 64-bit product narrowing; `(int32_t)(int16_t)u` as `CWDE` | `src/c/ama_kyber.c`: Compress_d kept scalar by a value barrier; normalised coefficients zero-extended; `montgomery_reduce` from the unsigned residue with an exact correction, bit-identical (`tests/c/test_kyber_montgomery.c`, 93.7 million inputs, fails on a dropped correction term) |
| `LEAVE` (`ama_ed25519_select15_avx2`) | twelve YMM accumulators spilled to a realigned frame | `src/c/avx2/ama_ed25519_select_avx2.c`: even and odd entries fold into one accumulator set |
| `MOVHLPS` (Ascon key, `sc_is_zero`), `MOVMSKPS` (`sc_is_zero`, clang) | SLP-merged adjacent loads; vectorised OR reduction | value barriers in `src/c/ama_ascon.c` and `src/c/ama_secp256k1.c` |
| `XSAVE`/`XRSTOR` (clang) | ld.so's lazy-binding trampoline in the gate's own driver | the driver runs with `LD_BIND_NOW=1`, as the project links its binaries and the shipped `.so` (`-z relro -z now`); a harness artifact, not library code |
| clang FP-domain moves and logic (`VMOVAPS`, `VMOVUPS`, `VXORPS`, `VANDNPS`, `VMOVLHPS`, `MOVAPD`, `MOVSD`, `SHUFPS`, `SHUFPD`, `ANDPS`, `VSHUFPS`, `VBLENDPS`) | clang's execution-domain pass puts load-to-store chains with no integer instruction in the FP domain, and auto-vectorises scalar secret loops with FP shuffles | AVX2 Keccak x4 restructured plane by plane with an integer pack/unpack (`src/c/avx2/ama_sha3_avx2.c`); Argon2 G with every XOR fused into a BlaMka round (`src/c/avx2/ama_argon2_avx2.c`); scalar secret loops pinned to general-purpose registers in the Kyber and ML-DSA decode, encode, pack and NTT-tail code, base64 `in_range`/`enc6` and Ed25519 `fe_cswap` (`internal/ama_ct_barrier.h`, `ama_ct_value_barrier_u32`) |
| `DIV` (Argon2id `argon2_index_alpha`), **a real secret division** | `J2 % lanes` and `(start + z) % lane_length` on password-derived words | `src/c/ama_argon2.c`: Lemire-Kaser-Kurz `fastmod_u32` for the lane (exact for all 32-bit n and every lane count, checked exhaustively: 1,095,216,660,480 pairs) and one masked subtraction for the index; the reference-lane selection by mask. RFC 9106 vectors unchanged. |
| `VMOVAPS`, `VMOVUPS`, `VXORPS`, `VMOVLHPS` (static, clang: VAES GCM, AVX-512 Keccak x4) | a stack copy of the broadcast YMM round keys; the `set_epi64x` pack; a load-xor-store theta pass | `src/c/avx2/ama_aes_gcm_vaes_avx2.c` broadcasts each round key at its use from a pointer re-read per call (`vaes_rk_fresh`: clang otherwise hoists the keys out of the block loops and spills them), and assembles partial blocks in general registers rather than through `memcpy`, whose call spilled the keystream; mutation: removing either brings back 10 and 3 unlisted moves; `src/c/avx512/ama_sha3_x4_avx512.c` packs in the integer domain and unrolls theta under clang (not under gcc, where unrolling realigns the frame and leaves through `LEAVE`) |
| `MOVHLPS` (`x25519_scalarmult`, MULX+ADX ladder, gcc 13; found with `--assume-adx`) | gcc SLP-vectorised `fe64_cswap` (`PXOR`/`PAND` on limb pairs) and moved halves back to general registers: 4 sites, 510 times per scalar multiplication, on the path every ADX-capable CPU runs and Valgrind's CPUID never selected | `src/c/fe64.h` and `src/c/fe51.h`: each swap word through a value barrier, which keeps the swap scalar; mutation: the pre-fix tree fails at the 4 sites |
| `MOVHLPS` (`x25519_scalarmult+0x12b`, CI gcc 15.2 only) | the 32-byte scalar copy and clamp moved through XMM registers | `src/c/ama_x25519.c` `x25519_copy_clamp`: four 64-bit words through value barriers; gcc 13/14 and clang never emitted the row, so locally the cure is SMOKE and CI's gcc 15 run is its pin |
| `FMOV` general <-> SIMD (AArch64, gcc 13; first AArch64 run, `x25519`) | the auto-vectoriser and register allocator moved the portable C's secret words into the SIMD file: 514 such FMOVs over the library (static census of the cross-built archive), among them the X25519 ladder's output, its all-zero check, P-256 and ML-DSA signing, SHA-256 and bitsliced AES | `CMakeLists.txt`: every portable source on AArch64 GCC/Clang compiles with `-mgeneral-regs-only` (configure fails if refused), after which those objects contain no SIMD instruction at all; the NEON kernels compile without the auto-vectoriser; 514 -> 5, and the 5 left move public values (NTT zetas, the GCM length block, the ChaCha20 block counter) |
| `FMOV` from NEON intrinsics (Keccak theta, AES-256 key schedule; clang: the GHASH multiply) | gcc lowers `vgetq_lane_u64/u32(v, 0)` to FMOV and `vcombine_u64(vcreate_u64(..))` to FMOV + INS; clang routed GHASH's Karatsuba halves (H and the accumulator) through general registers | `src/c/neon/ama_neon_dit.h` pins lane moves to UMOV, DUP and INS; `ghash_mul_neon` keeps every operand in its vector register (PMULL/PMULL2 on lanes in place); NEON AES-GCM equivalence and the SHA-3, ML-KEM, ML-DSA NEON KAT sweeps pass under QEMU |
| `CDQE` (`ama_dilithium_ntt_avx2`, `_invntt_avx2`, CI gcc 15.2) | `(int64_t)` of a secret coefficient in the scalar len <= 4 layers and the Montgomery fallback, emitted as CDQE (Intel lists MOVSXD, not CDQE) | `src/c/avx2/ama_dilithium_avx2.c` `dil_sext32`: zero-extend through a value barrier, then `(z ^ 2^31) - 2^31`; exact for all 2^32 inputs; gcc 13/14 and clang emit no CDQE/CWDE/CDQ in the object. Since 2026-12-06 the kernel has no scalar layer, no fallback and no `dil_sext32`: all eight layers are vector code (VPMULDQ on even and odd lanes), and the row's instruction has nothing left to be emitted for |
| Memcheck-confirmed branch in `ama_argon2_g_avx2` (`argon2id`, CI gcc 15.2) | the loop iterated on a pointer derived from the reference block's address, which is password-derived by RFC 9106's design, so its exit inherited that taint | the reference index is declassified where it becomes an address (AMA_TESTING_MODE only; see the declassification list) |
| `VMOVUPS` (`ama_chacha20_block_x8_avx2`, clang; reached once `aead-bulk` ran 768 bytes) | sixteen saved initial rows beside sixteen working rows overflowed the YMM file, and clang spilled the key-word broadcasts (VBROADCASTSS from memory, merged with the add-back) and the transposed output with VMOVUPS | `src/c/avx2/ama_chacha20poly1305_avx2.c`: the initial rows are re-broadcast at the add-back, each key word from a general register through a volatile barrier (`chacha_bcast_key_word`), and each transposed half is stored as soon as it is formed; clang, gcc 13 and gcc 14 now emit no FP-domain move in the kernel; mutation: the pre-fix kernel fails at its 4 sites |

The instrument itself had two false positives, fixed and pinned: an `OR`
with all ones or an `AND` with zero now yields an untainted result (gcc 14's
`or rax, -1` before a public `div` carried a stale secret into the dividend;
probe `k_ones_div`), and objdump's selector-immediate aliases of `PCLMULQDQ`
(`pclmullqlqdq` ...) are normalised to the listed name.

Extending the targets to every secret-handling primitive found more, also
cured at source and pinned by the drivers that found them
(`check_ghash_constant_time.py --taint`):

* **ML-DSA** (`ml-dsa-sign`, 64 Memcheck reports before): MakeHint
  short-circuited on the secret r0, so a rejected attempt's timing said which
  clause fired -- now branch-free; the hint positions of every attempt,
  rejected ones included, were written at a secret-dependent index -- now
  the bits go to fixed slots and are packed only once the attempt is
  accepted; and the values FIPS 204 publishes or that decide only a
  discarded candidate are declassified at their computation: rho, c~, the
  accepted z and hint, each per-attempt rejection decision (FIPS 204 sec.
  3.6.1 note 3: signing's timing leakage is information about the message,
  not the private key) and each RejBoundedPoly accept bit (the accept pattern
  of uniform nibbles carries no information about any accepted coefficient).
  The driver runs ML-DSA-44, -65 and -87, each through the deterministic
  signer and the hedged one (FIPS 204 sec. 3.4); until 2026-12-04 it ran
  ML-DSA-65's deterministic signer alone, which never enters the eta = 2
  packing and sampling arms the other two sets use.  The first runs of the
  added sets and signer reported nothing; a branch on a secret coefficient
  planted in `dil_polyeta_pack`'s eta = 2 arm, for k = 4 only and then k = 8
  only, passed the old driver and fails this one.
* **ML-KEM key generation** (`ml-kem-keygen`): rho, the encapsulation key's
  trailing field, declassified before SampleNTT.
* **FROST** (`frost-sign`): the zero-scalar, consumed-nonce and
  own-commitment verdicts it returns as errors, declassified.
* **Bulk AEAD decryption** (`aead-bulk`): the tag verdict that bounds the
  decryption (so a forgery writes no plaintext) is the `VERIFY_FAILED` the
  function returns; declassified in the scalar, AES-NI, VAES, NEON and
  ChaCha20-Poly1305 decrypts.
* **Argon2id** (`argon2id`, operand-only): the reference block index, where
  it becomes an address. Unlike every entry above it is not published: it is
  password-derived, and the address channel it opens is RFC 9106 sec. 3.4's
  design (data-dependent addressing), which no implementation can remove and
  which the operand-only target excludes by definition. The index's
  computation stays measured and the blocks' contents stay tainted; gcc 15.2's
  pointer-induction loop in `ama_argon2_g_avx2` is what made the address's
  taint reach a branch.

**Measured, 2026-11-08 (x86-64):** all 24 targets (the 18 above, plus
`ml-dsa-sign`, `ml-kem-keygen`, `hkdf`, `frost-sign`, `aead-bulk` and the
operand-only `argon2id`) pass the blocking gate on the archive under gcc
13.3.0, gcc 14.2.0 and clang 18.1.3; `aead-bulk` also pinned to
`aes-gcm-aesni`, the pin confirmed by the dispatcher; 12 targets on the LTO
shared object; the static listing of the production AVX-512 Keccak and VAES
GCM objects under gcc and clang. CI (`dudect.yml`, `secret-operand-check`
and `secret-operand-check-arm64`) runs every one of these, fail-closed.

### Mutation evidence (section 6.2)

Each plant fed a secret into one real kernel, `kyber_compress_d_impl`
(inlined into `poly_compress`, the ML-KEM re-encryption inside
decapsulation: the KyberSlash site), and was reverted after the run.

| Class | Plant | Result (`--target kyber-decaps`) |
|---|---|---|
| Division | `quotient = n / q` with `q` volatile | FAIL: 24 `div` sites, class DIV, in `poly_compress` and its inlined copies in `kyber_decapsulate_internal`; also FAIL on the LTO shared object (`div rcx` at `poly_compress+0xfe`) |
| Floating point | `(double)quotient * one`, `one` volatile | FAIL: `cvtsi2sd`, `mulsd`, `cvttsd2si`, class FP, 24 sites each |
| Square root | `sqrt((double)q * (double)q)` | FAIL: `sqrtsd` ×16 and `sqrtpd` ×4 (gcc vectorised one copy), class SQRT, plus the conversions as FP |
| Multiply | `quotient * one`, `one` volatile | PASS by default (the vendor lists admit integer multiply); with `--deny IMUL,MUL,MULX` FAIL; the planted run carries 44 two-register `imul` sites against the unplanted run's 20 under the same flags, and the 24 added are in `poly_compress` (16) and `kyber_decapsulate_internal` (8), the same 24 inlined copies the divide plant hit |

`tests/test_ct_operand_gate.py` pins the instrument itself on a small
program (in CI from `ci.yml`'s `security-checks` job, the one pytest lane that
installs Valgrind, under `AMA_CI_REQUIRE_MEMCHECK` so that a skip fails; until
2026-11-07 these tests skipped on every pytest lane and pinned nothing in CI): a secret divide, a secret double multiply and a secret square root
are reported with the right class, a secret multiply is consumed but in no
blocking class, and a divide of a declassified value is not recorded.

### The adversarial build: what a select becomes (2026-12-05)

A mask written as arithmetic is still a comparison to the optimiser.
`0 - (x >> 31)` ANDed with a value is `x < 0 ? value : 0`; clang rebuilds
that select from the shifts in every configuration measured, and what a
select becomes -- a conditional move, a vector blend or a compare and branch
-- is decided by a cost model that moves with the compiler, its version and
the CPU it tunes for. The gate's two ordinary builds measure one such
decision each, and both passed while these were true of the same source:

| Where | Compiler and configuration | What the object held |
|---|---|---|
| AES S-box scan (`ama_aes_sbox_consttime`, and each copy the key expansion inlines) | clang 18.1, x86-64, `-O2` and `-O3`, loop not vectorised | `cmp rcx, rdi; jne; mov r8d, [rdi+rsi]`: the key byte compared with the index, a branch on it, and the table read only when they are equal |
| ML-DSA Decompose, on the secret `w = A*y` in the signing loop | clang 18.1, AArch64, `-O3`, generic / Neoverse N1 / Cortex-A72 tuning, no other flag | `cmp w13, #43; b.le` and `cmp w14, #1023, lsl #12; b.le` |
| base64 encoder's five range masks (`ama_base64_encode_body`: how a private key becomes PEM) | the same AArch64 configuration | 32 `tbnz w, #31` / `tbz w, #31` on values computed from the input's sextets |

The default x86-64 builds had none of these because their loops were
vectorised, or because x86 lowers that select to `sar`/`and`. The AArch64
ones are in the build clang makes with no option at all; this repository's
AArch64 lane ran the gate on the gcc archive only.

`AMA_CT_ADVERSARIAL_CODEGEN` (CMake, clang only, never shipped) builds the
library with that decision taken away, so that a select the compiler formed
is a conditional jump and one that depends on a secret is a Memcheck report
from the ordinary gate:

* **x86-64:** `-fno-vectorize -fno-slp-vectorize` and
  `-mllvm -x86-cmov-converter-force-all` (every CMOV becomes a branch). The
  flags are compile options because clang lets a later `-O3` re-enable the
  vectoriser: placed ahead of the release flags they measured nothing.
* **AArch64:** the portable sources are `-mgeneral-regs-only` already. The
  pass that makes the branches is LLVM's select optimisation, which AArch64
  runs at `-O3` on the selects of innermost loops under generic, Neoverse
  and Cortex-A72 tuning and not under Apple's
  (`-mllvm -aarch64-select-opt=false` removes every branch in the table
  above, and so does `-mcpu=apple-m1`). The build sets
  `-mispredict-default-rate=0` and its three gain thresholds to "always".

First runs, on the tree as it stood:

* x86-64, clang 18.1.3: 11 of the gate's 25 targets failed (`x25519-batch`,
  `ecdsa`, `kyber-decaps`, `ghash`, `aead-verify`, `secp256k1-seckey`,
  `ml-kem-keygen`, `ml-dsa-sign`, `aead-bulk`, `argon2id`, `api-surface`), on
  119 Memcheck-confirmed conditional jumps in 13 functions.
* AArch64, clang 18.1.3 (cross-compiled; counted from listings, because
  nothing here executes AArch64 under Memcheck): against the same source
  built with the pass off, the default build had more conditional branches
  in four functions -- `ama_base64_encode_body` (48 against 16),
  `dil_sign_internal` (194 against 189), `dil_polyveck_use_hint` (21 against
  14, verification) and the `ama_kyber_debug_ntt_roundtrip` self-check (490
  against 481) -- and the adversarial flags added `dil_keygen_internal` and
  `dil_pubkey_from_sk` (two each: the conditional add of q on `t`).

| Site | Mask | Cure |
|---|---|---|
| `ama_aes_bitsliced.c`: S-box scan, SubBytes | byte equality | SSE2 intrinsics where the target has them (sixteen table entries per step: `PCMPEQB`, `PAND`, `POR`, `PSADBW`); elsewhere, and in `ama_aes_sbox_consttime` itself where the compiler does not optimise (an unwrapped leaf, and unoptimised the vector form's frame is 580 to 612 bytes), the scalar scan with its mask through `ama_ct_value_barrier_u32` |
| `ama_dilithium.c`: `dil_decompose` (two), `dil_polyeta_unpack`, `dil_caddq` | sign of a difference | on x86-64 the polynomial loops are SSE2 intrinsics (below); the scalar forms every other target compiles have a barrier on each mask |
| `ama_kyber.c`: `csubq`, `coeff_normalize` | sign | on x86-64 one SSE2 loop, `poly_normalize`; the scalar form has the barrier, and reads the sign from the zero-extended coefficient (below) |
| `ama_chacha20poly1305.c`: Poly1305 final reduction | borrow of `h - p` | barrier |
| `ama_secp256k1.c` `sc_is_zero`; `ama_x25519.c` batch all-zero test | non-zero | barrier on the bit |
| `ama_argon2.c`: reference-index wrap; same-lane test (`argon2_eq_mask`) | `sum >= lane_length`; equality | barrier on each |
| `ama_base64.c` `in_range` | sign, widened | barrier on the mask **as it is used** |

The last row is a rule, not a detail. `in_range` already had a barrier, on
the value the sign was taken from: `barrier(x) >> 31`, then `0 - that`. The
compiler could not see how `x` was computed, and did not need to: the result
was provably the sign of something, and it branched on that. A barrier hides
what is behind it and nothing in front of it, so it goes on the mask after
the mask is widened (`src/c/internal/ama_ct_barrier.h`).

Two of those rows were found by CI's compilers and by no other. The cures
were first measured with gcc 13.3, gcc 14.2 and clang 18.1; run again in an
Ubuntu 26.04 root with the runner's gcc 15.2 and clang 21.1.8, the lane
failed twice more:

* gcc 15.2 compiled the barriered `csubq` with `CWDE` on the coefficient --
  30 sites in `poly_compress` and `kyber_decapsulate_internal`. `a >> 15`
  widens `a` to `int` first, the barrier wants the result in a 32-bit
  register, and that compiler widened with the one sign extension Intel's
  list does not name (it lists `MOVSX`). The sign is now read from the
  zero-extended coefficient, `(uint32_t)(uint16_t)a >> 15`.
* clang 21.1.8 formed a select from Argon2id's same-lane mask and the
  adversarial build emitted it as `js` in `ama_argon2id_core`; clang 18.1
  formed none there. The mask is behind the barrier.

A mask that is safe under the compilers on a desk is a measurement of those
compilers, and so is one that is safe under the runner's.

**The wheels' compiler.** The Linux wheels are built by neither. `release.yml`
builds them with cibuildwheel in `manylinux_2_28`, whose compiler is the
image's own GCC 14 (gcc-toolset-14: 14.2.1 20250110, Red Hat 14.2.1-11), and
until 2026-12-05 no lane had run the gate on a library that compiler made.
Built in the image the pinned cibuildwheel resolves that name to
(`quay.io/pypa/manylinux_2_28_x86_64@sha256:b74a5b6f...`, unpacked here layer
by layer against its digests), the shared library of this branch's pushed
head failed two of the twelve targets the gate then ran on a shared object:

```
MOVHPS: `movhps xmm8,QWORD PTR [rsp]`  [x25519_scalarmult+0x3228, 38x]    (x25519)
MOVHPS: `movhps xmm8,QWORD PTR [rsp]`  [x25519_scalarmult+0x3228, 76x]    (x25519-batch)
```

GCC 14's SLP vectoriser pairs two adjacent limb stores of the squaring chain
in `fe64_invert_with_ops` into one 128-bit store, and assembled the vector
from a limb it had spilled. MOVHPS is not on Intel's DOIT list. The same
compiler's build of `main` (`c0f2254`) and of the 5.0.0 release commit
(`702e253`) has no MOVHPS on that path and passes both X25519 targets, so no
released wheel carried this one; `f827341`, on the branch that added the
register clearing at the public exits, has it. Nothing in the source chose
between the two.

The second finding was in those releases, and no target could have shown
it. The same instruction is in that compiler's `ama_sha3_512`: the loop
that XORs a rate block into the Keccak state is vectorised two lanes to a
step, and each pair of state lanes is loaded with MOVQ and MOVHPS, at eight
sites. The state is public (zero) while the first block is absorbed and
secret afterwards, and nothing in the library hashes more than one block of
secret with SHA3-512 (ML-KEM's G takes 33 and 64 octets), so the gate's
targets passed over the eight sites. A caller's secret longer than 72
octets reaches them. Until that day no driver hashed a secret message at
all: every hash was reached as the KDFs and the signature schemes call it.
The `hkdf` taint driver now gives a 400-octet secret, as the message, to
every public hash and XOF the header declares, one-shot and incremental
(more than two blocks of the widest rate, split inside a block), and on the
shared library and on the archive that image built from the tree before the
cure it reports eight sites, each reached twice:

```
MOVHPS: `movhps xmm12,QWORD PTR [rsp+0x48]`  [ama_sha3_512_inner+0x12e, 2x]    (hkdf)
```

The image's builds of `main` and of the 5.0.0 release commit have the same
eight sites in `ama_sha3_512`, so the 5.0.0 Linux wheels are to be assumed
to have them (the released files themselves were not read). gcc 13.3 and
15.2 and clang 18.1 and 21.1.8 pass the extended driver on the same source.

`src/c/ama_x25519.c` and `src/c/ama_sha3.c` are now compiled with
`-fno-tree-vectorize -fno-tree-slp-vectorize`. Both work on 64-bit words in
general registers; in X25519 the vectoriser's own instructions were 175 of
709,003 a scalar multiplication retires (gcc 15.2), and SHA-3's rounds are
the Keccak kernels', which are other translation units. With the flags
neither path has the instruction. GCC records them per function, so they
survive LTO; a function of these files that LTO inlines into another file's
is compiled as that file is, so what holds the property is the lane and not
the flag.

The lane is in both gate jobs, per architecture, and builds two libraries
inside the wheel image (`uses: docker://...@sha256:`, so
`tools/check_docker_pins.py` reads the pin; the build script refuses a
compiler outside the image's toolset, because AlmaLinux 8 also has a GCC 8.5
at `/usr/bin/gcc`). The shared library is the wheel's, LTO on, and takes the
targets a shared object can take (thirteen on x86-64, and twelve on
AArch64, which has no SSE2 fold), under the operand gate and, on x86-64,
the taint lane. Twelve targets cannot run on a shared object
(their drivers call symbols it does not export, or meet a branch that
`AMA_CT_DECLASSIFY` marks only in `AMA_TESTING_MODE`), so the image also
builds that archive, as every archive lane here does, and it takes every
target and every extra run the runner's own archive gets: twenty-five
operand targets and the taint lane's twenty-four on x86-64, with the AES-NI
and MULX+ADX runs, and twenty-four operand targets on AArch64. The first
form of this lane ran a shared object only, on twelve targets; that the
rest were then measured under no wheel compiler was found while narrowing
the X25519 cure, and that `ed25519-sign-sse2fold` could have been one of
the twelve and was not, while counting them (CHANGELOG, 2026-12-05). The
gates run on the runner against what the image left. The AArch64 job had measured no shared object at all, of any
compiler: its archive is built without LTO and the wheel's library with it.
`tests/test_ct_operand_gate.py` holds the images to the cibuildwheel commit
`release.yml` pins, so the lane moves when the wheels' compiler can.

**What the barrier costs, and what replaced it where it did.** The barrier
is an empty `asm` statement and no vectoriser crosses it. With it on
ML-DSA's masks, gcc 15.2 stopped vectorising the loops that reduce and
round, and key generation, signing and verification cost 2.83%, 6.48% and
2.94% more instructions (callgrind, ML-DSA-65, against the unbarriered
tree); ML-KEM-1024 cost 0.8% to 1.6% more for two barriers a coefficient in
front of `ByteEncode_12` and `Compress_d`. A select the compiler cannot see
is one remedy; a loop with no select in it is the other, and a vector
compare has no branch to become. Where the target has SSE2 (every x86-64)
those loops are written with intrinsics: in `ama_dilithium.c` the
conditional add of q, Power2Round, Decompose, UseHint and skDecode's range
accumulator, four coefficients to a step; in `ama_kyber.c` the
normalisation to `[0, q-1]`, eight to a step. Measured the same way after:

| Operation | Unbarriered tree | Barriers only | SSE2 loops |
|---|---|---|---|
| ML-DSA-65 key generation | 870,653 | 895,279 | 870,624 |
| ML-DSA-65 signing | 5,591,844 | 5,954,190 | 5,592,296 |
| ML-DSA-65 verification | 911,703 | 938,471 | 908,216 |
| ML-KEM-1024 key generation | 513,244 | 521,444 | 498,948 |
| ML-KEM-1024 encapsulation | 582,224 | 587,348 | 573,002 |
| ML-KEM-1024 decapsulation | 750,964 | 757,115 | 739,829 |

(Retired instructions per operation, `benchmarks/measure_instruction_counts.py`,
gcc 15.2.0, default build flags, driver `-march=x86-64-v3`, in the Ubuntu
26.04 root; the first column reproduces the figures CI's runner recorded for
that commit to the instruction.) The S-box scan gained more than it was
asked to: sixteen table entries a step is also simply less work than one.
`aes_256_gcm_encrypt` of the same driver on the software path
(`AMA_DISPATCH_ONLY=sha3-avx2x4`, which leaves AES-GCM on the generic,
table-scanning kernel) went from 4,229,927 to 1,484,131 instructions a call
under gcc 15.2, 2.85 times fewer.

A second implementation of a rounding function is where a signature scheme
breaks quietly, so each is held to its definition on every input:
`tests/c/test_ml_dsa_rounding.c` runs the four ML-DSA loops on every
coefficient in `[-2q, 2q]`, for each parameter set and with and without a
hint, against FIPS 204's Algorithms 35, 36 and 40 computed in the test with
the remainder operator; `tests/c/test_kyber_compress.c` (test 6) runs the
ML-KEM loop on every value of `[-q, 2q-1]` in every lane. The oracles are
the standards' definitions, not the scalar forms, so on a target with no
SSE2 the same tests hold the scalar loops.

The mutation runs that followed found two guards nothing constrained. With
skDecode's range accumulator replaced by zero, no C test failed:
`tests/c/test_ml_dsa_skdecode.c` now gives the signers, the private-key
check and the public-key derivation a key with each out-of-range encoding
of a coefficient of s1 and s2. And with ML-KEM's encoders no longer
normalising what they encode, only the test of the normalising loop itself
failed: every polynomial the suite's key generations and encapsulations
handed `ByteEncode_12` or `Compress_d` was canonical already. Test 7 of
`tests/c/test_kyber_compress.c` gives both encoders every value of
`[-q, 2q-1]` at each of the five widths and holds the octets to FIPS 203
computed in the test (a mod q, Compress_d with a division, ByteEncode_d as a
bit stream).

After the cures: the x86-64 adversarial build passes all 25 targets (clang
18.1.3 locally; clang 21.1.8 in an Ubuntu 26.04 root, CI's compiler), and
the default AArch64 clang build has the same number of conditional branches
in every function as the build with the pass off. The AArch64 adversarial
build still differs in four functions, none of which holds a secret: the two
`ama_kyber_debug_*` round trips (fixed test vectors), `ama_ed25519_wnaf_bytes`
(public verification scalars, variable-time by its own contract) and
`dil_polyveck_use_hint` (verification).

Labels (AGENTS.md section 6.4). The x86-64 cures are PIN against the
adversarial lane: the unfixed tree fails it at the named functions and the
fixed tree passes. The AArch64 cures are established from listings only
here; the two AArch64 steps of `secret-operand-check-arm64` (the clang
archive, and the adversarial one) are their dynamic measurement, and the
first place a clang-built AArch64 library is executed under the gate.
(The clang archive has run once, and what it found is below; the adversarial
archive and the wheel-image libraries had not run when this was written,
because the job stops at its first failing step.)
`tests/test_ct_operand_gate.py` holds the option and both lanes in place
(eleven mutations of the CMake block and the workflow, each failing a named
test), and the wheel-image steps of both jobs, their build script, the
per-source option on `ama_x25519.c` and `ama_sha3.c`, the `hkdf` driver's
hashes, the shared-object target lists and the cibuildwheel pin they follow
(thirty-five mutations of the first five, each failing a named test). The wheel-compiler cures are PIN on
x86-64 against the lane itself: the image's build of the tree without the
option on `ama_x25519.c` fails `x25519` and `x25519-batch`, its build
without the option on `ama_sha3.c` fails `hkdf`, on the shared library and
on the archive, and with both it passes every target.

The SSE2 loops and their tests were mutated on the final code (CHANGELOG,
2026-12-05, has the table). Twenty-one mutants of the ML-DSA loops each
fail `tests/c/test_ml_dsa_rounding.c`, and eight of them pass the
known-answer suite; nine of the range gate and of its callers fail
`tests/c/test_ml_dsa_skdecode.c` and nothing else; seven of the ML-KEM
normalisation and of the encoders' use of it fail
`tests/c/test_kyber_compress.c`, five of them nothing else; nine of the
scalar forms, cross-built for AArch64 and run under QEMU, each fail. Two
mutants survive and can fail nothing, because what they delete guards
nothing: the `c > eta` half of skDecode's range term (the decoder computes
eta minus an unsigned field) and the normalisation in front of
decapsulation's message decode (`poly_reduce` leaves `[0, q]`, and
`Compress_1(q) = Compress_1(0)`).

What the AArch64 clang step found on its first run. On `d70cf48` the clang
archive passed 22 of the 25 targets and failed `ecdsa`, `nistp-ecdsa` and
`api-surface` on something that is not a select: `mrs x16, nzcv` and
`msr nzcv, x16` in `nistp_mont_mul` and in secp256k1's `sc_mont_mul`. At
`-O3` with `-funroll-loops` clang (18.1.3 and 21.1.8) joins the top-word
carries of the product pass and of the reduction pass into one
add-with-carry chain and keeps the carry flag across the code between them
by moving NZCV to a general register and back. The carry is secret, and
neither instruction is on Arm's DIT list. gcc 13.3 does not do it; clang does
not at `-O2`, `-O1`, `-Os` or without the unrolling; and the same compiler
makes the same pair of the 5.0.0 release source. The cure is one
`ama_ct_value_barrier_u64` on the top word of the product pass in each
function, which the compiler cannot carry a flag through. Its place was
measured on seven compiler and target pairs (CHANGELOG, 2026-12-05); it
makes `secp256k1_ecdsa_sign` 0.16% cheaper under the runner's gcc. That
step of the gate is the PIN: it is what failed without the barrier. A
listing is the local check (`clang --target=aarch64-linux-gnu`, the archive
flags, no `nzcv` in either object at any level or in the adversarial
build). At `-mcpu=neoverse-n1` and `-mcpu=cortex-a72` clang makes fourteen
such pairs in `nistp_shamir`, with or without the barrier: that function is
ECDSA verification's, on public scalars and points.

What this does not measure. cl.exe, which builds the Windows wheels: no
taint instrument runs on Windows and nothing here reads its output for
these loops; on that compiler the S-box scan keeps the code it had and the
barrier is a `volatile` round trip. Apple clang, which builds the macOS
wheels: Apple tuning does not enable the select pass, which is a property
of the compiler as measured (clang 18.1 `-mcpu=apple-m1`), not something a
lane here executes; and upstream clang with that tuning does make the NZCV
pair above of the 5.0.0 source, so the macOS arm64 wheels are to be assumed
to hold it until a library Apple clang built is read. The wheel-image lane is the Linux wheels' compiler only, and
its AArch64 half, like the two clang steps of that job, is first measured
by CI: nothing on the host these were written on executes AArch64 under
Memcheck. (That measurement, when a later commit made denser NEON code, was
that Memcheck could not translate it: "What Valgrind can translate on
AArch64", below.) The twelve targets that need `AMA_TESTING_MODE` are measured on
that compiler's archive, built without LTO, and not on the object the wheel
ships, as for every other compiler here. A hash over a secret message is
measured through the public entry points and at the lengths the `hkdf`
driver gives them; a hash a caller reaches some other way is measured as
that caller's driver reaches it. gcc: no option that makes it emit a branch for every
conditional it could was measured; its builds are held by the ordinary
lanes. And a select outside an innermost loop on AArch64 is converted only
with profile data, which no build here supplies.

### What the translator may not add (2026-12-06)

Both instruments read the program through Valgrind's translator, and the
translator has two settings that change what an instrument is shown without
changing what the program does: how long a superblock may be, and whether a
block is extended past a conditional branch. A verdict that moved with
either would be a verdict about Valgrind.

*Chasing.* Measured on x86-64 (Valgrind 3.22, the gcc 13.3 test archive),
every driver run under the operand tool with chasing and with
`--vex-guest-chase=no`. For 24 of the 25 the two reports name the same
instructions. For `nistp-ecdsa` they do not: 3,451 sites with chasing, 3,402
without, the 3,402 a subset. The 49 are 34 instructions of
`nistp_ecdsa_sign_core` and 15 of `nistp_mont_pow`, five of those a `jb` on
a bit of the exponent, charged as a branch on a secret. The exponent there
is the public `m - 2`. The IR the tool is shown for those fifteen is the
same either way; what differs is the taint that reaches them. A register
written under a guard keeps the OR of the guard's taint, the new value's
and the old one's, and everything computed from it afterwards inherits
that. The probe in the test shows it on three instructions: a tool that
chases charges the write of the constant, and then the `mov` that reads the
register, which by then holds the constant. The tool's rule for a guarded
write reduced what the write itself was charged and left the register's
shadow the OR it had been, so it answered the `mrs` and not this. Which
write in the P-256 driver the 49 descend from was not traced; the remedy
does not depend on it. With chasing the count also moved with the block
length: 3,451 from 13 instructions a block up, 3,402 at 12 and at 1, where
the extension no longer fits. None of the 49 is off the vendor list, so no
verdict was wrong. A report that grows when the translator speculates is
still a report of something that did not happen, and the next could be an
unlisted instruction, as the first, on AArch64, was. The tool now turns
chasing off, set the way Callgrind sets it for its own accounting, and the
rule is removed with the case it handled. Every driver's site count and,
for the 22 whose count is the same on every run, its count of consumptions are
what the previous tool gave with `--vex-guest-chase=no`.

*Block length.* Without chasing, each driver's report was taken at
Valgrind's default of 50 instructions a block, at 12 and at 1. The sites are
the same at all three for every driver. Two instructions of `api-surface`
lose their BRANCH class at length 1 and keep OTHER (a `test` whose flags the
`je` after it reads: the tool follows a value to a branch inside one block,
and at one instruction a block the `je` is the next block). That class is
not what the verdict reads for a listed instruction, and at 12 nothing
differs. Memcheck's reports for its 24 drivers and its canary are the same
at 50 and at 12.

What this does not measure: the AArch64 front end, on which no host here
can run either tool. The property measured is the block builder's, which is
shared (`VEX/priv/guest_generic_bb_to_IR.c`), and the AArch64 lane runs the
probe, the gate and the 24 drivers under the same two settings.

### What Valgrind can translate on AArch64 (2026-12-06)

CI on `f2275a3` failed the clang step of `secret-operand-check-arm64` (job
145903748599) on `ml-dsa-sign` and `api-surface`, with no finding: the
operand tool passed both drivers, sent one branch-only site of each to
Memcheck as it had on `2748418`, and Memcheck stopped while translating
`ama_dilithium_invntt_neon`:

    vex: priv/host_arm64_defs.c:2829 (genSpill_ARM64): Assertion `offsetB < 4096' failed.

The gate reported INCONCLUSIVE, which fails the lane, as it must. Valgrind's
AArch64 back end addresses a spilled vector register with an immediate of 12
bits, and the spill area begins 2,784 bytes from the guest state pointer
(after the registers and the two shadow copies of them, 928 bytes each), so
one superblock can hold 82 sixteen-byte vector spills. Memcheck with origin
tracking keeps a shadow value and an origin for every temporary, and for the
densest block clang 18.1 makes of the rewritten inverse transform that was
more than 82. That transform was rewritten in that commit; gcc's code for
it needs fewer.

The limit is per superblock, so the remedy is a shorter one: both Valgrind
runs of the gate pass `--vex-guest-max-insns=12` on AArch64
(`_VALGRIND_AARCH64_GUEST_MAX_INSNS`, `tools/check_ghash_constant_time.py`).
It changes how the program is cut into blocks and nothing about what it
computes, and the section above is the measurement that the reports do not
move with it. If the back end stops again the gate names that assertion in
its output, so that it is not read as a driver's crash.

The figure was chosen by measurement, without an AArch64 host. Valgrind
ships its translator as a library for every guest, so an x86-64 process can
translate AArch64 code for an AArch64 host and stop before running it. A
harness did that for every instruction of four builds of the whole library
as a block start, under Memcheck's own instrumentation pass built from the
distribution's source package (`MC_(instrument)`, origin tracking on), and
recorded the highest vector spill slot each needed. A superset of the real
starts, since a real run begins blocks only where control arrives.

| Build | 50 (default) | 16 | 12 |
|---|---|---|---|
| clang 18.1.3 | aborts (eight starts in `ama_dilithium_invntt_neon`) | 42 | 37 |
| clang 18.1.3, `AMA_CT_ADVERSARIAL_CODEGEN` | 79 | 49 | 38 |
| gcc 13.3, LTO | 58 | 35 | 28 |
| gcc 15.2 | 48 | 41 | 35 |

Slots of the 82, Memcheck with `--track-origins=yes`. The operand tool,
which keeps one shadow bit a temporary, needed 52 at the default on the
first build and 23 at 12; it had not stopped, and is bounded with the same
figure before a compiler makes a denser block. At 12 the densest block of
any of the four needs under half of what there is.

The harness agreed with the runner where the two can be compared: it aborts
in the function the runner aborted in, and the block the runner named is
one slot under the limit in it and over in the run, so it reads at least a
slot low there. The margin at 12 is 44 slots. It is not in the tree: it links
Valgrind's static archives and a copy of Memcheck's translation pass, and
what it established is recorded here and held by the lane.

### Tiers analysed, and not

* **Analysed, dynamically (x86-64, Valgrind's CPU model: AVX2, AES-NI,
  PCLMULQDQ, no AVX-512):** the default dispatch wiring on that model (AVX2
  Kyber and ML-DSA NTT, BMI2 Keccak, AVX2 Keccak x4, the AVX2 Ed25519
  niels-select fold, AVX2 ChaCha20 x8 and Argon2 G, AES-NI + PCLMULQDQ GCM),
  plus the scalar AES-GCM the `ghash` and `aead-verify` drivers force and
  the AES-NI tier pinned; on the archive under gcc and clang and on the
  shipped `.so`.
* **Analysed, dynamically, with `--assume-adx`:** the X25519 MULX+ADX ladder
  and the P-256/384/521 MULX Montgomery multiply, the kernels production
  selects on every ADX-capable x86-64 CPU. Valgrind 3.22 executes ADCX/ADOX
  but reports CPUID ADX clear, so until 2026-11-08 no Valgrind lane (taint,
  count or operand) had selected them. The AMA_TESTING_MODE archive honours
  `AMA_TESTING_ASSUME_ADX=1` when CPUID reports BMI2 (`src/c/ama_cpuid.c`;
  absent from every shipped object, `tests/c/test_cpuid_assume_adx.c`), and
  a run is trusted only when the library confirms it and, for the operand
  gate, a MULX consumed the secret. The first such run found gcc's
  vectorised `fe64_cswap` (below). The Ed25519 MULX instantiation is an
  opt-in benchmark override, off by default, and is not measured.
* **Analysed, dynamically (AArch64, natively on `ubuntu-24.04-arm`):** the
  same targets against Arm's DIT list, on the NEON and Crypto Extensions
  tiers that runner's dispatcher selects, under gcc (the runner's compiler)
  and, since 2026-12-05, under clang twice: as it builds the library, and in
  the adversarial build above. Until then clang on AArch64 was not run under
  Valgrind at all, and its code shape had been checked statically for the
  GPR <-> SIMD moves only. Apple's clang (the macOS arm64 wheels) is still
  not executed under the gate by any lane.
* **Analysed, statically:** the AVX-512 Keccak x4 and the VAES AES-GCM
  kernels, every instruction of their production objects, under gcc and
  clang. This settles class (c) for them as an over-approximation; their
  classes (a) and (b) are not dynamically checked, because nothing here
  executes them under taint. They are functionally checked on AVX-512
  hardware (`kat_sweep__sha3-avx512x4__*`, `test_aes_gcm_vaes_equiv`).
* **Not analysed:** SVE2 (Valgrind implements no SVE); the opt-in Ed25519
  MULX override (`ama_ed25519_set_mulx_override(1)`); scalar tiers the
  default wiring replaces, except where a `--dispatch-only` pin exists; the
  opt-in AVX2 X25519 batch kernel's alternative selections; MSVC builds.
* **Argon2id** (`argon2id`, operand-only): its memory addressing is
  data-dependent by RFC 9106's design, which no implementation can remove, so
  it is not a Memcheck taint target; how the index is computed is
  implementation, and class (c) and the branch question are checked.

### Runtime modes: DOITM and PSTATE.DIT

The vendor lists are contracts about a mode. Arm: with PSTATE.DIT = 0 "the
architecture makes no statement about the timing properties of any
instructions". Intel: the listed instructions are data-operand independent
in DOIT mode, and parts that predate Ice Lake (Core) or Gracemont (Atom) and
do not enumerate the control may be assumed to behave that way.

The library **does not enable either mode on its own**, and it now reports
what it can see (`include/ama_dispatch.h`):

* `ama_ct_hw_mode_status()` — ENABLED / DISABLED / NOT_IMPLEMENTED /
  UNKNOWN for the calling thread; `ama_ct_hw_mode_control()` names the
  control (`arm-pstate-dit`, `intel-doitm`, `none`).
* `ama_ct_hw_mode_enable()` — where the system reports FEAT_DIT to user
  code, which is AArch64 Linux (HWCAP_DIT) and Apple arm64
  (`hw.optional.arm.FEAT_DIT`), it sets PSTATE.DIT for the calling thread,
  which EL0 may do, and returns ENABLED. Elsewhere it changes nothing; on
  an AArch64 system with no probe here (Windows on Arm) it returns UNKNOWN
  whether or not the core has the feature.

On x86-64 the library cannot know: DOITM is enumerated in
`IA32_ARCH_CAPABILITIES` and controlled by `IA32_UARCH_MISC_CTL`, both MSRs,
and `RDMSR` from user mode faults (measured, SIGSEGV on Linux). An Intel part
that enumerates `IA32_ARCH_CAPABILITIES` therefore reports UNKNOWN; one that
does not, and every non-Intel part, reports NOT_IMPLEMENTED.
`tests/c/test_ct_hw_mode.c` checks each answer against its own CPUID / HWCAP /
`MRS` probe; it was run on x86-64 and, under QEMU, on AArch64 with and
without FEAT_DIT, and each of three planted defects (x86 enable claiming
ENABLED, AArch64 enable not writing DIT, the HWCAP guard removed) makes it
fail. The Apple build shares that code and differs in the probe alone; the
macOS arm64 CI jobs run the test and require its ENABLED line, so a probe
that asked for the wrong name fails there.

**Deployment requirement.** Where the guarantee matters:

* **AArch64:** call `ama_ct_hw_mode_enable()` on every thread that performs
  secret-dependent operations, and check that it returned
  `AMA_CT_HW_MODE_ENABLED`. On a core without FEAT_DIT there is no vendor
  timing statement for any instruction. A return of
  `AMA_CT_HW_MODE_UNKNOWN` (Windows on Arm) means the library set nothing:
  the deployment sets PSTATE.DIT itself or does not have the guarantee.
* **Intel x86-64:** DOITM must be enabled by privileged software (the OS or
  hypervisor writing `IA32_UARCH_MISC_CTL[0]` on every logical processor);
  the library cannot assume or verify that privilege. On parts that do not
  enumerate the control, Intel's statement covers only the generations it
  names.
* **AMD and other x86-64 vendors:** this repository found no vendor list
  equivalent to Intel's; the gate's x86-64 allowlist is Intel's, and makes
  no claim about other vendors' parts.

### Out of scope, named

This gate does not establish resistance to power, electromagnetic or
acoustic side channels, fault attacks, speculative-execution leaks, or
frequency-scaling channels (Hertzbleed); Intel's own list says a listed
instruction is not thereby resistant to power, thermal or frequency
channels. It does not establish that the library is constant-time. It
checks one thing — that no secret-derived operand reaches a division,
floating-point or square-root operation, plus the inventory of unlisted
instructions — on the paths the taint drivers execute, on the builds and the
tier named above.
