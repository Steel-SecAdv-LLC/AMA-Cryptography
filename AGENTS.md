# Engineering Operations Directive

**Applies to:** every automated agent and every contributor operating on this
repository.
**Status:** binding. This directive is read before the first tool call of a
session, not after.
**Authority:** subordinate to `INVARIANTS.md`; superior to convenience,
convention, and individual preference.

---

## 1. Purpose and scope

This repository implements a cryptographic library with no third-party
cryptographic dependencies. Every primitive is native to this tree. There is no
upstream implementation to catch an error made here, and no downstream consumer
positioned to detect one. The correctness burden terminates in this repository.

This directive states what the repository requires of anyone modifying it: the
standard of evidence, the order of precedence when requirements conflict, the
classification of findings, and the enforcement model. It is written to remain
valid independent of who maintains the repository.

The repository requires confidence and fidelity. Work is complete when it is
proven, not when it is plausible.

---

## 2. Order of precedence

When requirements conflict, they resolve in this order. A lower item never
justifies compromising a higher one.

| Rank | Requirement |
|---|---|
| 1 | **Security invariants** — the 53 numbered invariants in `INVARIANTS.md` |
| 2 | **Correctness** — conformance to FIPS/RFC, ACVP and KAT agreement, ABI truth |
| 3 | **Reproducibility** — deterministic builds, byte-equal artifacts, pinned corpora |
| 4 | **Performance** — measured throughput and instruction counts against their floors |
| 5 | **Developer convenience** — build ergonomics, run time, tooling comfort |

A change that improves rank 4 by weakening rank 1 or 2 is rejected regardless of
the magnitude of the improvement. A change that cannot satisfy rank 1 is
escalated to the repository maintainer for a decision; it is not resolved by the
agent bending the invariant.

---

## 3. System architecture

Read `ARCHITECTURE.md` in full before substantive work. Summary:

Native C cryptographic core with a Python application layer and zero external
cryptographic dependencies. ML-KEM-1024, ML-DSA-65, SLH-DSA, Ed25519, X25519,
secp256k1, P-256/384/521, AES-256-GCM, ChaCha20-Poly1305, SHA-3, HKDF, Argon2id
and FROST are implemented under `src/c/`. The Python layer calls those kernels.
`hashlib` is confined to the five files `tools/check_stdlib_hash_boundary.py` pins
with exact reference counts: the pre-execution trust bootstrap, plus two
comparators whose output the library never emits (POST's hashlib cross-check of
the SHA3-256 KAT, and `hybrid_combiner`'s test-only HKDF reference).

| Path | Contents |
|---|---|
| `src/c/` | Cryptographic primitives. No vendored crypto. No suppressions. |
| `src/c/{avx2,avx512,neon,sve2}/` | SIMD kernels, CPUID-gated, each pinned by KAT |
| `src/c/dispatch/` | Runtime backend selection |
| `include/` | Public C ABI; every exported symbol is declared here |
| `ama_cryptography/` | Python package: crypto_api, key_management, posture, monitoring |
| `tests/c/`, `tests/` | 113 C test suites, 304 Python test modules |
| `tools/check_*.py` | Gate scripts that enforce the invariants |

Design constraints governing all changes:

1. Standardized primitives only — NIST FIPS and IETF RFC. The composition
   protocol is original work; the primitives are not.
2. Defense in depth: independent layers, so that a single failure is not total.
3. Constant-time execution for every secret-dependent operation.
4. Graceful degradation applies to optional components. It never applies to
   cryptography (INVARIANT-7).
5. Performance claims name the host, the build flags, and the artifact.

---

## 4. The invariant framework

`INVARIANTS.md` contains 53 numbered invariants. They are enforced by gate
scripts, not by convention, and they take precedence over any other guidance in
this repository. Before modifying an area, read the invariant governing it.

1. Zero External Crypto Dependencies
2. Fail-Closed CI
3. Observable Failure States
4. Pinned Action References
5. Input Validation at Python/C Boundary
6. Secret Key Zeroing on All Exit Paths
7. No Cryptographic Fallbacks, Ever
8. Deterministic Reproducible Builds
9. Maximum Exception Scope in Crypto Paths
10. Signed Commits on Protected Branches
11. SBOM as Release Gate
12. Constant-Time for All Secret-Dependent Operations
13. No Unjustified Static-Analysis Suppressions
14. CVE Ignore-List Hygiene
15. Thread-Safe CPU Dispatch via Platform Once-Primitive
16. Honest Compliance and Audit Claims
17. Module Integrity Signing Stays Build-Time and Ephemeral
18. ACVP Self-Attestation Coupled to CI Coverage Floors
19. Hybrid KEM Combiner Is Security-Critical
20. Constant-Time AES Remains the Default
21. X25519 Low-Order Outputs Rejected
22. AEAD Nonce Durability Fails Closed
23. No Credential Material in the Public Tree
24. Pinned Action SHAs Resolve Upstream
25. Workflow Runner Labels and Commands Valid
26. Ed25519 Signatures Have a Canonical S
27. X25519 u-Coordinates Reduced Before Use
28. ECDSA Signatures Low-s and Strictly Encoded
29. ECDSA Public-Key Coordinates Canonical
30. Agent-Instance Persistence Operator-Authorized
31. Every PR Job Reachable From Its Gate
32. Documented Install Commands Resolve
33. Every Fuzz Harness Registered Everywhere
34. Low-s Is a Property of the Sign/Verify Pair
35. A Selector Never Resolves Weaker Than Asked
36. No Other Implementation Is AMA's Correctness Oracle
37. A Verification API Does Not Claim a Check It Does Not Perform
38. Ed25519 Compressed Points Have a Canonical y
39. A Failed POST Fails the Import and Inhibits Output
40. Executed Bytecode Matches Signed Source
41. No Keypair Released Without a Pairwise Consistency Test
42. Declared ctypes ABI Matches the C Header
43. Every Logged Literal Survives a cp1252 Handler
44. A Fetched Corpus Is Pinned by Bytes, Not by Name
45. Every SIMD Kernel Has a Pin, Vectors Run Under It
46. Fuzzing Must Be Able to Deepen
47. A Lane That Provisions a Resource Fails the Skip of It
48. Ed25519 Rejects Small-Order Public Keys and R Halves
49. A FROST Nonce Pair Is Single-Use; Aggregation Verifies Every Share
50. Approved-Mode Signing Is Context-Separated
51. An Ed25519 Signer Derives Its Own Public Half
52. A Package Signature Covers the Whole Package
53. A Documented Claim Must Resolve Against the Implementation

---

## 5. Primary directive: remediation at source

**A defect is resolved by changing the code. Documentation, annotation, and
suppression are not resolutions.**

This is the governing engineering principle of the repository and the most
frequent point of failure in practice.

Required responses:

| Condition | Required action | Not acceptable |
|---|---|---|
| Static-analysis finding | Change the code until the analyzer is satisfied | Suppression marker; disabling the check |
| Irreducible tool limitation | Narrow the exclusion to the exact demonstrated files, pinned by a gate | Tree-wide or directory-wide exclusion |
| Intermittent test | Make the test deterministic | `skip`, `xfail`, quarantine, deletion |
| Unprotected guard | Build the test that fails without the guard | A comment asserting the guard is correct |
| Unreproducible performance claim | Re-measure and publish the conditions | Softening the claim |
| Missing mechanism | Build the mechanism | Describing its absence |

*Historical corrective action:* repository-wide suppression mechanisms — a
`.cppcheck-suppressions` file and a tree-wide `clang-tidy` check exclusion —
were removed and the underlying code corrected, because they violated
INVARIANT-13. Both had been documented. Documentation did not make them
acceptable.

Suppressions are prohibited without exception in `src/c/` and `include/`.
Elsewhere they are governed by INVARIANT-13, which requires line scope, the
named rule, a justification, a tracking reference, and test coverage of the
suppressed line.

**Blocked work.** Where remediation genuinely requires hardware, a credential,
or an authority the agent does not hold, the agent states the blocker in one
sentence, names precisely what is required to clear it, and completes all
remaining work in full. A single blocked item does not license an incomplete
pass.

---

## 6. Evidence standard

Code review is not evidence. A passing test is not evidence that the test
constrains anything.

**6.1 Measure before asserting.** Execute the behavior and record the result.
Claims about what the system does are supported by observed output, not by
reading the implementation.

**6.2 Mutation is the test of a test.** For any test added, or any guard
claimed to be protected: deliberately break the guard, rebuild, and confirm the
test fails. A test that passes against a deliberately broken guard constrains
nothing and shall be reported as such and corrected.

**6.3 Identify what is load-bearing.** Guards are frequently redundant. A test
surviving removal of guard A may be protected by guard B. Remove each
independently, then both, and report the measured result. Where a property is
enforced redundantly, the test pins the property, not either implementation,
and the documentation says so.

**6.4 Classify assertions by demonstrated behavior.** This repository uses:

- **PIN** — fails when the fix is reverted. Established by mutation.
- **RANGE** — unit test of a predicate's domain.
- **SMOKE** — behavioral; holds with or without the change.

PIN and SMOKE are earned by mutation, not assigned by intent. RANGE claims
only that the test exercises the predicate's domain, not what fails without
the guard; a RANGE test that has not been mutation-tested says so, and until
mutation shows otherwise it is not counted as protecting the guard.

**6.5 Measure what is never executed.** `tools/measure_branch_coverage.py`
reports branch arcs under `src/c` that no test reaches. A guard that no test
executes is unprotected: removing it breaks nothing observable. This instrument
aggregates across every translation unit, because a header instantiated in
several units is covered if any instantiation runs it.

**6.6 Correct the record.** Where measurement contradicts an earlier conclusion
— including one stated in a commit message, a comment, or this directive — the
correction is stated explicitly and the artifact is amended. An accurate
retraction is preferred to a consistent narrative.

---

## 7. Severity classification

Findings are classified on discovery. Classification determines urgency and
whether work may be deferred.

| Severity | Definition | Handling |
|---|---|---|
| **Critical** | Cryptographic incorrectness, key or secret exposure, invariant violation, silent acceptance of invalid input | Halt other work. Remediate before any further change is pushed. |
| **High** | Build- or verification-gate bypass, a gate that cannot detect what it claims, ABI or format divergence from the declared contract | Remediate in the current pass. |
| **Medium** | Coverage gap, an unprotected guard, an untested reachable path, a stale derived figure | Remediate in the current pass where scoped; otherwise record with the measurement. |
| **Low** | Documentation inaccuracy, comment drift, naming, formatting | Carry into the next change that already touches the file. |

A finding whose severity is uncertain is treated at the higher classification
until measurement establishes otherwise.

---

## 8. Prohibited actions

1. Weakening, disabling, or narrowing a gate to obtain a passing build.
2. Skipping, quarantining, or deleting a test to obtain a passing build.
3. Adding a suppression to `src/c/` or `include/` under any justification.
4. Committing `ama_cryptography/_integrity_signature.py` from a local build; it
   carries a per-build ephemeral key and local artifact digests. The file is
   not tracked and is listed in `.gitignore`; every build that imports the
   package generates its own, and `tests/test_setup_signer_contract.py` fails
   if it is tracked again. A `.py` source change commits
   `ama_cryptography/_integrity_digest.txt`, the tracked source digest, only.
5. Empty commits, or closing and reopening a pull request, to re-trigger CI.
6. Asserting that a CI lane passed without observing it complete.
7. Publishing a performance figure without its host, build flags, and run
   identifier.
8. Rewriting history on a branch the agent does not own.
9. Treating a red pull request as blocked on review. A failing or conflicted
   head is active work.
10. Expanding scope beyond the requested change without authorization.

**On infrastructure failures.** Treat every failing test as a product defect
until infrastructure has been positively ruled out. Infrastructure failure is a
conclusion reached by evidence — an error naming a service the change does not
touch and reproducing identically on re-run, or the same failure present on the
base branch — not an initial hypothesis. "Flake" is not a root cause.

---

## 9. Verification procedure

Establish the baseline before modifying it:

```
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DAMA_USE_NATIVE_PQC=ON
cmake --build build && ctest --test-dir build --output-on-failure
pip install -e . --no-build-isolation      # see below; pytest needs this
python -m pytest tests/ -q
```

**The editable install is not optional, and this procedure used to omit it**
(corrected per section 6.6, measured 2026-11-06 on a fresh clone at `702e253`).
A bare `cmake --build build` builds the native library *only*. It does not
generate `ama_cryptography/_integrity_signature.py`, which is per-build,
ephemeral and untracked (section 8 item 4), and without it fifteen tests across
six modules fail: `test_binding_integrity.py`,
`test_post_failclosed.py`, `test_preload_native_digest.py`,
`test_secret_residue.py`, `test_self_test_coverage.py` and
`test_trust_anchor_pinning.py` — ten with `cannot import name
'_integrity_signature'`, and seventeen child processes with `No module named
'ama_cryptography'` because the package is not on their path. After the
install the same six modules are 201/201 green. An agent following the old
three lines verbatim therefore reached fifteen red tests that are not defects,
on an unmodified tree; the next step from there is usually to "investigate" a
product that is fine, or to read the suite as flaky. Both are worse than a
missing line in this file, so the line is here. The build-time floors the
install resolves are the ones `pyproject.toml` `[build-system].requires` and
`setup.py`'s `_BUILD_REQS` declare, held identical by
`tools/check_build_floor_coherence.py`; `--no-build-isolation` uses the
toolchain already installed from `requirements-lock.txt` rather than resolving
a second one from the index.

Required before pushing:

```
black --check . && ruff check . && mypy --strict <scope>
python tools/check_headers.py
python tools/refresh_derived_docs.py      # must reach its fixpoint
ctest --test-dir build --output-on-failure
python -m pytest tests/ -q                # after `pip install -e .`, above
```

Any modified C compiles clean under strict warnings on both toolchains:

```
gcc   -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror
clang -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Werror
```

**Commit composition.** A change and the derived figures it moves belong in the
same commit; the documented-counts gate reads them together, and splitting them
produces a failing intermediate state. Consecutive pushes cancel the superseded
CI run, and its roll-up gates then report failure for cancelled dependencies
rather than for any defect. One validated push is preferred to several
speculative ones.

---

## 10. Enforcement model

Invariants are enforced by gate scripts under `tools/` and by the CI workflows
that invoke them, fail-closed (INVARIANT-2). Enforcement is mechanical;
agreement with a rule is not required for it to bind.

A violation that reaches review indicates two defects: the change, and the gate
that failed to detect it. Both are remediated. Where no gate exists for a rule
this directive states, constructing that gate is in scope for the pass that
discovered the omission — subject to the constraint that a gate requiring a
standing exemption list is not a gate. Such a mechanism reproduces the
suppression pattern INVARIANT-13 prohibits and is rejected; where systematic
exemption would be unavoidable, the correct artifact is a measurement
instrument producing a reviewed inventory, not a build-blocking check.

Conflicts between this directive and `INVARIANTS.md` resolve in favor of
`INVARIANTS.md`. Conflicts this directive does not resolve are escalated to the
repository maintainer.

---

## 11. Current engineering state

Open item, carried forward and unassigned:

`tools/measure_branch_coverage.py` reports the branch arcs under `src/c` that
no suite takes. Measured 2026-09-26 at `4d15416` (gcc 13.3.0, Debug
`--coverage -O0 -g`, x86-64 with BMI2 and ADX, 202 translation units, 13,437
arcs, `ctest` 154 tests): 1,265 arcs never taken by the C suite alone, and
991 never taken by the C suite, `pytest tests/` and the Wycheproof runner
together (`--python-suite`). Re-measured 2026-09-28 at `7bdc7db` by the same
procedure on an x86-64 host with BMI2, ADX, AVX-512 VBMI, VAES and SHA-NI:
1,262 and 982 of 13,435 arcs, every per-file row below unchanged, the
difference in the dispatch and CPUID buckets. These are dated measurements
of a named commit on a named host; the suite grows, and the tree has moved
since. They supersede the 2026-09-22 figure
this paragraph carried (1,741 of 11,315 over 143 translation units) and the
839b66b4 commit message's 1,765 of 11,053, which belongs to a different host
and toolchain. The dispatch and CPUID buckets (202 and 42 arcs at `4d15416`,
197 and 38 at `7bdc7db`) are structurally unreachable on any single host,
vary with its ISA, and require no action.

The five files this section listed as never examined -- `ama_nistp.c`,
`ama_dilithium.c`, `ama_slhdsa.c`, `ama_kyber.c` and `ama_frost.c` -- were
triaged on 2026-09-26 (CHANGELOG, same date). A Critical finding (eight
CSPRNG-failure exits in the ML-KEM, ML-DSA, SLH-DSA and X25519 files left
the failed draw's output unscrubbed, an INVARIANT-6 gap; the rest of `src/c`
was swept and already scrubbed), a High one (FROST
`ama_frost_verify_share` returned a verdict its header contradicts) and a
Medium one (three ML-DSA hint-encoding rejections, an SUF-CMA property,
executed by no suite, under a comment citing a test that never existed) were
remediated, and each guard found reachable was given a test. Its label
follows §6.4: PIN where deleting the guard made the test fail, SMOKE where
the guard proved redundant under the same mutation, and RANGE for the NULL,
unknown-set and short-buffer refusals of `tests/c/test_input_guards.c`,
which exercise the refusal's domain and were not mutation-tested. What remains in them (all-suite
figures:
`ama_slhdsa.c` 62, `ama_dilithium.c` 51, `ama_kyber.c` 48, `ama_frost.c` 38,
`ama_nistp.c` 36; two of the ML-DSA arcs are in the testing-only MakeHint
helpers, the unknown-set return and the counter's `a1 != 0` side) is classified in that entry: propagation from calls that
cannot fail once their inputs are validated, allocation and mutex failure,
parameter-table self-checks, dispatch arms another ISA takes, build
diagnostics, exits of negligible probability, and guards measured
redundant -- except the samplers' rare continuation paths (ML-DSA's XOF
re-squeeze and underfill fallback, ML-KEM's x4 per-lane stop), which are
reachable and not yet pinned by a seed that reaches them. The largest rows
not yet examined are `ama_sha3.c` (89), `ama_core.c` (72) and `ama_hkdf.c`
(45).

**What this inventory is, and what it is not.** Two corrections, per §6.6,
because this section has twice been read as a defect list and worked as one.

First, the instrument used to measure one suite: its documented procedure
built with `--coverage` and ran `ctest`, so an arc reached only from Python
counted as never taken. `--python-suite` now runs `pytest tests/` and
`wycheproof_vectors/run_wycheproof.py` against the same instrumented library,
and the figures above use it. Measured on the tree before the 2026-09-26
pass, the C suite alone left 1,464 arcs untaken, the C and Python suites
1,178, and those with the Wycheproof and ACVP runners 1,148 -- the Wycheproof
runner alone reaches every ECDSA DER-parser rejection in `ama_nistp.c`. The
ACVP runner needs its fetched corpus and is run by hand; fuzzing is not
measured. A row is still a question, not a finding, until mutation answers
it.

Second, `839b66b4` -- the commit that produced this inventory -- already
classified NULL-argument returns and allocation-failure returns among the arcs
that are legitimately never taken. Arc count recovered against that class is
not triage progress, and reporting it as such is a measurement error. `abde8640`
made exactly that error and its claim is withdrawn; the test it added is kept,
because it pins real INVARIANT-5 guards. The 2026-09-26 figures include arcs
recovered by `tests/c/test_input_guards.c`, whose NULL and short-buffer rows
are RANGE and are counted as coverage, not as findings.

The required approach is unchanged in kind but not in target: identify guards
*no test in either suite* executes, construct tests that fail without them, and
remediate anything that proves to be more than a coverage gap. An arc is
triaged when its classification is established by mutation, not when it stops
appearing in a count. Per §10, a coverage gate carrying an exemption list is
not an acceptable substitute.

`ama_nistp.c` also has exploratory coverage: `fuzz/fuzz_nistp.c` drives its
four parsers and asserts four properties across them. That is a standing check,
not a reduction in the figures above, which count no fuzzing.

Release items are recorded in pull request #394's description (corrected per
section 6.6 on 2026-10-03: that sentence pointed at "the pull request
description" while the live pull request had moved to #407, which records
none — a pointer that dangled the moment #394 merged). None is blocked by a
defect in the tree. The canonical-host re-measurement is done, below. The
release dry run is stale: its last two dispatches (2026-09-17/18) failed in
cibuildwheel ubuntu-24.04-arm before the `-mno-outline-atomics` fix merged,
so a fresh dispatch from the release commit should be observed green before
the artifacts it produces are published. The signed v5.0.0 tag is applied by
the maintainer.

Independent cryptographic review is **not** a release prerequisite and no
gate enforces it; the project does not commission one. What the project does
stand behind: the standardized primitives are implemented to their FIPS and
RFC specifications and checked against official vectors (ACVP, Wycheproof,
KATs), and the constant-time and memory-hygiene invariants are enforced by
the gates in `tools/`. What it does not claim: the composition protocol that
combines those primitives is original work and is **self-attested, not
independently audited**. A downstream user who needs third-party assurance
should commission their own review. The project states this unreviewed
status plainly (INVARIANT-16) rather than implying an audit it has not had.

Two follow-ups #394 recorded only in its merge-commit message were carried
here (one more, the visuals manifest, was closed by
`tools/refresh_derived_docs.py` and its gate). `tools/verify_install_oob.py`
passing a planted `crypto_api/__init__.pyc` was closed on 2026-10-08: the
tool now applies the in-process import-shadowing rule out of band, pinned
to it by a parity test. The other, as stated here, was narrower than the
defect (corrected per section 6.6 on 2026-10-08): nine public keygens
returned `bytes` secret keys, and the root was the library's only CSPRNG
entry point drawing through `secrets.token_bytes`. Both that and a second
item escalated the same day -- `key_formats` encoding private keys through
CPython's table-driven base64 (INVARIANT-12 rule 4) -- were closed on
2026-10-08 (CHANGELOG, "Secrets wipeable end to end"): every secret draw is
written in place by the native `ama_random_bytes`, every secret the Python
layer mints is a `bytearray`, private-key PEM and JWK go through the native
constant-time `src/c/ama_base64.c`, and BIP32 child derivation moved out of
Python integers into `ama_secp256k1_seckey_tweak_add`. What stays open is
stated where it is measured: `tools/measure_secret_residue.py` finds no live
copy of a secret after its holder wipes it, and does not claim to see freed
memory. The canonical-host benchmark figures have a
drift mechanism (`tools/check_canonical_benchmarks.py` against
`benchmarks/canonical-host.json`), so an edited, invented or quietly deleted
figure fails CI, and they were re-measured on the 5.0.0 tree on 2026-09-24 on
an AVX-512 VBMI + VAES + VPCLMULQDQ VM matching the recorded host definition
(method and per-run data in `docs/BENCHMARK_HISTORY.md`). CI still cannot
re-measure them: no runner it has carries that ISA.

Two items from the 2026-11-10 pass (CHANGELOG, same date), carried forward
and unassigned. The first was a compiler and a lane that pass did not have,
and what is left of it is narrower; the second is a gap in what a gate
measures.

The stack clearing of INVARIANT-6 is measured on Linux, x86-64 and AArch64,
on macOS arm64 (corrected per section 6.6 on 2026-11-10: this sentence left
macOS out, and the `C Library (macos-latest, ...)` jobs had been running both
stack tests since the commit that added them), on the Windows x64 build
a GNU compiler makes, which the gated MinGW job runs under Wine, and since
2026-12-05 on the x64 library cl.exe makes, which is what the Windows wheels
are (`C Library (MSVC x64) stack tests`; corrected per section 6.6: this
paragraph said that build was measured by nothing, and until then it was).
The port it asked for was made (`tests/c/residue_win64.asm`), and the
assumption it recorded held. The first run on a cl.exe library failed all
thirteen verdicts of `tests/c/test_stack_wipe_coverage.c`: the wipe left a
return address 72 bytes under every depth and sixteen bytes at the top that
nothing wrote. On that compiler the wipe is now assembly
(`src/c/ama_stack_wipe_win64.asm`; CHANGELOG, 2026-12-05). The first run of
`tests/c/test_stack_scrub.c` there passed 129 of 130 entry points and found
the 130th, `ama_aes_sbox_consttime`, leaving its input in a frame the
vectoriser made; the scan is no longer vectorised on cl.exe, and the run
after that passed all 130. What is still
measured by nothing is every other MSVC target: ARM64, 32-bit x86, clang in
MSVC mode and an unoptimised build with run-time checks take the C form that
failed on x64, the tests skip or do not build there, and no wheel is made
for any of them. Each needs a runner of its kind and, where it has no inline
assembly, a file of its own; until one is measured it is to be assumed to
leave what x64 left.

The registers of INVARIANT-6 are measured since 2026-12-05 by the same
harness (CHANGELOG, same date; `tests/c/residue_regfile.h`): the whole vector
and mask register file after each of its 130 entry points, on two sets of
inputs, with GNU C on x86-64 and AArch64. It found the opt-in AVX-512 Keccak
kernel leaving its state in `%zmm16-31` behind twenty-four entry points, and,
the first time it was run on an `AMA_ENABLE_NATIVE_ARCH` build, three more
defects there; all four are remediated. The same day CI ran it for the first
time on a library that was not optimised (the strict-warning lanes) and it
failed there on both compilers, and its first run on the Windows x64 build a
GNU compiler makes failed too, under Wine: what clears those registers was
three things a callee does, and an unoptimised compiler, a libc and a C
runtime each left one undone. Every scrubbed entry point now clears them
itself as it leaves (`AMA_REGS_WIPE()`; CHANGELOG, same date), and
`tests/c/test_regs_wipe.c` drives that routine and the kernels' own clears
directly. Asking for the level at every exit means the first CPU detection
of a process can run there, with a secret-handling call's residue in the
caller-saved registers: clang's `<cpuid.h>` read one of them with XCHG, the
secret-operand gate's clang lane found it, and detection issues CPUID in a
statement of its own on x86-64 (CHANGELOG, same date). CI measures `%zmm16-31` in one lane only, under Intel SDE
(`AVX-512 SHA3 4-way KAT`, which also runs the exit as a Haswell; the exit
as a Nehalem, the level that clears nothing, runs in a job of its own on
Ubuntu 24.04, because Ubuntu 26.04's C runtime is built for x86-64-v3 and no
process on that image can be a CPU without AVX), because no hosted runner is
sure to have AVX-512; the SVE2 kernels
were measured by hand under QEMU at 128, 256 and 512 bits, and in CI at
whatever length a lane's CPU presents.
What nothing measures, carried forward and unassigned: the registers of a
library cl.exe builds. That compiler has no `zero_call_used_regs`, so no
public exit of a Windows wheel clears a register, the harness's register
check is GNU C inline assembly, and the rule that holds on the other
platforms is to be assumed not to hold there until an exit that clears them
exists and is measured. And the general registers are read only by the
needle rows of `tests/c/test_register_residue.c`, which find the values they
name and nothing else.

The first call of a process, carried forward and unassigned on one platform
(CHANGELOG, 2026-12-05). A call through a lazily bound slot runs the dynamic
linker's trampoline, which stores the register file on dead stack deeper
than an exit clears; on ELF the library is compiled `-fno-plt` so that none
of its calls can, and `tests/c/test_first_call_residue.c` holds that on
Linux, x86-64 (a PIN: five of its fourteen rows fail without the flag) and
AArch64 (where the same removal failed no row under QEMU, so the rows are
SMOKE there and only the control is evidence that the trampoline is seen;
corrected per section 6.6 on 2026-12-05: those rows were first run where BTI
is not enforced, and under a C runtime that carries the BTI note the test's
two assembly functions died of SIGILL until each began with a landing pad,
so the AArch64 QEMU lanes are where that is measured). Mach-O binds through
`dyld` stubs, `-fno-plt` is an ELF option, and nothing measures what a first
call leaves there; it needs the test's fork-and-compare run on a macOS host
with a library built for a deployment target that still binds lazily. The
same test holds what one-time initialisation leaves: six of its rows are
entry points whose first call runs the dispatcher's set-up inside it, which
leaves 615 to 646 non-zero bytes down to 25 to 29 KiB below the caller,
under wipes of 8 KiB and less, and none of them may depend on the input
(without `-fno-plt` two of those rows fail, on bytes the trampoline stored
inside the set-up). That is with `AMA_DISPATCH_NO_AUTOTUNE` set, where the
set-up is deterministic. With the auto-tuner running it leaves up to 2,700
bytes that vary from run to run on one input (a process id and timings);
the first `ama_hkdf` showed none that was stable on one input and different
on the other in five runs of each, and no test can pin that with this
design.

The AArch64 benchmark floors, carried forward and unassigned (CHANGELOG,
2026-12-05, "What CI found in the carry change" and "The vector code a build
option took away on AArch64"). The hosted `ubuntu-24.04-arm` label holds two
kinds of CPU: a Neoverse-N2, which gcc 13.3 names and on which
`benchmarks/arm-baseline.json` was measured, and a Neoverse-V3, which it
does not name (corrected per section 6.6 on 2026-12-05: this said "one it
does not" before the lane's `lscpu` step had drawn one, job 145792650611).
The V3 passes with every row 9.6% to 104.2% above the floors (jobs
145495866875 and 145792650611), so there the regression gate fires that
much later than its 15 to 25%. The floors do not describe the N2 either: on
`b2b5001` (job 128658559911) that CPU measured `kyber_keygen` 53.1% above
its floor, `dilithium_keygen` 26.9%, `ed25519_sign_expanded` 18.3% and
`hkdf_derive` 16.9%, which is how a build option that cost ML-KEM a tenth
of its throughput there passed every floor from 2026-11-08 until it was
measured against `main`. What holds that
class since is the AArch64 leg of the instruction-count lane, which
compares head and merge-base at 2% on the CPU it drew. The floors
themselves still need re-basing, and that needs what this pass did not
have: several runs of the tree as it is now on each kind (the ML-KEM and
ML-DSA rows moved again when their loops became NEON kernels and their
transforms were rewritten, and every tree before that is the wrong one to
measure), which one push gives one of, and a way for the gate to tell which kind it drew; the
job prints `lscpu` and the driver's reading of `-march=native`, which is
what such floors would be built from. Until then a pass of that lane is a
pass against floors measured on an older tree on the N2. What the lane
measures on either is the library setup.py builds, and since the same date
the runner refuses any other (`--require-build-option`).

The instruction-count gate measures eighteen operations, on x86-64 and,
since 2026-12-05, on AArch64 (each leg native, each with its own
acknowledgements file), none of them SLH-DSA, PBKDF2, Argon2id, FROST or a
NIST curve. While the library's own
hash calls still went through the stack-clearing entry points,
SLH-DSA-SHAKE-128s key generation cost 24% more instructions (callgrind,
gcc 14.2) and no gate moved. `tests/test_stack_scrub_surface.py` now fails
on that cause; nothing measures the effect, for that operation or the others
named here.

The secret-select class of INVARIANT-12, carried forward and unassigned
where no instrument reaches (CHANGELOG, 2026-12-05;
`docs/constant-time-testing.md`, "The adversarial build"). A mask written as
arithmetic is a select to the optimiser, and whether a select is emitted as
a conditional move, a vector operation or a branch is the compiler's choice,
made again by every version. Three configurations of one source held a
branch on a secret that the gate's builds did not show, and two more
findings were made by CI's compilers and two by the wheels' and by no
other; one of those two, an unlisted instruction on SHA3-512's state from
the second block of a secret message on, was in the 5.0.0 release commit as
that compiler builds it, behind a path no driver took. What holds the
property since: the gate on the runner's gcc and clang, on x86-64 and
AArch64; a clang build with every select forced to a branch
(`AMA_CT_ADVERSARIAL_CODEGEN`), on both; the gate on the shared library and
on the testing archive the Linux wheels' compiler makes, built in the image
the pinned cibuildwheel uses, on both; and a driver that hashes a
multi-block secret through every public hash. What nothing measures: a
target that needs `AMA_TESTING_MODE` on the object a wheel ships, under any
compiler (those twelve are measured on an archive built without LTO); a
secret-handling path no driver takes, which is what the SHA3-512 finding
was, and for which the remedy is the driver; a library cl.exe builds
(no taint instrument runs on Windows; the Windows wheels are its), a
library Apple clang builds as executed code (the macOS wheels are its;
upstream clang 18.1 with Apple tuning does not run the pass that made the
AArch64 branches, which is a measurement of that compiler; it does keep a
secret carry of two Montgomery products in NZCV through `MRS` and `MSR`,
which Arm does not list, in the 5.0.0 source as in every tree before the
value barrier there, and that is what the AArch64 clang archive's first run
under the gate failed on, so the 5.0.0 macOS arm64 wheels are to be assumed
to hold the pair until that library is read), and gcc with
every conditional forced to a branch, for which no option was found. Until
one is measured, a mask that passes here is to be read as passing under the
compilers named, and a compiler bump in a lane or in the wheel image is a
change to what this invariant rests on: the lane is re-run, not assumed.

The count gate's stack alignments, carried forward and unassigned
(CHANGELOG, 2026-12-06; `docs/constant-time-testing.md`, "Where a driver's
stack starts"). `tools/check_ghash_constant_time.py` takes its cache-miss
counts at four starts of the driver's stack, the four positions a frame can
take in a 64-byte line, because until that date one target's verdict moved
with the length of the runner's environment. What nothing measures: the
cache set a line falls in, which is the stack's position modulo 4,096
against the heap's and the image's (four of 256 positions are sampled), and
a class-chosen static or heap address at any layout but the one the link
gives. A miss delta that needs one of those is seen only where it happens
to be measured. Nor does any CI step compile a count driver with a
compiler other than gcc: one driver whose own choice between two scalars
clang compiled to a branch on the class was found by hand (same entry),
that driver is held under both compilers since, and the others were run
under clang once.

---

## 12. Document control

This directive is maintained in the repository root and is subordinate to
`INVARIANTS.md`. It is amended by the same review process as any other change to
the tree, and its amendments are subject to the evidence standard in §6.

Related documents: `INVARIANTS.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`,
`CONTRIBUTING.md`, `CRYPTO_REVIEW_CHECKLIST.md`, `CHANGELOG.md`.

Copyright (C) 2025-2026 Steel Security Advisors LLC
SPDX-License-Identifier: Apache-2.0
