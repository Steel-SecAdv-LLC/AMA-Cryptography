# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""Negative controls for ``tools/check_ghash_constant_time.py``.

This gate shipped without any. INVARIANT-2 states the consequence in as many
words — *"a gate with no negative control has not been shown to be a gate at
all"* — and the consequence arrived on schedule.

``_measure`` (then named ``_instruction_count``) parsed callgrind's
``I refs:`` line and never looked at the driver's exit status. Callgrind
prints that line for any process it supervises, including one that dies in
the dynamic loader before reaching
``main``. Handing ``--lib`` a shared object rather than the static archive did
exactly that: the driver linked, failed to load, and every key class returned
the same ~109,000 instructions of loader work. All classes agreed, the delta
was zero, and the gate printed::

    ECDSA CONSTANT-TIME CHECK PASSED — count is key-independent.

over a program that had performed no cryptography. It printed the same verdict
for a build carrying two live secret-dependent branches in
``src/c/ama_secp256k1.c`` and for a build with none — which is the definition
of a gate that gates nothing.

So the properties pinned here are, in order of what actually failed:

1. **A driver that did not run is INCONCLUSIVE, never PASS.** Both the
   exit-status rule in ``_measure`` and its propagation to the exit
   code of ``main``.
2. **The verdict arithmetic.** Above threshold fails, below passes, and an
   unusable noise floor is inconclusive rather than either.
3. **The calibration is not decorative.** The ECDSA threshold must stay small
   enough to catch the class of defect that was getting through at 3,000 —
   which, measured on the archive build CI uses, spread 2,952 against an old
   threshold of 3,000.
4. **The sampling cannot silently collapse.** Key classes must be distinct
   single-byte ASCII: a non-ASCII character is UTF-8 encoded by the caller and
   the driver would see only the lead byte, so two "different" classes could
   become one and the check would compare a key against itself.
5. **The drivers must not use degenerate key material.** ``memset``-ing one
   byte across the key caps the sampled key space at 256 highly structured
   values.
6. **CI must actually invoke both targets.**
7. **An unoptimized library is INCONCLUSIVE, never PASS.** Every target here
   looks for a transformation the optimizer performs, so at ``-O0`` there is
   nothing to find. The gate ran that way in CI for the life of this branch —
   ``dudect.yml`` configured CMake with no ``CMAKE_BUILD_TYPE`` and this
   project defines no default, so the archive carried no ``-O`` flag at all —
   and behind that, ``--target ecdsa`` at ``-O3`` was measuring a
   9,424-instruction key-dependent spread in ``sc_mont_mul``.
8. **A secret-dependent memory ACCESS fails even when the instruction count
   does not move.** An instruction count cannot see a table lookup indexed by
   a secret; the data-reference and cache-miss figures can.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Callable, Optional

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_PATH = REPO_ROOT / "tools" / "check_ghash_constant_time.py"
DUDECT_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "dudect.yml"

#: Retired instructions the failing-to-load driver reported. Any value works;
#: the point is that it is stable across key classes, which is what made the
#: old code call it a pass.
LOADER_ONLY_COUNT = 109_165


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_ghash_constant_time", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _strip_c_comments(source: str) -> str:
    """Drop C comments so a structural check matches code, not prose.

    The first version of the assertion below searched the raw driver text for
    ``if (cls`` and matched the comment that explains why that branch is
    *absent*. That is the same false positive INVARIANT-13 records the
    suppression scanner learning about — "it made no distinction between a
    marker and prose describing one".
    """
    return re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)


def _fake_proc(
    returncode: int,
    count: int = LOADER_ONLY_COUNT,
    d_refs: int = 1_000,
    d1: int = 10,
    lld: int = 5,
) -> SimpleNamespace:
    """A completed valgrind run that printed every metric and exited ``returncode``."""
    return SimpleNamespace(
        returncode=returncode,
        stdout="",
        stderr=(
            f"==1234== I   refs:      {count:,}\n"
            f"==1234== D   refs:      {d_refs:,}  ({d_refs:,} rd + 0 wr)\n"
            f"==1234== D1  misses:    {d1:,}  ({d1:,} rd + 0 wr)\n"
            f"==1234== LLd misses:    {lld:,}  ({lld:,} rd + 0 wr)\n"
        ),
    )


def _m(ir: int, d_refs: int = 1_000, d1: int = 10, lld: int = 5) -> dict[str, int]:
    """One measurement, as :func:`_measure` returns it."""
    return {"I refs": ir, "D refs": d_refs, "D1 misses": d1, "LLd misses": lld}


class TestADriverThatDidNotRunIsNotAMeasurement:
    """The defect itself: a count is only a count if the workload executed."""

    def test_nonzero_exit_is_rejected(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Exit 127 is what a driver that cannot find its .so returns."""
        monkeypatch.setattr(tool.subprocess, "run", lambda *a, **k: _fake_proc(127))
        assert tool._measure(tmp_path / "driver", "A", tmp_path) is None

    def test_crash_is_rejected(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(tool.subprocess, "run", lambda *a, **k: _fake_proc(139))
        assert tool._measure(tmp_path / "driver", "A", tmp_path) is None

    def test_failed_crypto_call_is_rejected(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The drivers ``return 1`` when any crypto call fails."""
        monkeypatch.setattr(tool.subprocess, "run", lambda *a, **k: _fake_proc(1))
        assert tool._measure(tmp_path / "driver", "A", tmp_path) is None

    def test_clean_exit_is_accepted(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Non-vacuity: the rule must not reject everything."""
        monkeypatch.setattr(tool.subprocess, "run", lambda *a, **k: _fake_proc(0, 12_345))
        assert tool._measure(tmp_path / "driver", "A", tmp_path) == _m(12_345)

    def test_missing_irefs_line_is_rejected(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr="valgrind: ???"),
        )
        assert tool._measure(tmp_path / "driver", "A", tmp_path) is None

    def test_a_missing_cache_metric_is_rejected_not_zeroed(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A figure callgrind did not print is a broken run, not a zero.

        Defaulting it to 0 would make every class agree on it and turn the
        strongest of the four metrics into a constant that always passes —
        the same shape as the loader-only count this file exists for.
        """
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(
                returncode=0,
                stdout="",
                # --cache-sim silently unavailable: I refs present, misses not.
                stderr=(
                    "==1== I   refs:      12,345\n" "==1== D   refs:      1,000 (1,000 rd + 0 wr)\n"
                ),
            ),
        )
        assert tool._measure(tmp_path / "driver", "A", tmp_path) is None

    def test_the_cache_geometry_is_pinned_on_the_command_line(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Miss counts read out of the host's CPUID are a property of the runner.

        Pinning I1/D1/LL is what makes the published figures reproducible off
        the machine that took them.
        """
        seen: list[list[str]] = []

        def _capture(cmd: list[str], *a: object, **k: object) -> SimpleNamespace:
            seen.append(list(cmd))
            return _fake_proc(0)

        monkeypatch.setattr(tool.subprocess, "run", _capture)
        tool._measure(tmp_path / "driver", "A", tmp_path)
        assert seen, "no valgrind invocation"
        assert "--cache-sim=yes" in seen[0]
        for flag in tool._CACHE_GEOMETRY:
            assert flag in seen[0]


def _run_main(
    tool: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    counts: dict[str, Optional[dict[str, int]]],
    target: str = "ecdsa",
    optimized: Optional[int] = 1,
) -> int:
    """Drive ``main`` with the build steps stubbed and measurements supplied."""
    lib = tmp_path / "libama_cryptography_test.a"
    lib.write_bytes(b"")

    monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
    # The compile step is the only other subprocess main() runs directly.
    monkeypatch.setattr(
        tool.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: optimized)

    calls: list[str] = []

    def _counted(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
        calls.append(key_class)
        return counts[key_class]

    monkeypatch.setattr(tool, "_measure", _counted)
    return int(tool.main(["--lib", str(lib), "--include", str(tmp_path), "--target", target]))


class TestVerdict:
    def test_identical_counts_pass(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 0

    def test_delta_above_threshold_fails(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The spread the two secp256k1 leaks produced.

        2,952 instructions on the AMA_TESTING_MODE static archive CI builds.
        The old threshold of 3,000 sat 48 instructions above it.
        """
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        counts[tool.KEY_CLASSES[-1]] = _m(11_628_800 + 2_952)
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 1

    def test_an_identical_count_across_every_class_passes(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Zero delta is now the only thing that passes this target.

        An earlier revision asserted that a delta of 24 passed, because
        secp256k1 exposed only the DER form and the leading-zero handling of
        the public r and s stayed inside the count — 24 retired instructions
        over 8 signatures under gcc 13 -O3, 16 under clang 18. That term is
        gone: the driver signs through ``ama_secp256k1_ecdsa_sign_raw``, which
        emits a constant 64 octets, and the limit is 0. Asserting that 24
        still passes would now be asserting the gate is looser than it is.
        """
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 0

    def test_the_old_benign_der_delta_now_fails(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The tolerance really is gone, not merely renamed.

        24 was the largest benign spread ever measured on this target and was
        explicitly inside its old limit of 64. It has to be a failure now, or
        removing the DER term bought nothing.
        """
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        counts[tool.KEY_CLASSES[-1]] = _m(11_628_800 + 24)
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 1

    def test_a_delta_one_above_the_ecdsa_limit_fails(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A limit of zero still has to be a limit: one instruction fails."""
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        counts[tool.KEY_CLASSES[-1]] = _m(11_628_800 + tool.THRESHOLDS["ecdsa"] + 1)
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 1

    def test_a_cache_miss_delta_fails_with_the_instruction_count_unchanged(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The detection an instruction count cannot make.

        A table lookup indexed by a secret retires identical instructions
        whichever entry it touches; what moves is the address stream, and a
        different address stream through a fixed cache produces a different
        miss count. Measured live: the `kyber-decaps` driver written without
        its staging buffer reports 36,589 D1 misses for one class against
        36,764 for the other at -O3, with `I refs` byte-identical.
        """
        counts: dict[str, Optional[dict[str, int]]] = {
            k: _m(11_628_800, d1=36_589) for k in tool.KEY_CLASSES
        }
        counts[tool.KEY_CLASSES[-1]] = _m(11_628_800, d1=36_764)
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 1

    def test_a_data_reference_delta_fails(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        counts[tool.KEY_CLASSES[-1]] = _m(11_628_800, d_refs=1_000 + 2_952)
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 1

    def test_the_miss_threshold_reserves_no_benign_band(self, tool: ModuleType) -> None:
        """Measured, not chosen: every cross-class miss delta observed is 0.

        Across all ten targets under gcc 13 -O3 and clang 18 -O3, including
        `ecdsa`, the one target with a legitimate public-data spread (24
        instructions, 8 data references, 0 misses).
        """
        assert tool.MISS_THRESHOLD == 0

    def test_unusable_noise_floor_is_inconclusive_not_passing(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Same key twice differing by more than the threshold resolves nothing.

        ``main`` measures the first class twice, so returning a moving value
        for it simulates a machine that cannot reproduce itself.
        """
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        seq = iter([_m(1_000_000), _m(1_999_999)])

        def _drifting(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            return next(seq)

        monkeypatch.setattr(tool, "_measure", _drifting)
        rc = tool.main(["--lib", str(lib), "--include", str(tmp_path), "--target", "ecdsa"])
        assert rc == 2

    def test_an_unusable_miss_floor_is_inconclusive_not_passing(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A machine that cannot reproduce its own miss count resolves nothing."""
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        seq = iter([_m(1_000_000, d1=10), _m(1_000_000, d1=11)])
        monkeypatch.setattr(tool, "_measure", lambda *a, **k: next(seq))
        rc = tool.main(["--lib", str(lib), "--include", str(tmp_path), "--target", "ecdsa"])
        assert rc == 2

    def test_a_driver_that_never_ran_is_inconclusive_not_passing(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """End to end, the exact historical failure.

        Every class returns None because the driver exited non-zero. The old
        code returned a stable ~109,165 for each and reported PASS; anything
        other than 2 here is that regression.
        """
        counts: dict[str, Optional[dict[str, int]]] = dict.fromkeys(tool.KEY_CLASSES)
        assert _run_main(tool, monkeypatch, tmp_path, counts) == 2

    def test_missing_library_is_inconclusive(self, tool: ModuleType, tmp_path: Path) -> None:
        rc = tool.main(
            ["--lib", str(tmp_path / "absent.a"), "--include", str(tmp_path), "--target", "ghash"]
        )
        assert rc == 2


class TestAnOrderArtefactIsNotALeak:
    """A delta that follows the ORDER of measurement must not read as a leak.

    Every threshold in this gate is 0, and each class used to be measured
    exactly once, in a fixed order, with the noise floor sampled only at the
    start.  Any one-time cost that falls away after the first few processes —
    a cache directory created on first use, a page-cache warm-up, an ASLR
    layout that lands differently in the simulated cache — therefore attaches
    itself entirely to the classes measured first and is indistinguishable, in
    the report, from a key-dependent measurement.

    Observed on a clean tree: `--target aead-verify` reported 456 I refs of
    "key-dependent measurement" whose high/low split followed measurement order
    (first three high, last six low) and cut across the accept/reject split the
    driver actually varies — 1 false FAIL in 6 runs, against a driver that
    showed zero variance over 24 standalone runs.

    A leak is deterministic under callgrind and reproduces in either order.
    These are the controls for that distinction.
    """

    @staticmethod
    def _order_artefact(
        tool: ModuleType, high_for_first: int, delta: int
    ) -> Callable[[Path, str, Path], Optional[dict[str, int]]]:
        """A ``_measure`` stub whose value depends on CALL ORDER, not on class."""
        state = {"n": 0}

        def _stub(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            state["n"] += 1
            base = 11_628_800
            return _m(base + delta if state["n"] <= high_for_first else base)

        return _stub

    def test_an_order_dependent_delta_is_inconclusive_not_failed(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Exit 2, not 1: the instrument is what is wrong, and it says so."""
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        # The first three measurements carry the artefact — floor_a, floor_b and
        # the first non-floor class — exactly the shape observed on the tree.
        # floor_a and floor_b agree with each other, so the opening floor check
        # cannot see it; the cross-class comparison then does.
        monkeypatch.setattr(tool, "_measure", self._order_artefact(tool, 3, 456))
        rc = tool.main(["--lib", str(lib), "--include", str(tmp_path), "--target", "aead-verify"])
        assert rc == 2, "an order-dependent delta must be INCONCLUSIVE, not a leak verdict"

    def test_a_real_leak_still_fails_after_the_confirmation_sweep(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Sensitivity is unchanged: a class-keyed delta reproduces in reverse.

        This is the other half of the control.  If the confirmation sweep had
        made the gate merely quieter, this would now pass.
        """
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        counts[tool.KEY_CLASSES[-1]] = _m(11_628_800 + 456)
        assert _run_main(tool, monkeypatch, tmp_path, counts, target="aead-verify") == 1

    def test_the_closing_floor_is_measured_and_reported(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """`drift` — the same-class difference across the whole sweep — is printed.

        Without it, a bias that develops during the sweep is invisible: the
        opening floor only says the instrument could reproduce itself before
        any of the cross-class work began.
        """
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        assert _run_main(tool, monkeypatch, tmp_path, counts, target="aead-verify") == 0
        out = capsys.readouterr().out
        assert "  drift  " in out, out

    def test_every_class_is_measured_at_least_twice_when_a_breach_is_seen(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The confirmation sweep really runs, and really covers every class."""
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)

        seen: list[str] = []

        def _stub(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            seen.append(key_class)
            base = 11_628_800
            return _m(base + 456 if key_class == tool.KEY_CLASSES[-1] else base)

        monkeypatch.setattr(tool, "_measure", _stub)
        rc = tool.main(["--lib", str(lib), "--include", str(tmp_path), "--target", "aead-verify"])
        assert rc == 1
        for key_class in tool.KEY_CLASSES:
            assert seen.count(key_class) >= 2, (key_class, seen)


class TestAnUnoptimizedLibraryIsNotAMeasurement:
    """The second historical failure, and the larger of the two.

    ``dudect.yml`` configured the AMA_TESTING_MODE archive with

        cmake -B build -DAMA_USE_NATIVE_PQC=ON -DAMA_BUILD_TESTS=ON \
              -DAMA_ENABLE_LTO=OFF

    and ``CMakeLists.txt`` sets no default ``CMAKE_BUILD_TYPE``, so the archive
    carried no ``-O`` flag at all.  Every target here exists to catch a
    transformation the *optimizer* performs, so all ten reported PASS over a
    program in which their defect class is unreachable — and behind that,
    ``--target ecdsa`` rebuilt at ``-O3`` measured a 9,424-instruction
    key-dependent spread in ``sc_mont_mul``/``sc_cond_sub_n`` under clang 18.
    """

    def test_unoptimized_library_is_inconclusive_not_passing(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        assert _run_main(tool, monkeypatch, tmp_path, counts, optimized=0) == 2

    def test_an_unanswerable_probe_is_inconclusive_not_passing(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A library too old to export the probe cannot vouch for itself."""
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        assert _run_main(tool, monkeypatch, tmp_path, counts, optimized=None) == 2
        assert _run_main(tool, monkeypatch, tmp_path, counts, optimized=-1) == 2

    def test_an_optimized_library_still_passes(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Non-vacuity: the guard must not reject everything."""
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        assert _run_main(tool, monkeypatch, tmp_path, counts, optimized=1) == 0

    def test_the_probe_reads_the_library_not_the_driver(self, tool: ModuleType) -> None:
        """The drivers are compiled at -O2 by this tool regardless.

        A probe that reported its own translation unit's setting would answer
        "optimized" for every library it was handed.

        The assertions this replaced could not see that.  ``-O2`` is passed on
        the probe's compiler command line, never written in its source, so
        ``"-O2" not in _OPT_PROBE`` held of every probe; and the symbol's name
        in the source was satisfied by its declaration alone.  A ``main`` that
        printed ``__OPTIMIZE__`` of its own translation unit kept both true.
        This is the static half, which needs no compiler; the behavioural half
        is the test below, which is the one that decides.
        """
        code = re.sub(r"/\*.*?\*/|//[^\n]*", "", tool._OPT_PROBE, flags=re.S)
        assert "__OPTIMIZE__" not in code, "the probe reads its own TU's optimization"
        assert not re.search(
            r"^\s*#\s*(?:if|ifdef|ifndef|elif)\b", code, re.M
        ), "the probe's output must not depend on how the probe itself is compiled"
        assert re.search(
            r'printf\(\s*"%d\\n"\s*,\s*ama_build_optimization_probe\(\s*\)\s*\)\s*;', code
        ), "the probe must print what the LIBRARY's ama_build_optimization_probe() returns"

    @pytest.mark.parametrize(("opt_flag", "expected"), [("-O0", 0), ("-O2", 1)])
    def test_the_probe_reports_the_librarys_optimization_level(
        self, tool: ModuleType, tmp_path: Path, opt_flag: str, expected: int
    ) -> None:
        """Measured, not read: the real probe against the real exporter.

        ``src/c/ama_consttime.c`` — the translation unit that defines
        ``ama_build_optimization_probe`` for the AMA_TESTING_MODE archive — is
        compiled at ``-O0`` and at ``-O2`` and handed to
        :func:`_library_is_optimized`, which builds its probe driver at
        ``-O2`` as it does in CI.  The ``-O0`` object must read 0: that is the
        historical failure, an unoptimized archive, and a probe that answered
        for its own translation unit reads 1 there.  The ``-O2`` row is the
        non-vacuity control.

        ``src/c/ama_cpuid.c`` is linked into the same relocatable object
        because ``ama_consttime.c`` does not link alone: its stack wipe reads
        ``ama_regs_wipe_level()`` there.  With one unit the probe could not be
        built, both rows read ``None``, and that is the answer this function
        also gives for a library that exports no probe at all.
        """
        import shutil
        import subprocess

        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if cc is None:
            pytest.skip("no C compiler on PATH")
        obj = tmp_path / f"consttime{opt_flag}.o"
        built = subprocess.run(
            [
                cc,
                opt_flag,
                "-DAMA_TESTING_MODE",
                f"-I{REPO_ROOT / 'include'}",
                f"-I{REPO_ROOT / 'src' / 'c'}",
                "-r",
                "-nostdlib",
                str(REPO_ROOT / "src" / "c" / "ama_consttime.c"),
                str(REPO_ROOT / "src" / "c" / "ama_cpuid.c"),
                "-o",
                str(obj),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert built.returncode == 0, built.stderr
        workdir = tmp_path / "probe"
        workdir.mkdir()
        assert tool._library_is_optimized(obj, cc, REPO_ROOT / "include", workdir) == expected

    def test_every_ci_step_that_runs_a_target_builds_an_optimized_library(
        self, tool: ModuleType
    ) -> None:
        """The workflow side of the same property, asserted on the file.

        The guard above makes a misconfigured job fail loudly instead of
        passing quietly; this keeps it from failing at all.
        """
        document = yaml.safe_load(DUDECT_WORKFLOW.read_text(encoding="utf-8"))
        for job_id, job in document["jobs"].items():
            runs = [
                step.get("run") or "" for step in job.get("steps", []) if isinstance(step, dict)
            ]
            if not any("check_ghash_constant_time.py" in run for run in runs):
                continue
            configures = [run for run in runs if "cmake -B build" in run]
            assert configures, f"{job_id} runs a target but configures no build"
            assert all(
                "-DCMAKE_BUILD_TYPE=Release" in run for run in configures
            ), f"{job_id} must measure an optimized library"


class TestCalibration:
    """The limits are measurements, and these tests are what keeps them so.

    A deterministic instrument that reserves a benign band it does not need
    has bought the right to pass a real divergence of that size. Measured on
    the AMA_TESTING_MODE static archive at -O3 under both compilers CI uses,
    all eighteen targets have a cross-class delta of exactly zero and a
    same-class floor of exactly zero. ``ecdsa`` was the last to carry a benign
    term — the DER encoding of the public r and s — and reached zero by
    signing through a fixed-width entry point rather than by tolerating it.

    ``secp256k1-scalarmult`` is the fourteenth, added because the dudect lane
    for that ladder was information-only and the file its comment named as
    carrying the "fail-loud variant" contains no secp256k1 scalar-multiplication
    case: a 256-step Montgomery ladder over a secret scalar was covered only by
    a lane that cannot fail CI. Measured at limit 0 on all four metrics —
    16,020,324 instruction references and 3,835,722 data references,
    byte-identical across all eight classes, with identical D1 and LL misses.

    ``consttime-lookup``, ``consttime-swap``, ``consttime-copy`` and
    ``secure-memzero`` are the fifteenth through eighteenth: the strict
    wall-clock lanes for the constant-time utility primitives live in the
    sub-floor range (the five-run floor re-measurement in 8abb0ed read
    ``ama_consttime_lookup`` between −0.021 and +0.056 ns in all five runs),
    where the wall-clock test abstains by design and, until these targets
    existed, nothing deterministic stood behind the abstention — the gap
    e46906c closed for ``ascon-encrypt`` and ``agent-binding``, recurring
    for the lanes nobody re-checked. Measured byte-identical across all
    eight classes on all four metrics under both compilers (gcc 13 /
    clang 18 I refs: lookup 99,715,167 / 99,730,903; swap 98,548,267 /
    98,584,191; copy 65,782,267 / 65,818,191; memzero 12,529,232 /
    19,761,950), same-class floor 0. Each gate is verified to FAIL rather
    than assumed to work: an early return planted on ``ama_consttime_swap``'s
    condition reported an 81,930,000-instruction cross-class delta and exit
    1, and an index-dependent scan truncation planted in
    ``ama_consttime_lookup`` reported 54,488,000 and exit 1; both mutations
    were reverted.
    """

    #: Every target whose count is invariant by construction — measured 0/0
    #: under gcc 13 and clang 18. Their limit must be 0.
    INVARIANT_TARGETS = frozenset(
        {
            "ghash",
            "consttime",
            "aead-verify",
            "ascon-hash",
            "ascon-encrypt",
            "agent-binding",
            # Two verdicts, like agent-binding: a matching and a mismatching
            # stored tag.  Added after the verdict branch it pins (gcc 13).
            "argon2id-verify",
            "kyber-decaps",
            "sha3-256",
            "ed25519-sign",
            # Same subject with the SSE2 Niels-select fold forced: every CI
            # runner has AVX2, so without it the fold a non-AVX2 x86-64 host
            # runs on every keygen and sign was measured nowhere.
            "ed25519-sign-sse2fold",
            # The expanded signing form: the same core, reached with a tag
            # check in place of the per-call INVARIANT-51 derivation.
            "ed25519-sign-expanded",
            "nistp-ecdsa",
            "x25519",
            "x25519-batch",
            "ecdsa",
            "secp256k1-scalarmult",
            "consttime-lookup",
            "consttime-swap",
            "consttime-copy",
            "secure-memzero",
            # The private-key PEM / JWK codec, and BIP32's private child step.
            "base64",
            "secp256k1-seckey",
            # HKDF over SHA3-256 and HMAC-SHA-2; the hardware AEAD tiers
            # (AES-NI + PCLMULQDQ GCM, AVX2 ChaCha20 x8), unpinned and pinned.
            "hkdf",
            "aead-bulk",
        }
    )

    def test_every_invariant_target_reserves_no_benign_band(self, tool: ModuleType) -> None:
        """Zero, for the same reason ``MISS_THRESHOLD`` is zero.

        These targets state that two classes execute the same instructions.
        One retired instruction of difference falsifies that, so there is
        nothing for a threshold to be headroom for — and the same-class floor
        check already reports INCONCLUSIVE rather than passing if a host
        cannot reproduce itself.
        """
        for target in self.INVARIANT_TARGETS:
            assert tool.THRESHOLDS[target] == 0, target

    def test_the_invariant_set_is_every_target(self, tool: ModuleType) -> None:
        """A new target must state its own limit and the measurement for it.

        Without this, a target added with a copied non-zero limit would
        inherit a benign band nobody measured.

        This used to assert the difference was exactly ``{"ecdsa"}`` — the one
        target allowed a tolerance. That carve-out passed only because it
        encoded the world before secp256k1 got a fixed-width signing entry
        point. It is empty now, and a target that appears outside the
        invariant set has to come here and say why.
        """
        assert set(tool.THRESHOLDS) - self.INVARIANT_TARGETS == set()
        assert (
            self.INVARIANT_TARGETS - set(tool.THRESHOLDS) == set()
        ), "the invariant set names a target THRESHOLDS does not have"

    def test_the_default_for_an_unlisted_target_is_zero(self, tool: ModuleType) -> None:
        assert tool.DEFAULT_THRESHOLD == 0

    def test_ecdsa_reaches_zero_by_removing_der_not_by_tolerating_it(
        self, tool: ModuleType
    ) -> None:
        """secp256k1's limit is 0, and the driver is why.

        The history this replaces: 2,952 is the Montgomery extra-reduction
        leak this target was added for, measured on a reverted build. The
        original limit of 3,000 sat 48 instructions ABOVE that defect. The
        flat 200 that replaced it still let 25 instructions per signature of
        real divergence pass. 64 — clearing the 24-instruction benign DER
        spread under gcc 13 and 16 under clang 18 — still left 8 instructions
        per signature of room.

        The room is gone, and not by lowering a number over unchanged code:
        ``ama_secp256k1_ecdsa_sign_raw`` runs identical arithmetic to the DER
        entry point and writes a fixed 64 octets, so the encoder's
        key-dependent length term is outside the measurement. Signing through
        the DER form again would put it back while the limit stayed at 0,
        which is a flaky gate rather than a strict one — so the driver is
        asserted, not just the number. This is the pairing
        ``nistp-ecdsa`` already had.
        """
        driver = tool._DRIVERS["ecdsa"]
        assert "ama_secp256k1_ecdsa_sign_raw(" in driver
        assert "ama_secp256k1_ecdsa_sign(" not in driver
        assert tool.THRESHOLDS["ecdsa"] == 0
        assert tool.THRESHOLDS["ecdsa"] < 2952

    def test_every_target_now_sits_at_zero(self, tool: ModuleType) -> None:
        """The last non-zero threshold is gone.

        Recorded as an assertion rather than prose so that reintroducing a
        tolerance has to come here and say which target needs one and why.
        """
        nonzero = {k: v for k, v in tool.THRESHOLDS.items() if v != 0}
        assert not nonzero, (
            f"these targets carry a tolerance: {nonzero}. A non-zero limit is "
            f"room a real divergence can hide in; if one is genuinely needed, "
            f"state the benign term it covers and how it was measured."
        )

    def test_nistp_reaches_zero_by_removing_der_not_by_tolerating_it(
        self, tool: ModuleType
    ) -> None:
        """The raw entry point is what makes a limit of 0 honest there.

        ``ama_nistp_ecdsa_sign_raw`` runs identical arithmetic to the DER
        entry point and writes a fixed 64 octets, so the encoder's
        key-dependent length term is not in the measurement at all. Signing
        through the DER form again would put it back while the limit stayed
        at 0, which would be a flaky gate rather than a strict one.
        """
        driver = tool._DRIVERS["nistp-ecdsa"]
        assert "ama_nistp_ecdsa_sign_raw(" in driver
        assert "ama_nistp_ecdsa_sign(" not in driver
        assert tool.THRESHOLDS["nistp-ecdsa"] == 0


class TestSamplingCannotSilentlyCollapse:
    def test_key_classes_are_distinct(self, tool: ModuleType) -> None:
        assert len(set(tool.KEY_CLASSES)) == len(tool.KEY_CLASSES)

    def test_key_classes_are_single_byte_ascii(self, tool: ModuleType) -> None:
        """A non-ASCII class would reach the driver as its UTF-8 lead byte.

        ``argv[1][0]`` reads one byte. ``"\\xb7"`` and ``"\\xe9"`` encode to
        ``c2 b7`` and ``c3 a9``, so a set mixing them with ``"\\xc2"`` would
        compare a key against itself while appearing to test two.
        """
        for key_class in tool.KEY_CLASSES:
            assert len(key_class) == 1
            assert len(key_class.encode("utf-8")) == 1
            assert key_class.isascii()

    def test_enough_classes_to_have_detection_power(self, tool: ModuleType) -> None:
        """Four classes saw 288 of the 576 instructions actually available.

        (Shared-library measurement; the archive build is larger still.)
        """
        assert len(tool.KEY_CLASSES) >= 8

    @pytest.mark.parametrize("target", ["ghash", "ecdsa"])
    def test_driver_does_not_memset_the_key_from_one_byte(
        self, tool: ModuleType, target: str
    ) -> None:
        """A repeated-byte key samples 256 highly structured values, no more."""
        driver = tool._DRIVERS[target]
        assert "memset(key, (int)fill" not in driver
        assert "memset(sk, (int)fill" not in driver
        assert "fill * 31u" in driver

    @pytest.mark.parametrize("target", ["ghash", "ecdsa"])
    def test_driver_returns_nonzero_when_a_crypto_call_fails(
        self, tool: ModuleType, target: str
    ) -> None:
        """The exit-status rule is only a witness if the driver sets one."""
        assert "return 1;" in tool._DRIVERS[target]

    def test_ecdsa_driver_consumes_a_fixed_byte_count(self, tool: ModuleType) -> None:
        """Iterating to ``siglen`` made the driver itself variable-time.

        That put ~9 instructions per DER byte into the measurement and is what
        the old 728-instruction "benign spread" was partly made of.
        """
        assert "j < sizeof sig" in tool._DRIVERS["ecdsa"]
        assert "j < siglen" not in tool._DRIVERS["ecdsa"]


class TestTheConsttimeTarget:
    """The deterministic counterpart to a dudect lane that flakes."""

    def test_it_is_registered(self, tool: ModuleType) -> None:
        assert "consttime" in tool._DRIVERS
        assert "consttime" in tool.THRESHOLDS
        assert "consttime" in tool._REMEDY

    def test_the_driver_has_no_class_dependent_branch(self, tool: ModuleType) -> None:
        """A driver for a constant-time check must be constant-time itself.

        Written the obvious way — ``if (cls > 0) { ...mutate... }`` — the
        harness contributed ~11 instructions of its own, and the measurement
        stopped being a statement about the library. The mutation is always
        performed, with an XOR mask of 0 for the equal class.
        """
        driver = _strip_c_comments(tool._DRIVERS["consttime"])
        assert "if (cls" not in driver
        assert "mask" in driver
        assert "ama_consttime_memcmp" in driver

    def test_the_equal_case_is_covered(self, tool: ModuleType) -> None:
        """Class 'A' (0x41) makes the buffers equal.

        Without it every class would differ somewhere and the check could not
        see an implementation that early-exits only on a full match.
        """
        assert "0x41u" in tool._DRIVERS["consttime"]
        assert "A" in tool.KEY_CLASSES


class TestCIRunsEveryTarget:
    def test_dudect_workflow_invokes_each_target(self, tool: ModuleType) -> None:
        """Every registered target must have a CI step.

        Derived from ``_DRIVERS`` rather than a hand-written list, so adding a
        target without wiring it up fails here instead of shipping a check
        nothing runs.
        """
        text = DUDECT_WORKFLOW.read_text(encoding="utf-8")
        assert yaml.safe_load(text) is not None, "dudect.yml must parse"
        for target in tool._DRIVERS:
            assert f"--target {target}" in text, f"no CI step runs --target {target}"


#: The library entry point each target exists to measure.  A driver that
#: compiles, runs and reports a stable count for the WRONG function is a
#: green gate over nothing; the table and the three checks below close that.
#: ``TestCIRunsEveryTarget`` proves every target has a CI step; this proves
#: every target has a driver, a remedy and the call it claims to measure.
ENTRY_POINTS: dict[str, str] = {
    "ghash": "ama_aes256_gcm_encrypt",
    "ecdsa": "ama_secp256k1_ecdsa_sign_raw",
    "consttime": "ama_consttime_memcmp",
    "aead-verify": "ama_aes256_gcm_decrypt",
    "ascon-hash": "ama_ascon_hash256",
    "ascon-encrypt": "ama_ascon_aead128_encrypt",
    "agent-binding": "ama_agent_binding_check",
    "argon2id-verify": "ama_argon2id_legacy_verify",
    "kyber-decaps": "ama_kyber_decapsulate",
    "sha3-256": "ama_sha3_256",
    "ed25519-sign": "ama_ed25519_sign",
    "ed25519-sign-sse2fold": "ama_ed25519_sign",
    "ed25519-sign-expanded": "ama_ed25519_sign_expanded",
    "nistp-ecdsa": "ama_nistp_ecdsa_sign_raw",
    "x25519": "ama_x25519_key_exchange",
    "x25519-batch": "ama_x25519_scalarmult_batch",
    "secp256k1-scalarmult": "ama_secp256k1_point_mul",
    "consttime-lookup": "ama_consttime_lookup",
    "consttime-swap": "ama_consttime_swap",
    "consttime-copy": "ama_consttime_copy",
    "secure-memzero": "ama_secure_memzero",
    # Decode is the side that reads secret CHARACTERS; the driver round-trips.
    "base64": "ama_base64_decode",
    "secp256k1-seckey": "ama_secp256k1_seckey_tweak_add",
    "hkdf": "ama_hkdf_sha256",
    "aead-bulk": "ama_aes256_gcm_encrypt",
}


def _calls(source: str) -> set[str]:
    """Library functions a driver actually calls, comments excluded."""
    return set(re.findall(r"\b(ama_[a-z0-9_]+)\s*\(", _strip_c_comments(source)))


class TestEveryTargetMeasuresItsEntryPoint:
    def test_tables_cover_the_same_targets(self, tool: ModuleType) -> None:
        """THRESHOLDS, _DRIVERS, _REMEDY and this table name one set.

        The tool's own import-time check counts THRESHOLDS only; a target
        dropped from _DRIVERS or _REMEDY still imports and is simply never
        run, or fails without a remedy.
        """
        assert set(tool.THRESHOLDS) == set(tool._DRIVERS)
        assert set(tool.THRESHOLDS) == set(tool._REMEDY)
        assert set(tool.THRESHOLDS) == set(ENTRY_POINTS)

    @pytest.mark.parametrize("target", sorted(ENTRY_POINTS))
    def test_count_driver_calls_its_entry_point(self, tool: ModuleType, target: str) -> None:
        assert ENTRY_POINTS[target] in _calls(
            tool._DRIVERS[target]
        ), f"the {target} count driver never calls {ENTRY_POINTS[target]}"

    def test_every_taint_driver_calls_the_same_entry_point(self, tool: ModuleType) -> None:
        """A taint driver, where one exists, measures the same function.

        The taint lane is what sees a branch on a secret-derived mask that
        the count lane cannot (both key classes retire the same instruction
        count when the branch is taken the same way for both); a taint driver
        pointed at a different function would leave the count lane as the
        only witness for that branch.  Iterated, not parametrized: the set of
        targets that have a taint driver is the tool's to define, and a
        parametrized version would need a skip for every one that does not.

        A taint-ONLY target (no count driver, see TAINT_ONLY_ENTRY_POINTS) is
        held to the same rule through its own table.
        """
        entry_points = {**ENTRY_POINTS, **TAINT_ONLY_ENTRY_POINTS}
        assert set(tool._TAINT_DRIVERS) <= set(entry_points)
        wrong = {
            target: entry_points[target]
            for target, taint in tool._TAINT_DRIVERS.items()
            if entry_points[target] not in _calls(taint)
        }
        assert not wrong, f"taint drivers that never call their entry point: {wrong}"

    def test_taint_only_targets_are_exactly_the_declared_ones(self, tool: ModuleType) -> None:
        """A target with a taint driver and no count driver must say why.

        ``_TAINT_ONLY`` carries the reason a count cannot be the blocking
        instrument; a taint driver with no count driver and no entry there
        would be a target whose missing count nobody justified.
        """
        taint_only = set(tool._TAINT_DRIVERS) - set(tool._DRIVERS)
        assert taint_only == set(tool._TAINT_ONLY) == set(TAINT_ONLY_ENTRY_POINTS)
        assert not set(tool._TAINT_ONLY) & set(tool.THRESHOLDS)
        for target, reason in tool._TAINT_ONLY.items():
            assert len(reason.split()) > 20, f"{target}: the reason is a sentence, not a flag"

    def test_a_taint_only_target_refuses_to_run_without_taint(
        self, tool: ModuleType, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """Exit 2 (inconclusive), never a silent fall back to something else."""
        for target in tool._TAINT_ONLY:
            assert tool.main(["--lib", "does-not-matter.a", "--target", target]) == 2
            assert "run it with --taint" in capsys.readouterr().err


#: Targets with a taint driver and deliberately no instruction-count driver,
#: and the entry point each measures.  SLH-DSA signing does different work per
#: key BY CONSTRUCTION (WOTS+ chain lengths are digits of SK.seed-derived
#: values the signature publishes), so a count target demanding equality would
#: fail a correct implementation; the taint target is its blocking instrument.
TAINT_ONLY_ENTRY_POINTS: dict[str, str] = {
    "slhdsa-sign": "ama_slhdsa_sign",
    # Rejection sampling (FIPS 204 Algorithm 7) varies the work per key and
    # message; ExpandA from rho varies key generation's.
    "ml-dsa-sign": "ama_ml_dsa_sign_ctx",
    # SampleNTT rejection-samples A from rho, which derives from the seed.
    "ml-kem-keygen": "ama_kyber_keypair_from_seed",
    # Binding factors hash the group public key, the image of the secret, and
    # feed the variable-time public-point multiply.
    "frost-sign": "ama_frost_round2_sign",
    # A union of the secret-taking entry points no other driver reached; the
    # private-key check is the one its sweep found branching on a secret.
    "api-surface": "ama_ml_kem_privkey_check",
}


class TestTheSlhDsaTaintTarget:
    """INVARIANT-12 used to exempt SLH-DSA signing on the premise of a
    reject-and-resample loop FIPS 205 does not have.  The exemption is gone,
    and this target is what holds SLH-DSA signing to the rule instead."""

    def test_the_driver_taints_both_secret_seeds_for_both_parameter_sets(
        self, tool: ModuleType
    ) -> None:
        source = tool._TAINT_DRIVERS["slhdsa-sign"]
        assert source.startswith(tool._TAINT_PRELUDE)
        driver = _strip_c_comments(source[len(tool._TAINT_PRELUDE) :])
        assert "TAINT(sk_seed, n)" in driver and "TAINT(sk_prf, n)" in driver
        assert "AMA_SLHDSA_SHA2_256F" in driver and "AMA_SLHDSA_SHAKE_128S" in driver
        # Only public outputs are untainted: the return code, the public key,
        # the PK.seed || PK.root half of the secret key, and the signature.
        untainted = set(re.findall(r"UNTAINT\(([^,]+),", driver))
        assert untainted == {"&rc", "pk", "sk + 2 * n", "sig"}

    def test_the_library_declassifies_only_what_the_signature_publishes(self) -> None:
        """``grep -rn AMA_CT_DECLASSIFY src/c`` is the reviewable list of
        values asserted public.  For SLH-DSA it is R, the FORS public key and
        each XMSS root; declassifying anything else (SK.seed, a WOTS+ chain
        value) would make the taint lane pass by fiat, and fails here."""
        source = _strip_c_comments(
            (REPO_ROOT / "src" / "c" / "ama_slhdsa.c").read_text(encoding="utf-8")
        )
        declassified = re.findall(r"AMA_CT_DECLASSIFY\((\w+),\s*p->n\)", source)
        assert sorted(declassified) == ["R", "fors_pk", "root", "root"]
        assert len(re.findall(r"AMA_CT_DECLASSIFY\(", source)) == 4

    def test_the_dudect_workflow_runs_every_taint_driver(self, tool: ModuleType) -> None:
        """A taint driver no CI step runs is a gate over nothing.

        Only the AMA_TESTING_MODE loop is required to list every driver: the
        shipped-shared-object loop leaves out, by design, the drivers whose
        library-side declassification points are no-ops outside testing mode.
        """
        text = DUDECT_WORKFLOW.read_text(encoding="utf-8")
        step = next(
            s
            for job in yaml.safe_load(text)["jobs"].values()
            for s in job.get("steps", [])
            if s.get("name", "").startswith("Secret-taint - no control flow")
        )
        loop = re.search(r"for target in (.*?); do", step["run"], re.DOTALL)
        assert loop is not None
        listed = set(loop.group(1).replace("\\", " ").split())
        assert set(tool._TAINT_DRIVERS) <= listed, set(tool._TAINT_DRIVERS) - listed

    def test_the_expanded_signer_has_a_taint_driver(self, tool: ModuleType) -> None:
        """INVARIANT-51's expanded form is verified by a masked tag compare.

        The count lane cannot distinguish a branch on that mask from the
        masked select, because a valid expanded key takes the same side every
        time; only the taint lane reports the mask reaching a conditional.
        The taint driver is therefore the load-bearing check for this target
        and must exist.
        """
        assert "ed25519-sign-expanded" in tool._TAINT_DRIVERS

    def test_the_nistp_taint_driver_runs_ecdh_under_the_tainted_key(self, tool: ModuleType) -> None:
        """ECDH is the one P-curve entry point with a SECRET variable-base scalar.

        Key derivation and signing go through the fixed-base comb; only
        ama_nistp_ecdh feeds the private key to the windowed multiplier, and
        until the `nistp-ecdsa` taint driver ran it, its scalar-range verdict
        and at-infinity flag were undeclassified branches on the key that no
        lane saw (6 Memcheck reports on this tree before the fix, 0 after).
        The driver must keep calling it, with the key tainted first.
        """
        driver = _strip_c_comments(tool._TAINT_DRIVERS["nistp-ecdsa"])
        assert "ama_nistp_ecdh" in _calls(driver)
        assert driver.index("TAINT(sk") < driver.index("ama_nistp_ecdh(")

    def test_the_nistp_taint_driver_runs_all_three_curves(self, tool: ModuleType) -> None:
        """Each curve has its own limb count, reduction and MULX kernels.

        The driver ran P-256 alone while CONSTANT_TIME_VERIFICATION.md
        credited it with P-384 and P-521.  Measured 2026-12-04 with a
        key-dependent branch planted in nistp_mont_mul for six limbs only,
        then nine only: the P-256 driver passed both libraries, this one
        fails both.
        """
        driver = _strip_c_comments(tool._TAINT_DRIVERS["nistp-ecdsa"])
        runs = re.findall(r"run_curve\((AMA_NIST_CURVE_P\d+), (\d+), (\d+)\)", driver)
        assert runs == [
            ("AMA_NIST_CURVE_P256", "32", "32"),
            ("AMA_NIST_CURVE_P384", "48", "48"),
            ("AMA_NIST_CURVE_P521", "66", "64"),
        ]
        body = driver[driver.index("static int run_curve(") : driver.index("int main(void)")]
        assert "TAINT(sk, n);" in body
        for call in (
            "ama_nistp_pubkey_from_privkey(curve, sk, pk)",
            "ama_nistp_ecdsa_sign_raw(curve, digest, digest_len, sk, sig)",
            "ama_nistp_ecdh(curve, sk, peer_pk, shared)",
        ):
            assert body.index("TAINT(sk, n);") < body.index(call), call
        # The shared secret and the private key stay tainted to the end.
        assert set(re.findall(r"UNTAINT\(([^,]+),", body)) == {"&rc", "sig"}

    def test_the_ml_dsa_taint_driver_runs_every_parameter_set_and_both_signers(
        self, tool: ModuleType
    ) -> None:
        """eta, gamma1, gamma2 and (k, l) select different code per set.

        The driver ran ML-DSA-65's deterministic signer alone.  Measured
        2026-12-04 with a branch on a secret coefficient planted in
        dil_polyeta_pack's eta = 2 arm for k = 4 only, then k = 8 only: the
        ML-DSA-65 driver passed both libraries, this one fails both.  The
        hedged signer (FIPS 204 sec. 3.4) is what the approved-mode API calls.
        """
        driver = _strip_c_comments(tool._TAINT_DRIVERS["ml-dsa-sign"])
        sets = re.findall(r"run_set\((AMA_ML_DSA_\d+),", driver)
        assert sets == ["AMA_ML_DSA_44", "AMA_ML_DSA_65", "AMA_ML_DSA_87"]
        body = driver[driver.index("static int run_set(") : driver.index("int main(void)")]
        order = [
            body.index("TAINT(xi, sizeof xi);"),
            body.index("ama_ml_dsa_keypair_from_seed(ps, xi, pk, sk)"),
            body.index("ama_ml_dsa_sign_ctx(ps, sig, &len"),
            body.index("ama_ml_dsa_sign_hedged(ps, sig, &len"),
        ]
        assert order == sorted(order)
        # The secret key is never untainted: only what FIPS 204 publishes.
        assert set(re.findall(r"UNTAINT\(([^,]+),", body)) == {"&rc", "pk", "sig"}


#: A spelled-out or numeric count, as prose states one ("the other thirteen").
_PROFILE = """\
# callgrind format
version: 1
creator: callgrind-3.22.0
events: Ir
fl=(1) driver.c
fn=(1) main
12 40
cfn=(2) ama_chacha20poly1305_encrypt
calls=1 0
12 9000
fn=(2)
30 100
cfn=(3) ama_chacha20_block_x8_avx2
calls=1 0
31 8000
fn=(3)
40 8000
fn=(4) walk'2
50 7
"""


class TestTheKernelATargetNamesMustHaveRun:
    """The dispatcher confirming a pin says what it wired, not what ran.

    ``aead-bulk`` named the AVX2 and NEON ChaCha20 x8 kernels and ran
    256-byte messages, which never enter them; its count and taint lanes
    passed over the scalar cipher (Copilot review, 2026-11-08).  Each lane now
    reads which functions executed and refuses a run that missed a kernel its
    target and pin name.  Measured 2026-11-10 on the real drivers and library
    (x86-64, Valgrind 3.22): as dispatched and pinned to aes-gcm-aesni, both
    lanes pass; with the two drivers put back to 256 bytes, both exit 2 naming
    ``ama_chacha20_block_x8_avx2``.  These tests hold the decision; CI's own
    runs of the target are what execute it against the library.
    """

    def test_a_profile_names_what_ran(self, tool: ModuleType, tmp_path: Path) -> None:
        profile = tmp_path / "callgrind.out"
        profile.write_text(_PROFILE, encoding="utf-8")
        # Subjects and callees both, each name once however often it recurs,
        # and a recursion level is not another function.
        assert tool.executed_functions(profile) == {
            "main",
            "ama_chacha20poly1305_encrypt",
            "ama_chacha20_block_x8_avx2",
            "walk",
        }

    def test_which_kernels_a_run_must_reach(self, tool: ModuleType) -> None:
        assert tool.required_kernels("ecdsa", None, "x86_64") == ()
        assert tool.required_kernels("ecdsa", "kyber-ntt-avx2", "x86_64") == ()
        assert tool.required_kernels("aead-bulk", None, "x86_64") == ("ama_chacha20_block_x8_avx2",)
        # A target that names kernels, on an ISA it names none for.
        assert tool.required_kernels("aead-bulk", None, "riscv64") == ()
        # A pin nothing was named for is not "nothing to check".
        assert tool.required_kernels("aead-bulk", "chacha20-avx2x8", "x86_64") is None
        for target, rows in tool._REQUIRED_KERNELS.items():
            assert target in tool._DRIVERS or target in tool._TAINT_DRIVERS
            assert None in rows, f"{target} names no kernel for the dispatched run"

    @pytest.mark.parametrize(
        ("pin", "executed", "refused"),
        [
            (None, {"main", "ama_chacha20_block_x8_avx2"}, None),
            (None, {"main", "ama_chacha20poly1305_encrypt"}, "did not execute"),
            (None, None, "could not be read"),
            ("aes-gcm-aesni", {"ama_aes256_gcm_encrypt_avx2"}, "ama_aes256_gcm_decrypt_avx2"),
            (
                "aes-gcm-aesni",
                {"ama_aes256_gcm_encrypt_avx2", "ama_aes256_gcm_decrypt_avx2"},
                None,
            ),
            ("chacha20-avx2x8", {"ama_chacha20_block_x8_avx2"}, "none for --dispatch-only"),
        ],
    )
    def test_the_refusal(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        pin: Optional[str],
        executed: Optional[set[str]],
        refused: Optional[str],
    ) -> None:
        monkeypatch.setattr(tool, "host_isa", lambda: "x86_64")
        monkeypatch.setattr(tool, "_DISPATCH_ONLY", pin)
        verdict = tool._kernels_refusal("aead-bulk", executed)
        if refused is None:
            assert verdict is None
        else:
            assert verdict is not None and refused in verdict
        # A target that names no kernel is never refused, read or not.
        assert tool._kernels_refusal("ecdsa", None) is None

    @pytest.mark.parametrize(("ran", "expected"), [(True, 0), (False, 2)])
    def test_the_count_lane_reads_the_profile_of_its_own_measurement(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        ran: bool,
        expected: int,
    ) -> None:
        monkeypatch.setattr(tool, "host_isa", lambda: "x86_64")
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(5_000_000) for k in tool.KEY_CLASSES}
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)

        def _measured(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            kernel = "ama_chacha20_block_x8_avx2" if ran else "chacha20_block_scalar"
            (workdir / "callgrind.out").write_text(
                f"fn=(1) main\n1 1\ncfn=(2) {kernel}\ncalls=1 0\n1 1\n", encoding="utf-8"
            )
            return counts[key_class]

        monkeypatch.setattr(tool, "_measure", _measured)
        argv = ["--lib", str(lib), "--include", str(tmp_path), "--target", "aead-bulk"]
        assert tool.main(argv) == expected
        if not ran:
            assert "did not execute: ama_chacha20_block_x8_avx2" in capsys.readouterr().err

    @pytest.mark.parametrize(("ran", "expected"), [(True, 0), (False, 2)])
    def test_the_taint_lane_replays_the_driver_to_see_what_ran(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        ran: bool,
        expected: int,
    ) -> None:
        monkeypatch.setattr(tool, "host_isa", lambda: "x86_64")
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        # The canary (TestTheTaintCanary) is the instrument's own precondition;
        # this test is about the replay, so the instrument is taken as working.
        monkeypatch.setattr(tool, "taint_canary_reports", lambda *a, **k: 1)
        monkeypatch.setattr(tool, "_run_taint", lambda *a, **k: (0, ""))
        replays: list[Path] = []

        def _replayed(driver: Path, workdir: Path) -> set[str]:
            replays.append(driver)
            return {"main", "ama_chacha20_block_x8_avx2"} if ran else {"main"}

        monkeypatch.setattr(tool, "_replay_functions", _replayed)
        argv = ["--lib", str(lib), "--include", str(tmp_path), "--target", "aead-bulk", "--taint"]
        assert tool.main(argv) == expected
        assert len(replays) == 1
        if not ran:
            assert "did not execute: ama_chacha20_block_x8_avx2" in capsys.readouterr().err
        # A target that names no kernel costs no second run.
        replays.clear()
        argv[argv.index("aead-bulk")] = "x25519"
        assert tool.main(argv) == 0 and not replays

    @pytest.mark.parametrize(
        ("target", "executed", "refused"),
        [
            ("x25519", {"main", "ama_x25519_fe64_mul_mulx", "ama_x25519_fe64_sq_mulx"}, None),
            # The portable ladder: what ran before the flag existed.
            ("x25519", {"main", "fe64_mul_purec_wrapper"}, "did not execute"),
            ("x25519", {"main", "ama_x25519_fe64_mul_mulx"}, "ama_x25519_fe64_sq_mulx"),
            ("x25519", None, "could not be read"),
            ("nistp-ecdsa", {"main", "ama_nistp_mont_mul4_mulx"}, None),
            ("nistp-ecdsa", {"main", "nistp_mont_mul"}, "ama_nistp_mont_mul4_mulx"),
            # A target with no MULX kernel cannot be "measured under ADX".
            ("kyber-decaps", {"main"}, "names none in _ASSUME_ADX_KERNELS"),
        ],
    )
    def test_assume_adx_is_held_to_the_mulx_kernels(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        target: str,
        executed: Optional[set[str]],
        refused: Optional[str],
    ) -> None:
        """The library confirming AMA_TESTING_ASSUME_ADX=1 says what CPUID
        reported, not which code ran.  Under the flag a run must have executed
        the MULX+ADX kernels its target names, or it measured the portable
        path it was meant to replace."""
        monkeypatch.setattr(tool, "host_isa", lambda: "x86_64")
        monkeypatch.setattr(tool, "_DISPATCH_ONLY", None)
        monkeypatch.setattr(tool, "_ASSUME_ADX", True)
        assert tool.needs_function_record(target)
        verdict = tool._kernels_refusal(target, executed)
        if refused is None:
            assert verdict is None
        else:
            assert verdict is not None and refused in verdict
        # Without the flag none of these targets is asked which kernel ran.
        monkeypatch.setattr(tool, "_ASSUME_ADX", False)
        assert not tool.needs_function_record(target)
        assert tool._kernels_refusal(target, executed) is None

    def test_every_assume_adx_row_names_a_target_and_functions_of_the_tree(
        self, tool: ModuleType
    ) -> None:
        sources = "\n".join(
            path.read_text(encoding="utf-8") for path in (REPO_ROOT / "src" / "c").rglob("*.c")
        )
        for target, kernels in tool._ASSUME_ADX_KERNELS.items():
            assert target in tool._DRIVERS and target in tool._TAINT_DRIVERS, target
            assert kernels, target
            for kernel in kernels:
                assert re.search(rf"^void {kernel}\(", sources, re.M), kernel
        # Every --assume-adx run of this tool the workflow makes has a row:
        # one without would be INCONCLUSIVE in CI.
        workflow = (REPO_ROOT / ".github" / "workflows" / "dudect.yml").read_text(encoding="utf-8")
        flagged: set[str] = set()
        for loop in re.finditer(r"for target in ([^;]*); do\n(.*?)\n\s*done\b", workflow, re.S):
            body = loop.group(2).replace("\\\n", " ")
            if "check_ghash_constant_time.py" in body and "--assume-adx" in body:
                flagged.update(loop.group(1).split())
        for line in workflow.replace("\\\n", " ").splitlines():
            if "check_ghash_constant_time.py" in line and "--assume-adx" in line:
                named = re.search(r"--target ([a-z0-9-]+)", line)
                if named:
                    flagged.add(named.group(1))
        assert flagged == set(tool._ASSUME_ADX_KERNELS), flagged

    @pytest.mark.parametrize("taint", [False, True], ids=["count", "taint"])
    @pytest.mark.parametrize(("ran", "expected"), [(True, 0), (False, 2)])
    def test_both_lanes_refuse_an_assume_adx_run_that_missed_its_kernel(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        taint: bool,
        ran: bool,
        expected: int,
    ) -> None:
        """Through ``main``: the library has confirmed the flag in both runs.
        The one whose function record holds no MULX kernel is INCONCLUSIVE."""
        monkeypatch.setattr(tool, "host_isa", lambda: "x86_64")
        # main() assigns both; registering them here restores them afterwards.
        monkeypatch.setattr(tool, "_ASSUME_ADX", False)
        monkeypatch.setattr(tool, "_DISPATCH_ONLY", None)
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        monkeypatch.setattr(
            tool, "_dispatch_wiring", lambda driver: [f"[AMA] {tool._ASSUME_ADX_HONOURED}"]
        )
        kernels = (
            {"ama_x25519_fe64_mul_mulx", "ama_x25519_fe64_sq_mulx"}
            if ran
            else {"fe64_mul_purec_wrapper"}
        )
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(5_000_000) for k in tool.KEY_CLASSES}

        def _measured(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            calls = "".join(
                f"cfn=({i}) {name}\ncalls=1 0\n1 1\n" for i, name in enumerate(sorted(kernels), 2)
            )
            (workdir / "callgrind.out").write_text(f"fn=(1) main\n1 1\n{calls}", encoding="utf-8")
            return counts[key_class]

        monkeypatch.setattr(tool, "_measure", _measured)
        monkeypatch.setattr(tool, "taint_canary_reports", lambda *a, **k: 1)
        monkeypatch.setattr(tool, "_run_taint", lambda *a, **k: (0, ""))
        monkeypatch.setattr(tool, "_replay_functions", lambda driver, workdir: {"main"} | kernels)
        argv = ["--lib", str(lib), "--include", str(tmp_path), "--target", "x25519"]
        argv += ["--assume-adx"] + (["--taint"] if taint else [])
        assert tool.main(argv) == expected
        if not ran:
            err = capsys.readouterr().err
            assert "did not execute: ama_x25519_fe64_mul_mulx, ama_x25519_fe64_sq_mulx" in err


_COUNT_WORD = (
    r"(?:two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|"
    r"fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty(?:-[a-z]+)?|\d+)"
)


class TestTheInventoryCountLivesInTheToolOnly:
    """No C-side comment restates how many targets the gate has.

    ``_DOCUMENTED_TARGET_COUNT`` pins the count the tool's own prose states,
    at import.  It cannot read src/c/ama_secp256k1.c or
    include/ama_cryptography.h, and the sentences there drifted regardless:
    "joins the other thirteen at 0" and "like the other seventeen" while
    THRESHOLDS held twenty.  They now state no number; this keeps it so for
    every comment under src/c and include that names the tool.
    """

    def test_no_comment_naming_the_tool_counts_its_other_targets(self) -> None:
        pattern = re.compile(r"\bother\s+" + _COUNT_WORD + r"\b", re.IGNORECASE)
        offenders: list[str] = []
        sources = sorted((REPO_ROOT / "src" / "c").rglob("*.[ch]")) + sorted(
            (REPO_ROOT / "include").rglob("*.h")
        )
        assert sources, "no C sources found under src/c and include"
        for path in sources:
            text = path.read_text(encoding="utf-8", errors="replace")
            for block in re.finditer(r"/\*.*?\*/", text, re.DOTALL):
                if "check_ghash_constant_time" not in block.group(0):
                    continue
                for hit in pattern.finditer(block.group(0)):
                    line = text.count("\n", 0, block.start() + hit.start()) + 1
                    offenders.append(f"{path.relative_to(REPO_ROOT)}:{line}: {hit.group(0)!r}")
        assert not offenders, (
            "a comment that names check_ghash_constant_time restates its target count; "
            "the count lives in THRESHOLDS / _DOCUMENTED_TARGET_COUNT only:\n  "
            + "\n  ".join(offenders)
        )


class TestTheTaintCanary:
    """The Memcheck lane's positive control.

    A clean taint run is a zero count, and a zero count is also what a broken
    instrument produces -- a TAINT macro that marks nothing, a Valgrind that
    tracks no definedness.  The lane therefore refuses a clean verdict unless
    the canary, a branch on a value the library derived from a tainted byte,
    was reported first.  Measured on this tree (2026-11-22): with TAINT
    redefined as a no-op the canary reports 0 and the run exits 2; restored,
    it reports 1 and the run proceeds.
    """

    def test_the_canary_branches_on_a_library_value_derived_from_a_tainted_byte(
        self, tool: ModuleType
    ) -> None:
        body = _strip_c_comments(tool._TAINT_CANARY[len(tool._TAINT_PRELUDE) :])
        assert tool._TAINT_CANARY.startswith(tool._TAINT_PRELUDE)
        assert "TAINT(secret, sizeof secret);" in body
        assert re.search(r"if \(ama_consttime_memcmp\(secret,", body)

    @pytest.mark.parametrize("reports", [0, None])
    def test_a_silent_canary_is_inconclusive_not_passing(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        reports: Optional[int],
    ) -> None:
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        monkeypatch.setattr(tool, "taint_canary_reports", lambda *a, **k: reports)
        ran: list[Path] = []

        def _clean_run(driver: Path, workdir: Path) -> tuple[int, str]:
            ran.append(driver)
            return 0, ""

        monkeypatch.setattr(tool, "_run_taint", _clean_run)
        rc = tool.main(
            ["--lib", str(lib), "--include", str(tmp_path), "--target", "consttime", "--taint"]
        )
        assert rc == 2
        assert ran == [], "the driver was run as if the instrument could see"

    def test_a_reported_canary_lets_a_clean_run_pass(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        monkeypatch.setattr(tool, "taint_canary_reports", lambda *a, **k: 1)
        monkeypatch.setattr(tool, "_run_taint", lambda d, w: (0, ""))
        rc = tool.main(
            ["--lib", str(lib), "--include", str(tmp_path), "--target", "consttime", "--taint"]
        )
        assert rc == 0


class TestMemcheckCanTranslateWhatItMeasures:
    """The Memcheck run must not stop on code Valgrind cannot translate.

    Valgrind's AArch64 back end can spill a 128-bit register only into the
    first 4,096 bytes of its register block.  At its default of fifty guest
    instructions a superblock, Memcheck with origin tracking needed more for
    clang 18.1.3's ``ama_dilithium_invntt_neon`` and aborted (dudect.yml
    ``secret-operand-check-arm64``, job 145903748599 on ``f2275a3``): the
    gate's instrument stopped, and two targets were INCONCLUSIVE for a reason
    that was not in the library.  The run bounds the superblock on that
    architecture; these hold the bound in the command line, hold the x86-64
    command line as it was, and hold the abort to a message that names it.

    What they are, by section 6.4: the two command-line tests are PINs of the
    command line (each fails when ``valgrind_translation_args`` is emptied or
    made unconditional).  Whether Valgrind translates the library under the
    bound is not something a test on this host can show: the AArch64 lane
    that failed is that measurement.
    """

    @staticmethod
    def _argv_of_one_run(
        tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, isa: str
    ) -> list[str]:
        seen: list[list[str]] = []

        def _run(argv: list[str], **_kwargs: object) -> SimpleNamespace:
            seen.append(list(argv))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(tool, "host_isa", lambda: isa)
        monkeypatch.setattr(tool.subprocess, "run", _run)
        assert tool._run_taint(tmp_path / "driver", tmp_path) == (0, "")
        assert len(seen) == 1
        return seen[0]

    def test_the_aarch64_run_bounds_the_superblock(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        argv = self._argv_of_one_run(tool, monkeypatch, tmp_path, "aarch64")
        bound = f"--vex-guest-max-insns={tool._VALGRIND_AARCH64_GUEST_MAX_INSNS}"
        assert argv.count(bound) == 1
        # An option after the client program is the client's argument, not
        # Valgrind's: the bound has to come before the driver to mean anything.
        assert argv.index(bound) < argv.index(str(tmp_path / "driver"))
        assert argv[-1] == str(tmp_path / "driver")

    def test_the_x86_64_command_line_is_the_one_its_figures_were_measured_under(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        argv = self._argv_of_one_run(tool, monkeypatch, tmp_path, "x86_64")
        assert argv == [
            "valgrind",
            "--tool=memcheck",
            "-q",
            "--undef-value-errors=yes",
            "--track-origins=yes",
            "--error-exitcode=99",
            "--num-callers=12",
            f"--log-file={tmp_path / 'memcheck.log'}",
            str(tmp_path / "driver"),
        ]

    def test_the_bound_only_removes_what_the_aarch64_run_adds(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The two command lines differ by the bound and by nothing else.

        Origin tracking is what fills the spill area, and turning it off
        would also have made the abort go away, along with the origins the
        reports are read by.
        """
        arm = self._argv_of_one_run(tool, monkeypatch, tmp_path, "aarch64")
        x86 = self._argv_of_one_run(tool, monkeypatch, tmp_path, "x86_64")
        assert [a for a in arm if not a.startswith("--vex-guest-max-insns=")] == x86

    def test_the_bound_is_a_length_valgrind_accepts_below_its_default(
        self, tool: ModuleType
    ) -> None:
        """RANGE: ``--vex-guest-max-insns`` takes 1 to 100 and defaults to 50."""
        assert 1 <= tool._VALGRIND_AARCH64_GUEST_MAX_INSNS < 50
        assert tool.valgrind_translation_args("aarch64") == [
            f"--vex-guest-max-insns={tool._VALGRIND_AARCH64_GUEST_MAX_INSNS}"
        ]
        assert tool.valgrind_translation_args("x86_64") == []

    def test_the_canary_runs_under_the_same_command_line(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The positive control is evidence only for the command line it ran.

        If the canary were run some other way, a bound that blinded Memcheck
        would leave the canary reported and the driver's clean run accepted.
        """
        ran: list[Path] = []

        def _taint(driver: Path, workdir: Path) -> tuple[int, str]:
            ran.append(driver)
            return 1, ""

        monkeypatch.setattr(tool, "build_driver", lambda *a, **k: (tmp_path / "canary-driver", ""))
        monkeypatch.setattr(tool, "_run_taint", _taint)
        assert tool.taint_canary_reports(tmp_path / "lib.a", tmp_path, "cc", tmp_path) == 1
        assert ran == [tmp_path / "canary-driver"]

    def test_a_back_end_abort_is_named_and_is_not_a_verdict(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """The log of job 145903748599, and what the run says about it."""
        (tmp_path / "memcheck.log").write_text(
            "\nvex: priv/host_arm64_defs.c:2829 (genSpill_ARM64): "
            "Assertion `offsetB < 4096' failed.\n"
            "vex storage: T total 186303400 bytes allocated\n\n"
            "valgrind: the 'impossible' happened:\n   LibVEX called failure_exit().\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr=""),
        )
        assert tool._run_taint(tmp_path / "driver", tmp_path) is None
        said = capsys.readouterr().err
        assert "did not run to completion" in said
        assert "Valgrind stopping, not the driver" in said
        assert "_VALGRIND_AARCH64_GUEST_MAX_INSNS" in said

    def test_another_failed_run_is_not_called_a_back_end_abort(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Non-vacuity of the one above: the name is for that abort only."""
        (tmp_path / "memcheck.log").write_text(
            "==1== Process terminating with default action of signal 11 (SIGSEGV)\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=139, stdout="", stderr=""),
        )
        assert tool._run_taint(tmp_path / "driver", tmp_path) is None
        said = capsys.readouterr().err
        assert "did not run to completion" in said
        assert "Valgrind stopping" not in said


#: A driver with no library in it, for the instrument alone.  Its two classes
#: read 32 bytes four times, each read after 128 KiB of other traffic has
#: emptied the simulated first-level cache, so every read misses once for
#: each 64-byte line the 32 bytes touch.  Built plain, class 'A' reads
#: ``good`` and every other class reads ``bad``, forty bytes further up the
#: same frame: the shape ``argon2id-verify`` had.  Built with ``ONE_BUFFER``
#: both classes read ``good`` and the rejecting ones find one byte of it
#: changed: the shape it has now.  ``lead`` and ``trail`` keep the two
#: buffers 256 bytes from anything else the frame holds, so nothing but the
#: reads touches their lines.  A third argument prints where ``good`` is.
_ADDRESS_CONTROL = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint8_t arena[1 << 17];
static volatile unsigned sink;

__attribute__((noinline)) static void churn(void) {
    for (size_t i = 0; i < sizeof arena; i += 64)
        arena[i] = (uint8_t)(arena[i] + 1u);
}

__attribute__((noinline)) static unsigned read32(const volatile uint8_t *p) {
    unsigned a = 0;
    for (int i = 0; i < 32; i++)
        a += p[i];
    return a;
}

int main(int argc, char **argv) {
    struct {
        uint8_t lead[256];
        uint8_t good[32];
        uint8_t gap[8];
        uint8_t bad[32];
        uint8_t trail[256];
    } frame;
    unsigned fill = (argc > 1) ? (unsigned)(unsigned char)argv[1][0] : 0x41u;
    unsigned differs = fill ^ 0x41u;
    unsigned flip = (differs | (0u - differs)) >> 31;

    memset(&frame, 0x5a, sizeof frame);
    if (argc > 2) {
        printf("%lu\n", (unsigned long)((uintptr_t)frame.good % 64u));
        return 0;
    }
#ifdef ONE_BUFFER
    frame.good[0] = (uint8_t)(frame.good[0] ^ flip);
    const uint8_t *tag = frame.good;
#else
    frame.bad[0] = (uint8_t)(frame.bad[0] ^ 1u);
    uintptr_t sel = (uintptr_t)0 - (uintptr_t)flip;
    const uint8_t *tag =
        (const uint8_t *)(((uintptr_t)frame.good & ~sel) | ((uintptr_t)frame.bad & sel));
#endif
    for (int i = 0; i < 4; i++) {
        churn();
        sink = sink ^ read32(tag);
    }
    return 0;
}
"""


class TestTheVerdictDoesNotDependOnWhereTheStackStarts:
    """The miss counts are taken at four starts of the stack, not at the one
    the runner's environment happens to give.

    ``argon2id-verify`` passed on ``f2275a3`` and failed on ``3a7bd9a``
    (dudect.yml ``Scalar AES-GCM instruction-count invariance``, job
    145941029524): D1 misses 2,601 for the accepting class and 2,605 for the
    other seven, instructions and data references equal, reproduced in
    reverse order.  Neither the library nor the driver had changed.  The
    driver handed the accepting class one 32-byte stack array and the others
    its neighbour, and a process's stack starts below its environment
    strings: on one archive, 0, 16, 32 and 48 added bytes of environment gave
    PASS, FAIL by 24, FAIL by 24, PASS.  The gate had been measuring one of
    those four and reporting it as the property.

    Two things hold it now.  The gate measures all four and any breach is
    the verdict; and the four drivers that gave their classes different
    objects give them one.  The tests below hold the first, with a control
    that needs no library; the structural test holds the two shapes the
    second has had, and says that is all it knows.
    """

    @staticmethod
    def _stub_build(tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
        lib = tmp_path / "libama_cryptography_test.a"
        lib.write_bytes(b"")
        monkeypatch.setattr(tool.shutil, "which", lambda _name: "/usr/bin/stub")
        monkeypatch.setattr(
            tool.subprocess,
            "run",
            lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        monkeypatch.setattr(tool, "_library_is_optimized", lambda *a, **k: 1)
        return lib

    def test_the_offsets_are_the_places_a_frame_can_sit_in_a_cache_line(
        self, tool: ModuleType
    ) -> None:
        """RANGE.  Sixteen bytes is the stack's alignment, the line is 64."""
        lines = {int(flag.rsplit(",", 1)[1]) for flag in tool._CACHE_GEOMETRY}
        assert lines == {64}, lines
        assert tool._STACK_OFFSETS[0] == 0, "the first sweep is the one with nothing added"
        assert sorted(offset % 64 for offset in tool._STACK_OFFSETS) == [0, 16, 32, 48]
        assert len(set(tool._STACK_OFFSETS)) == len(tool._STACK_OFFSETS)

    def test_the_driver_is_started_that_many_bytes_lower(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """What ``_measure`` hands Valgrind carries the padding, at every
        offset: empty at 0, so only one entry's length ever moves."""
        seen: list[dict[str, str]] = []

        def _capture(argv: list[str], **kwargs: object) -> SimpleNamespace:
            env = kwargs["env"]
            assert isinstance(env, dict)
            seen.append(env)
            return _fake_proc(0)

        monkeypatch.setattr(tool.subprocess, "run", _capture)
        monkeypatch.setenv(tool._STACK_PAD_VARIABLE, "left over from the caller")
        for offset in tool._STACK_OFFSETS:
            monkeypatch.setattr(tool, "_STACK_OFFSET", offset)
            assert tool._measure(tmp_path / "driver", "A", tmp_path) is not None
        assert [len(env[tool._STACK_PAD_VARIABLE]) for env in seen] == list(tool._STACK_OFFSETS)
        assert len({len(env) for env in seen}) == 1, "the number of entries moved as well"

    def test_every_class_is_measured_at_every_offset(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        lib = self._stub_build(tool, monkeypatch, tmp_path)
        seen: list[tuple[int, str]] = []

        def _stub(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            seen.append((tool._STACK_OFFSET, key_class))
            return _m(11_628_800)

        monkeypatch.setattr(tool, "_measure", _stub)
        rc = tool.main(["--lib", str(lib), "--include", str(tmp_path), "--target", "aead-verify"])
        assert rc == 0
        for offset in tool._STACK_OFFSETS:
            assert {k for o, k in seen if o == offset} == set(tool.KEY_CLASSES), offset
        assert tool._STACK_OFFSET == 0, "the offset outlived the run that set it"

    @pytest.mark.parametrize("where", [16, 32, 48])
    def test_a_delta_at_one_offset_is_the_verdict(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        where: int,
    ) -> None:
        """The CI failure, as the gate must now see it wherever it lies: one
        class four misses apart at one start of the stack and equal at the
        others, with nothing else different."""
        lib = self._stub_build(tool, monkeypatch, tmp_path)

        def _stub(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            apart = tool._STACK_OFFSET == where and key_class == tool.KEY_CLASSES[0]
            return _m(1_405_805, d_refs=543_305, d1=2_601 if apart else 2_605, lld=1_973)

        monkeypatch.setattr(tool, "_measure", _stub)
        rc = tool.main(
            ["--lib", str(lib), "--include", str(tmp_path), "--target", "argon2id-verify"]
        )
        captured = capsys.readouterr()
        assert rc == 1, captured.out + captured.err
        assert "D1 misses by 4" in captured.err
        assert f"stack started {where} bytes lower" in captured.err
        before = ", ".join(f"+{o}" for o in tool._STACK_OFFSETS if o < where)
        assert f"at {before} the same classes measured equal" in captured.err
        assert tool._STACK_OFFSET == 0

    def test_a_sweep_that_could_not_be_taken_is_not_a_pass(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Three clean sweeps do not answer for a fourth that did not run."""
        lib = self._stub_build(tool, monkeypatch, tmp_path)
        last = tool._STACK_OFFSETS[-1]

        def _stub(driver: Path, key_class: str, workdir: Path) -> Optional[dict[str, int]]:
            return None if tool._STACK_OFFSET == last else _m(11_628_800)

        monkeypatch.setattr(tool, "_measure", _stub)
        rc = tool.main(["--lib", str(lib), "--include", str(tmp_path), "--target", "aead-verify"])
        captured = capsys.readouterr()
        assert rc == 2, captured.out + captured.err
        assert "PASSED" not in captured.out
        assert f"stack started {last} bytes lower" in captured.err
        assert tool._STACK_OFFSET == 0

    def test_a_pass_says_how_many_starts_it_is_a_pass_at(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        counts: dict[str, Optional[dict[str, int]]] = {k: _m(11_628_800) for k in tool.KEY_CLASSES}
        assert _run_main(tool, monkeypatch, tmp_path, counts, target="aead-verify") == 0
        out = capsys.readouterr().out
        assert f"at each of {len(tool._STACK_OFFSETS)} starts of the stack" in out
        for offset in tool._STACK_OFFSETS:
            assert re.search(rf"^  \+{offset}\s+0\s+0\s+0\s+0$", out, re.MULTILINE), out

    def test_no_count_driver_chooses_between_two_objects_by_class(self, tool: ModuleType) -> None:
        """RANGE.  The two shapes a class-chosen address has had here: a
        conditional between two named objects, and a pointer merged from two
        by mask (which has no branch and is two addresses all the same).
        A third shape would pass this; the sweep above is what would see it,
        at the alignments where it shows."""
        chosen = re.compile(r"\?\s*&?[A-Za-z_]\w*\s*:\s*&?[A-Za-z_]\w*\s*[;,)]")
        merged = re.compile(r"\(uintptr_t\)\s*&?[A-Za-z_]\w*\s*&")
        offenders = [
            name
            for name, source in tool._DRIVERS.items()
            if chosen.search(_strip_c_comments(source)) or merged.search(_strip_c_comments(source))
        ]
        assert not offenders, offenders
        assert chosen.search("const uint8_t *tag = (fill == 0x41u) ? tag_good : tag_bad;")
        assert chosen.search("const ama_agent_binding_t *b = (fill == 0x41u) ? &good : &bad;")
        assert chosen.search("memcpy(stage, (fill == 0x41u) ? ct : ct_bad, sizeof stage);")
        assert merged.search("((uintptr_t)tag_good & ~sel) | ((uintptr_t)tag_bad & sel));")

    @pytest.mark.requires_memcheck
    def test_the_sweep_sees_two_buffers_and_clears_one(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The control, under the real instrument.  A driver that reads one
        of two stack buffers by class is seen at one of the four starts at
        least, with its instruction and data-reference counts equal at all of
        them; the same driver reading one buffer is equal everywhere; and the
        four starts are four different places in a line."""
        import shutil
        import subprocess

        if shutil.which("valgrind") is None or shutil.which("cc") is None:
            pytest.skip("valgrind or a C compiler is not installed")
        source = tmp_path / "control.c"
        source.write_text(_ADDRESS_CONTROL, encoding="utf-8")
        built = {}
        for name, define in (("two", []), ("one", ["-DONE_BUFFER"])):
            built[name] = tmp_path / f"control-{name}"
            subprocess.run(["cc", "-O2", *define, "-o", str(built[name]), str(source)], check=True)

        def deltas(driver: Path) -> dict[int, dict[str, int]]:
            found = {}
            for offset in tool._STACK_OFFSETS:
                monkeypatch.setattr(tool, "_STACK_OFFSET", offset)
                accept = tool._measure(driver, tool.KEY_CLASSES[0], tmp_path)
                reject = tool._measure(driver, tool.KEY_CLASSES[1], tmp_path)
                assert accept is not None and reject is not None, offset
                found[offset] = {name: abs(accept[name] - reject[name]) for name in accept}
            return found

        two = deltas(built["two"])
        assert all(d["I refs"] == 0 and d["D refs"] == 0 for d in two.values()), two
        assert any(d["D1 misses"] for d in two.values()), two
        one = deltas(built["one"])
        assert all(not any(d.values()) for d in one.values()), one

        places = set()
        for offset in tool._STACK_OFFSETS:
            monkeypatch.setattr(tool, "_STACK_OFFSET", offset)
            proc = subprocess.run(
                ["valgrind", "-q", "--tool=none", str(built["two"]), "A", "where"],
                capture_output=True,
                text=True,
                check=True,
                env=tool._driver_env(),
            )
            places.add(int(proc.stdout.strip()))
        assert len(places) == len(tool._STACK_OFFSETS), places


# A stand-in for the two library calls the secp256k1-scalarmult count driver
# makes, compiled at -O0, where neither compiler turns arithmetic into a
# branch: what is left to count is the driver's own code.
_SCALAR_STUB = r"""
#include <stddef.h>
#include <stdint.h>
int ama_secp256k1_point_mul(const uint8_t k[32], const uint8_t x[32], const uint8_t y[32],
                            uint8_t ox[32], uint8_t oy[32]) {
    for (int i = 0; i < 32; i++) {
        ox[i] = (uint8_t)(k[i] ^ x[i]);
        oy[i] = (uint8_t)(k[i] ^ y[i]);
    }
    return 0;
}
void ama_consttime_copy(int condition, void *dst, const void *src, size_t len) {
    uint8_t *d = dst;
    const uint8_t *s = src;
    uint8_t mask = (uint8_t)(0u - ((unsigned)condition & 1u));
    for (size_t i = 0; i < len; i++)
        d[i] = (uint8_t)(d[i] ^ ((d[i] ^ s[i]) & mask));
}
"""

_DRIVER_COMPILERS = ("gcc", "clang")


class TestADriverDoesNotSelectItsOwnSecret:
    """The secp256k1-scalarmult driver chose between two scalars with a mask
    it wrote as arithmetic.  gcc compiled that without a branch and clang 18.1
    with one, in the driver's ``main``, so ``--cc clang`` failed a target
    whose library was clean: I refs by 1, D refs by 1, on either archive.  The
    driver now has ``ama_consttime_copy`` do the selecting."""

    def test_no_count_driver_selects_with_a_mask_of_its_own(self, tool: ModuleType) -> None:
        """RANGE: the shape that was compiled to a branch, ``(a & m) | (b &
        ~m)`` in a driver's own text.  It says nothing of a select written
        another way; the test below is the measurement."""
        masked = re.compile(r"&\s*(?:\(\s*\w+\s*\)\s*)?~")
        offenders = [
            name
            for name, source in tool._DRIVERS.items()
            if masked.search(_strip_c_comments(source))
        ]
        assert not offenders, offenders
        assert masked.search("k[i] = (uint8_t)((k_high[i] & mask) | (k_low[i] & (uint8_t)~mask));")
        assert masked.search("out = (a & m) | (b & ~m);")

    @pytest.mark.requires_memcheck
    def test_the_scalar_driver_counts_the_same_under_each_compiler(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """The driver's text, compiled by each of gcc and clang as the gate
        compiles it and linked to the stub above, retires the same
        instructions and makes the same data references for all eight
        classes.  Measured 2026-12-06 on x86-64: with the masked select
        restored this fails under clang 18.1 (245,901 against 245,900
        instructions) and passes under gcc 13.3, so it is a PIN where the
        compiler makes the branch and SMOKE where it does not."""
        import os
        import shutil
        import subprocess

        if shutil.which("valgrind") is None:
            pytest.skip("valgrind is not installed")
        present = [cc for cc in _DRIVER_COMPILERS if shutil.which(cc) is not None]
        if os.environ.get("AMA_CI_REQUIRE_MEMCHECK", "").lower() in ("true", "1", "yes"):
            assert present == list(_DRIVER_COMPILERS), present
        if not present:
            pytest.skip("neither gcc nor clang is installed")
        for cc in present:
            workdir = tmp_path / cc
            workdir.mkdir()
            (workdir / "stub.c").write_text(_SCALAR_STUB, encoding="utf-8")
            subprocess.run(
                [cc, "-O0", "-c", str(workdir / "stub.c"), "-o", str(workdir / "stub.o")],
                check=True,
            )
            stub = workdir / "libstub.a"
            subprocess.run(["ar", "rcs", str(stub), str(workdir / "stub.o")], check=True)
            driver, why = tool.build_driver(
                tool._DRIVERS["secp256k1-scalarmult"], stub, REPO_ROOT / "include", cc, workdir
            )
            assert driver is not None, why
            counts = {}
            for key_class in tool.KEY_CLASSES:
                measured = tool._measure(driver, key_class, workdir)
                assert measured is not None, (cc, key_class)
                counts[key_class] = (measured["I refs"], measured["D refs"])
            assert len(set(counts.values())) == 1, (cc, counts)

    def test_both_compilers_are_installed_where_the_test_must_run(self) -> None:
        """The test above asks for both compilers when AMA_CI_REQUIRE_MEMCHECK
        is set, and each of the two jobs that set it installs clang by name
        rather than counting on the runner image (INVARIANT-47)."""
        ci = yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        )
        dudect = yaml.safe_load(DUDECT_WORKFLOW.read_text(encoding="utf-8"))
        for steps in (
            ci["jobs"]["security-checks"]["steps"],
            dudect["jobs"]["secret-operand-check-arm64"]["steps"],
        ):
            installs = [
                str(s.get("run", ""))
                for s in steps
                if ".github/scripts/apt-install.sh" in str(s.get("run", ""))
            ]
            named = [
                line.split()
                for run in installs
                for line in run.splitlines()
                if "apt-install.sh" in line
            ]
            assert any("clang" in words and "valgrind" in words for words in named), installs


def test_the_address_control_runs_where_valgrind_is_provisioned() -> None:
    """The control above skips without valgrind, and the two jobs that install
    it and set AMA_CI_REQUIRE_MEMCHECK, one per architecture, both name this
    module, so its skip there is a failure (INVARIANT-47)."""
    ci = yaml.safe_load(
        (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    dudect = yaml.safe_load(DUDECT_WORKFLOW.read_text(encoding="utf-8"))
    for steps in (
        ci["jobs"]["security-checks"]["steps"],
        dudect["jobs"]["secret-operand-check-arm64"]["steps"],
    ):
        step = next(s for s in steps if "-m requires_memcheck" in str(s.get("run", "")))
        assert "tests/test_ghash_constant_time_gate.py" in step["run"], step["run"]
        assert str((step.get("env") or {}).get("AMA_CI_REQUIRE_MEMCHECK")) == "1"
