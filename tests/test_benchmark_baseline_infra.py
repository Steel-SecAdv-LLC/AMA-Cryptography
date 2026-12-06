#!/usr/bin/env python3
# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for benchmark baseline runner-class enforcement."""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

# One import style throughout: the module object.  This file also patches
# attributes on the module (monkeypatch through the "benchmarks.benchmark_runner"
# string target), and mixing `from ... import name` with `import ... as br`
# left half the references bound to stale objects the patches never touched —
# and tripped CodeQL's imported-both-ways check once benchmarks/ became a real
# package.
import benchmarks.benchmark_runner as br

REPO_ROOT = Path(__file__).resolve().parent.parent


def _baseline(runner_cpu_class: str = "aarch64", baseline_value: int = 1) -> dict[str, Any]:
    return {
        "metadata": {"runner_cpu_class": runner_cpu_class},
        "benchmarks": {
            "ama_sha3_256_hash": {
                "description": "SHA3-256",
                "baseline_value": baseline_value,
            }
        },
        "pqc_benchmarks": {},
    }


def test_normalize_runner_cpu_class_aliases() -> None:
    """Common architecture spellings collapse to the matrix baseline key."""
    assert br.normalize_runner_cpu_class("arm64") == "aarch64"
    assert br.normalize_runner_cpu_class("AMD64") == "x86_64"


def test_validate_baseline_contract_accepts_matching_arm_alias() -> None:
    """A GitHub arm64 runner may consume an aarch64 baseline."""
    br.validate_baseline_contract(
        _baseline("aarch64"),
        Path("benchmarks/arm-baseline.json"),
        expected_runner_cpu_class="arm64",
    )


def test_validate_baseline_contract_rejects_runner_mismatch() -> None:
    """x86 baselines must not be used on the AArch64 matrix entry."""
    with pytest.raises(ValueError, match="runner_cpu_class"):
        br.validate_baseline_contract(
            _baseline("x86_64"),
            Path("benchmarks/baseline.json"),
            expected_runner_cpu_class="aarch64",
        )


def test_validate_baseline_contract_rejects_zero_when_required() -> None:
    """Strict baseline publication mode refuses first-run zero placeholders."""
    with pytest.raises(ValueError, match="unpopulated zero baselines"):
        br.validate_baseline_contract(
            _baseline("aarch64", baseline_value=0),
            Path("benchmarks/arm-baseline.json"),
            expected_runner_cpu_class="aarch64",
            require_populated_baseline=True,
        )


def test_benchmark_operation_best_of_uses_fastest_round(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Latency-spiky composite benchmarks compare steady-state throughput."""

    measurements = iter([10.0, 42.0, 17.0])

    def fake_benchmark_operation(
        operation: Callable[[], object], iterations: int = 100, warmup: int = 5
    ) -> float:
        assert iterations == 20
        assert warmup == 2
        return next(measurements)

    monkeypatch.setattr(br, "benchmark_operation", fake_benchmark_operation)

    assert br.benchmark_operation_best_of(lambda: None, iterations=20, warmup=2, rounds=3) == 42.0


def test_the_two_composites_are_sampled_identically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``full_package_create`` and ``full_package_verify`` are compared to each
    other and to their own floors, so they must be measured the same way.

    ``full_package_create`` used to call
    ``benchmark_operation_best_of(..., rounds=5)`` while ``_SAMPLING_REPEATS``
    ALSO registered it for ``_COMPOSITE_SAMPLED_ROUNDS`` (5).  The two compound:
    ``_measure_benchmark`` calls the function 5 times and keeps the max, and
    each call ran ``benchmark_operation`` 5 more times — 25 whole measurements
    and 75 windows, against 5 and 15 for its sibling with the same registry
    entry.  The published provenance said "x5".

    Measured: 17.7 s -> 5.5 s for the row, and 1,446.8 -> 1,371.7 ops/sec
    (-5.2%) against a floor of 1,983 with a 45% tolerance (1,091 minimum).
    """
    calls: list[tuple[int, int]] = []

    def fake_operation(
        operation: Callable[[], object], iterations: int = 100, warmup: int = 5
    ) -> float:
        calls.append((iterations, warmup))
        return 123.0

    monkeypatch.setattr(br, "benchmark_operation", fake_operation)

    assert br.run_full_package_create_benchmark() == 123.0
    assert br.run_full_package_verify_benchmark() == 123.0
    assert calls == [(20, 2), (20, 2)], calls


def test_no_registered_benchmark_double_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    """A row in ``_SAMPLING_REPEATS`` must not also take its own best-of.

    Read statically, because the compounding is invisible at run time: each
    mechanism is correct on its own and the product is what is wrong.
    """
    import ast
    import inspect

    source = inspect.getsource(br)
    tree = ast.parse(source)
    offenders: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef):
            continue
        name = node.name
        if not (name.startswith("run_") and name.endswith("_benchmark")):
            continue
        registry_key = name[len("run_") : -len("_benchmark")]
        if registry_key not in br._SAMPLING_REPEATS:
            continue
        for inner in ast.walk(node):
            if (
                isinstance(inner, ast.Call)
                and isinstance(inner.func, ast.Name)
                and inner.func.id == "benchmark_operation_best_of"
            ):
                offenders.append(f"{name} (registry key {registry_key!r})")
    assert offenders == [], (
        "these benchmarks are sampled by _SAMPLING_REPEATS AND take their own "
        f"best-of, so the two multiply: {offenders}"
    )


class TestSampleWindow:
    """Every benchmark must be measured over a window long enough to mean something.

    The per-benchmark ``iterations`` defaults span 20-100 across primitives whose
    costs differ by three orders of magnitude, so they bought very different
    amounts of signal — 20 ML-DSA-65 signatures is roughly 6 ms, and the whole
    19-benchmark suite finished in about 0.4 s on the CI runner. Measured
    directly on an unchanged binary, ``dilithium_sign`` reported 917, 1845 and
    3086 ops/sec on three consecutive runs: a 3.4x spread against a 10%
    regression threshold. These pin the batch sizing that fixes it.
    """

    @staticmethod
    def _virtual_clock(monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
        """A perf_counter that only advances when the operation says it did.

        Real timing would make these tests flaky for exactly the reason the
        suite is being fixed.

        Patched through the string target rather than ``br.time`` so that
        ``mypy --strict`` does not read it as importing a name the runner
        never re-exported (``no_implicit_reexport``). monkeypatch restores it
        when the test ends.
        """
        clock = {"t": 0.0}
        monkeypatch.setattr("benchmarks.benchmark_runner.time.perf_counter", lambda: clock["t"])
        return clock

    def test_batch_grows_until_the_window_is_reached(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A too-small starting batch is grown, not accepted."""
        clock = self._virtual_clock(monkeypatch)
        sizes: list[int] = []
        real_batch = br._timed_batch

        def spy(op: Callable[[], object], n: int) -> tuple[float, float]:
            sizes.append(n)
            return real_batch(op, n)

        monkeypatch.setattr(br, "_timed_batch", spy)

        def op() -> None:
            clock["t"] += 0.001  # 1 ms per op -> 150 needed for a 0.15 s window

        rate = br.benchmark_operation(op, iterations=5, warmup=0, rounds=2)
        assert rate == pytest.approx(1000.0, rel=0.05)
        assert sizes[0] == 5, "should start from the caller's floor"
        assert (
            sizes[-1] >= br._MIN_SAMPLE_SECONDS / 0.001
        ), f"settled batch {sizes[-1]} spans less than _MIN_SAMPLE_SECONDS at 1 ms/op"

    def test_batch_growth_is_capped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """An operation too cheap to fill the window cannot run unbounded."""
        clock = self._virtual_clock(monkeypatch)
        sizes: list[int] = []
        real_batch = br._timed_batch

        def spy(op: Callable[[], object], n: int) -> tuple[float, float]:
            sizes.append(n)
            return real_batch(op, n)

        monkeypatch.setattr(br, "_timed_batch", spy)

        def op() -> None:
            clock["t"] += 1e-9  # would need 150M iterations to fill the window

        br.benchmark_operation(op, iterations=1, warmup=0, rounds=1)
        assert max(sizes) <= br._MAX_ITERATIONS

    def test_an_unlucky_slow_batch_does_not_lock_in_a_short_window(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The case that broke the first version of this sizing.

        A batch that is slow because it was unlucky satisfies an
        elapsed-time target with very few iterations. Sizing on elapsed time
        alone therefore accepted a 5-iteration batch and reused it for every
        remaining round. Keying the target off the fastest rate seen recovers,
        because interference can only make an operation look slower.
        """
        clock = self._virtual_clock(monkeypatch)
        sizes: list[int] = []
        real_batch = br._timed_batch

        def spy(op: Callable[[], object], n: int) -> tuple[float, float]:
            sizes.append(n)
            return real_batch(op, n)

        monkeypatch.setattr(br, "_timed_batch", spy)
        calls = {"n": 0}

        def op() -> None:
            calls["n"] += 1
            # The first batch of 5 stalls at 100 ms/op; everything after is 1 ms.
            clock["t"] += 0.1 if calls["n"] <= 5 else 0.001

        rate = br.benchmark_operation(op, iterations=5, warmup=0, rounds=2)
        assert (
            sizes[-1] >= br._MIN_SAMPLE_SECONDS / 0.001
        ), f"settled batch {sizes[-1]} was locked in by the stalled first batch"
        assert rate == pytest.approx(
            1000.0, rel=0.05
        ), "the stalled batch's rate was reported instead of the recovered one"

    def test_reported_rate_is_the_fastest_full_window_round(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Throughput noise is one-sided, so the fastest round is the estimate.

        Fails if the mean is reported: the mean of these rounds is well below
        the fastest.
        """
        self._virtual_clock(monkeypatch)
        rates = iter([500.0, 2000.0, 800.0])
        # Every batch is already full-window, so sizing never intervenes.
        monkeypatch.setattr(br, "_required_batch", lambda rate: 1)
        monkeypatch.setattr(br, "_timed_batch", lambda op, n: (next(rates), 0.2))

        assert br.benchmark_operation(lambda: None, iterations=10, warmup=0, rounds=3) == 2000.0

    def test_a_slow_batch_cannot_shrink_the_target(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Sizing keys off the fastest rate seen, not the most recent one.

        With the target derived from the latest batch, one slow reading while
        the batch is still small drops the requirement to almost nothing and
        the batch never grows to span the window at the true rate. Because
        interference is one-sided, the fastest rate seen is the better
        estimate of what the batch must be to fill the window.

        The scripted ``(ops, elapsed)`` pairs satisfy ``ops = n / elapsed``,
        the identity the real ``_timed_batch`` guarantees; an earlier version
        of this test scripted ``elapsed = 0.0`` beside finite rates, a state
        the code under test cannot produce.
        """
        self._virtual_clock(monkeypatch)
        # Fast, then a stall while the batch is still small, then fast again.
        # The stalled batch is slow but still under the window (8 iterations
        # at 100 ops/sec is 0.08 s), so nothing may be credited off it.
        rates = iter([1_000.0, 100.0] + [1_000.0] * 40)
        sizes: list[int] = []

        def scripted(op: Callable[[], object], n: int) -> tuple[float, float]:
            sizes.append(n)
            rate = next(rates)
            return rate, n / rate

        monkeypatch.setattr(br, "_timed_batch", scripted)

        rate = br.benchmark_operation(lambda: None, iterations=1, warmup=0, rounds=1)
        needed = br._required_batch(1_000.0)
        assert sizes[-1] >= needed, (
            f"settled at batch {sizes[-1]}, below the {needed} needed at the "
            f"fastest observed rate — a slow batch shrank the target"
        )
        assert rate == pytest.approx(1_000.0), f"reported the stalled rate ({rate})"

    def test_undersized_batches_cannot_inflate_the_result(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Baselines are floors, so a lucky short batch must not be reported.

        The first batch reports an implausibly high rate off a window far
        shorter than the sampling rule requires. It may inform sizing; it
        must not be the number that ships.

        The scripted pairs satisfy ``ops = n / elapsed``: the lucky batch is
        10 iterations over 1 ms. An earlier version scripted the high rate
        beside a 0.2 s window — a pair the real ``_timed_batch`` cannot
        return, and one that would make the "undersized" batch a genuine
        full-window measurement.
        """
        self._virtual_clock(monkeypatch)
        batches = iter([(9_999.0, 10 / 9_999.0), (1_000.0, 0.2), (1_000.0, 0.2)])
        monkeypatch.setattr(br, "_timed_batch", lambda op, n: next(batches))

        rate = br.benchmark_operation(lambda: None, iterations=10, warmup=0, rounds=1)
        assert rate == 1_000.0, f"an undersized batch's {rate} ops/sec reached the report"

    def test_a_faster_observation_does_not_revoke_batches_already_measured(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The AArch64 CI failure, reduced (job 97221692527 at 7432e0d).

        On a shared runner the fastest observed rate creeps upward as
        interference subsides.  Qualifying batches against a target predicted
        from that fastest rate re-derived the requirement after every new
        maximum and discarded every batch already credited, so the attempt
        budget drained on re-validation and the run hard-failed with
        ``completed 1 of 3`` — on a host that was producing genuine
        full-window batches the whole time.  A batch that spanned the window
        when it ran is a valid measurement whatever runs after it.

        The script models the creep: after sizing settles, batches alternate
        two-window-spanning-credits-then-a-new-maximum, so a streak-based
        rule can never see three credits in a row, while a batch-owned rule
        accumulates them.  Verified to raise ``completed \\d of 3`` under the
        prediction-based rule this replaces.
        """
        state = {"attempt": 0, "peak": 1_000.0}

        def creeping(op: Callable[[], object], n: int) -> tuple[float, float]:
            state["attempt"] += 1
            if state["attempt"] <= 2:
                # Sizing phase: honest short batches at the initial rate.
                return state["peak"], n / state["peak"]
            if state["attempt"] % 3 == 0:
                # Every third batch, interference subsides a little more and
                # the batch beats the previous maximum — its own window comes
                # up short of _MIN_SAMPLE_SECONDS as a consequence.
                state["peak"] *= 1.01
                return state["peak"], n / state["peak"]
            # The common case: slightly slower than the peak, so the sized
            # batch spans MORE than the window.  These are the measurements
            # the old rule kept revoking.
            rate = state["peak"] * 0.99
            return rate, n / rate

        monkeypatch.setattr(br, "_timed_batch", creeping)

        rate = br.benchmark_operation(lambda: None, iterations=10, warmup=0, rounds=3)
        assert rate == pytest.approx(state["peak"] * 0.99, rel=0.02), (
            f"reported {rate}, not a credited full-window rate near the "
            f"fastest observed {state['peak']}"
        )


class TestAnUnderSampledRunIsNotReported:
    """The fallbacks below the sampling loop published numbers the loop refused.

    ``benchmark_operation`` ends with the loop having either satisfied the
    sampling rule (``completed >= rounds`` full-window batches) or not.  It used
    to report a rate in both cases:

      * ``if best > 0.0: return best`` returned the fastest FULL-WINDOW batch
        even when fewer than ``rounds`` of them completed — a run sampled less
        than the rule the docstring states.
      * ``if observed > 0.0 ...: return observed`` returned the fastest
        UNDER-TARGET batch, which is precisely what the docstring forbids:
        "Only full-window batches are eligible to be reported. An undersized
        batch can report a lucky-high rate off a very short window, and since
        the baselines this feeds are *floors*, an inflated number makes the
        gate weaker."

    ``TestSampleWindow.test_undersized_batches_cannot_inflate_the_result``
    pins the loop's own behaviour, and passed throughout: it scripts a run that
    DOES reach ``rounds``, so the fallback is never taken.  These two cases are
    the ones that reach it.
    """

    def test_a_never_full_window_run_raises_instead_of_reporting_a_short_batch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No batch ever spans the window, so only short-window rates exist.

        The one physical scenario a working clock permits here is a machine
        that keeps looking faster: each batch is sized for the fastest rate
        seen, and each batch then beats that rate by enough that its own
        window falls short again.  The scripted pairs model exactly that —
        every batch runs 20% faster than the previous maximum, so ``elapsed``
        lands near ``window / 1.2`` every time — and satisfy the
        ``ops = n / elapsed`` identity the real ``_timed_batch`` guarantees.
        """
        state = {"rate": 10_000.0}

        def accelerating(op: Callable[[], object], n: int) -> tuple[float, float]:
            state["rate"] *= 1.2
            return state["rate"], n / state["rate"]

        monkeypatch.setattr(br, "_timed_batch", accelerating)

        with pytest.raises(RuntimeError, match="full-window batches"):
            br.benchmark_operation(lambda: None, iterations=10, warmup=0, rounds=3)

    def test_a_partly_sampled_run_raises_instead_of_reporting_fewer_rounds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Full-window batches happen, but fewer than ``rounds`` of them.

        One batch is credited, and every remaining attempt times faster than
        the window (the machine is still ramping — each batch beats the
        previous maximum, so its own window falls short), so the attempt
        budget exhausts holding ``completed == 1`` and a non-zero ``best``.
        That is the input on which ``return best`` once reported a one-round
        measurement as if it were a three-round one.
        """
        state = {"rate": 0.0}

        def one_credit_then_ramp(op: Callable[[], object], n: int) -> tuple[float, float]:
            if state["rate"] == 0.0:
                # The first batch spans the window: 10 iterations at 50/sec.
                state["rate"] = 1_000.0
                return 50.0, 0.2
            state["rate"] *= 1.2
            return state["rate"], n / state["rate"]

        monkeypatch.setattr(br, "_timed_batch", one_credit_then_ramp)

        with pytest.raises(RuntimeError, match=r"completed 1 of 3 full-window"):
            br.benchmark_operation(lambda: None, iterations=10, warmup=0, rounds=3)

    def test_a_fully_sampled_run_still_returns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The control: a run that satisfies the rule must not start raising."""
        monkeypatch.setattr(br, "_required_batch", lambda rate: 1)
        monkeypatch.setattr(br, "_timed_batch", lambda op, n: (1_000.0, 0.2))

        assert br.benchmark_operation(lambda: None, iterations=10, warmup=0, rounds=3) == 1_000.0


class TestAnUnmeasurableBatchCannotBecomeAnInfiniteRate:
    """`elapsed == 0` used to be reported as an infinite throughput.

    ``_timed_batch`` yields ``float("inf")`` when the clock reads exactly zero
    for a batch, and ``benchmark_operation`` returned that straight out. It is
    a fail-open twice over: ``inf`` serialises as ``Infinity``, which is not
    JSON (RFC 8259) and which a strict reader rejects, and an infinite rate
    clears every regression FLOOR it is compared against — so the one value
    that means "not measured" would have passed the gate that exists to catch
    a slowdown.

    A batch too short to time is a sizing problem, and is now treated as one.
    """

    @staticmethod
    def _virtual_clock(monkeypatch: pytest.MonkeyPatch) -> dict[str, float]:
        clock = {"t": 0.0}
        monkeypatch.setattr("benchmarks.benchmark_runner.time.perf_counter", lambda: clock["t"])
        return clock

    def test_an_unmeasurable_batch_grows_instead_of_returning_infinity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """It must try to measure, not give up with a number it cannot stand behind."""
        self._virtual_clock(monkeypatch)
        sizes: list[int] = []
        real_batch = br._timed_batch

        def spy(op: Callable[[], object], n: int) -> tuple[float, float]:
            sizes.append(n)
            return real_batch(op, n)

        monkeypatch.setattr(br, "_timed_batch", spy)

        def op() -> None:
            """Never advances the clock: every batch reads as zero elapsed."""

        with pytest.raises(RuntimeError, match="zero elapsed time"):
            br.benchmark_operation(op, iterations=1, warmup=0, rounds=1)
        assert len(sizes) > 1, "the batch was never grown; it gave up on the first read"
        assert max(sizes) > sizes[0], "the batch did not grow"

    def test_it_recovers_when_the_batch_becomes_measurable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Growing is the point; raising is only the terminal case.

        A batch that is briefly too short to time must end up measured, not
        abandoned — otherwise this fix would trade a fail-open for a
        fail-noisy on a fast primitive.
        """
        clock = self._virtual_clock(monkeypatch)
        calls = {"n": 0}

        def op() -> None:
            calls["n"] += 1
            # The first 8 operations are free; everything after costs 1 ms.
            if calls["n"] > 8:
                clock["t"] += 0.001

        rate = br.benchmark_operation(op, iterations=8, warmup=0, rounds=1)
        assert rate == pytest.approx(1000.0, rel=0.05)
        assert rate != float("inf")

    def test_the_json_record_refuses_a_non_finite_value(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The writer is the second line, and it fails closed.

        Even if some future path produced a non-finite rate, the record must
        not be written: ``Infinity`` in a results file is unparseable by a
        strict reader (RFC 8259) and clears every floor it is compared
        against.

        This drives ``benchmark_runner.main()``.  It used to be::

            with pytest.raises(ValueError):
                with open(out, "w") as handle:
                    json.dump({"ops_per_sec": float("inf")}, handle, allow_nan=False)

        which touches no repository code at all: it asserts that CPython's
        ``json.dump`` raises on ``inf`` when the caller passes
        ``allow_nan=False``.  No change to this repository could make it fail,
        and it was counted as one of the tests pinning the control.
        """
        out = tmp_path / "results.json"
        # Built from the runner's OWN report generator so the fixture cannot
        # drift from the schema main() consumes, then poisoned in one field.
        poisoned = br.generate_report([])
        poisoned["benchmarks"] = {"widget": {"ops_per_sec": float("inf")}}
        monkeypatch.setattr(br, "run_all_benchmarks", lambda *a, **k: {})
        monkeypatch.setattr(br, "generate_report", lambda *a, **k: poisoned)
        monkeypatch.setattr(sys, "argv", ["benchmark_runner.py", "--output", str(out)])

        with pytest.raises(ValueError):
            br.main()

        assert not out.exists(), (
            "a truncated record was left on disk. json.dump() encodes into the "
            "open file and raises part way through; a downstream step that "
            "checks whether the artefact exists would call that a run. "
            "Serialise with json.dumps() before opening the file."
        )

    def test_the_same_path_writes_a_finite_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Non-vacuity for the test above: ``main()`` must otherwise write."""
        out = tmp_path / "results.json"
        clean = br.generate_report([])
        clean["benchmarks"] = {"widget": {"ops_per_sec": 1234.5}}
        monkeypatch.setattr(br, "run_all_benchmarks", lambda *a, **k: {})
        monkeypatch.setattr(br, "generate_report", lambda *a, **k: clean)
        monkeypatch.setattr(sys, "argv", ["benchmark_runner.py", "--output", str(out)])

        br.main()

        assert json.loads(out.read_text(encoding="utf-8")) == clean

    def test_the_runner_writes_with_allow_nan_disabled(self) -> None:
        """Stated at the call site, because the default is the unsafe one."""
        source = (REPO_ROOT / "benchmarks" / "benchmark_runner.py").read_text(encoding="utf-8")
        assert "allow_nan=False" in source
        assert "json.dump(report, f, indent=2)" not in source


class TestPerPrimitiveSampling:
    """The high-variance primitives get more measurements, and the map stays real.

    Fourteen of the nineteen benchmarks agree within 3% across whole runs on a
    quiet host.  Five do not, and they share a shape: each is either
    rejection-sampled (the ML-DSA family — the rejection count is a constant
    per (key, message) pair, so one run samples a pair's luck) or a composite
    containing one.  The 256-input pool removed the message half of that
    variance; the key half is redrawn per run, so the remedy is more
    independent measurements.

    These pin the mechanism rather than a measured number, so they are
    meaningful on any host.
    """

    def test_every_repeated_name_is_a_registered_benchmark(self) -> None:
        """A rename must not silently drop a primitive back to one measurement."""
        registered: set[str] = set()
        for path in (Path("benchmarks/baseline.json"), Path("benchmarks/arm-baseline.json")):
            baseline = br.load_baseline(path)
            registered |= set(baseline.get("benchmarks", {}))
            registered |= set(baseline.get("pqc_benchmarks", {}))
        unknown = set(br._SAMPLING_REPEATS) - registered
        assert not unknown, (
            f"_SAMPLING_REPEATS names primitives the baseline does not define: "
            f"{sorted(unknown)} — a rename left the extra sampling pointing at "
            f"nothing, and the primitive it was meant to cover is back to a "
            f"single measurement"
        )

    def test_repeat_counts_are_greater_than_one(self) -> None:
        """An entry of 1 is a no-op that reads like coverage."""
        for name, repeats in br._SAMPLING_REPEATS.items():
            assert repeats > 1, f"{name}: a repeat count of {repeats} measures nothing extra"

    def test_a_repeated_benchmark_is_actually_invoked_repeatedly(self) -> None:
        calls = {"n": 0}

        def fake() -> float:
            calls["n"] += 1
            return float(calls["n"])

        name = next(iter(br._SAMPLING_REPEATS))
        result = br._measure_benchmark(name, fake)
        assert calls["n"] == br._SAMPLING_REPEATS[name]
        # Fastest wins, matching benchmark_operation's estimator.
        assert result == float(br._SAMPLING_REPEATS[name])

    def test_an_unlisted_benchmark_is_invoked_once(self) -> None:
        calls = {"n": 0}

        def fake() -> float:
            calls["n"] += 1
            return 1.0

        assert br._measure_benchmark("not-a-registered-name", fake) == 1.0
        assert calls["n"] == 1

    def test_none_short_circuits_without_further_calls(self) -> None:
        """An absent primitive must not be probed once per repeat."""
        calls = {"n": 0}

        def absent() -> None:
            calls["n"] += 1
            return None

        name = next(iter(br._SAMPLING_REPEATS))
        assert br._measure_benchmark(name, absent) is None
        assert calls["n"] == 1

    def test_the_rejection_sampled_primitives_are_covered(self) -> None:
        """The ML-DSA family is a reason this exists; it must stay covered.

        Named individually rather than derived, because the point is that a
        future addition to the suite gets a deliberate decision rather than the
        default.
        """
        for name in ("dilithium_keygen", "dilithium_sign"):
            assert name in br._SAMPLING_REPEATS, (
                f"{name} is rejection-sampled and needs more than one whole-run "
                f"measurement to produce a stable floor"
            )


class TestValidityWindowCannotBeExtendedWithoutRemeasuring:
    """The escape hatch in the freshness test, closed.

    ``tests/test_benchmark_baseline_freshness.py`` fails once the package
    version passes a baseline's ``applies_through_release`` — but bumping that
    field is itself a way to satisfy it, and nothing required the floors to be
    re-measured first. The cheapest way to make the freshness test green was to
    declare the stale floors valid for longer.

    ``arm-baseline.json`` shows the shape: ``baseline_source_release: 3.1.0``
    against ``applies_through_release: 4.0.0``, floors measured nine minor
    releases before the window they are declared valid for, with the file's own
    notes recording that the 2026-07-29 recalibration skipped AArch64. The
    freshness gate passed throughout.

    The rule is about the diff, not the current state, so it constrains the
    next extension rather than retroactively failing the files as they stand.
    """

    @staticmethod
    def _install_refs(
        monkeypatch: pytest.MonkeyPatch,
        before: dict[str, Any],
        after: dict[str, Any],
    ) -> Any:
        """Stub ``_run_git`` so the guard reads synthetic before/after files."""

        import benchmarks.check_baseline_justification as guard

        def fake_run_git(*args: str) -> str:
            if args[0] == "rev-parse":
                return "0" * 40 + "\n"  # both synthetic refs resolve
            ref, _, path = args[1].partition(":")
            if path != guard.ARM_BASELINE_PATH:
                raise subprocess.CalledProcessError(1, "git")
            return json.dumps(before if ref == "BASE" else after)

        monkeypatch.setattr(guard, "_run_git", fake_run_git)
        return guard

    @staticmethod
    def _baseline(through: str, source: str, value: int) -> dict[str, Any]:
        return {
            "metadata": {
                "applies_through_release": through,
                "baseline_source_release": source,
            },
            "benchmarks": {"ama_sha3_256_hash": {"baseline_value": value}},
            "pqc_benchmarks": {},
        }

    def test_extending_the_window_alone_is_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        guard = self._install_refs(
            monkeypatch,
            self._baseline("4.0.0", "3.1.0", 100),
            self._baseline("5.0.0", "3.1.0", 100),
        )
        failures = guard._check_validity_window("BASE", "HEAD")
        assert len(failures) == 1, failures
        assert "no floor was re-measured" in failures[0]

    @pytest.mark.parametrize(
        "after,why",
        [
            (("5.0.0", "3.1.0", 150), "a floor was re-measured"),
            (("5.0.0", "5.0.0", 100), "baseline_source_release advanced"),
            (("4.0.0", "3.1.0", 100), "the window did not move"),
            (("3.5.0", "3.1.0", 100), "the window was narrowed"),
        ],
    )
    def test_legitimate_edits_are_allowed(
        self, monkeypatch: pytest.MonkeyPatch, after: tuple[str, str, int], why: str
    ) -> None:
        guard = self._install_refs(
            monkeypatch,
            self._baseline("4.0.0", "3.1.0", 100),
            self._baseline(*after),
        )
        assert guard._check_validity_window("BASE", "HEAD") == [], why

    def test_drift_failure_names_the_calibration_commit_not_a_false_no_remeasure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The drift branch fires even when floors WERE re-measured — by design:
        a re-measurement that leaves ``calibration_evidence`` naming the old
        commit has not answered the drift question.  But the message used to
        assert "with no floor re-measured" on every firing, false in exactly
        that case — a maintainer who had just re-measured everything and
        advanced ``baseline_source_release`` was told they had measured
        nothing.  The message must state what the check established: the
        evidence still names the old commit, and floored code changed since
        it.
        """

        import benchmarks.check_baseline_justification as guard

        def calibrated(through: str, source: str, value: int) -> dict[str, Any]:
            data = self._baseline(through, source, value)
            data["metadata"]["calibration_evidence"] = {"runs": {"p1": "300 (abc1234, release)"}}
            return data

        before = calibrated("4.0.0", "3.1.0", 100)
        # Floors re-measured AND source advanced — yet calibration_evidence
        # still names abc1234, and a floored file changed since it.
        after = calibrated("5.0.0", "5.0.0", 150)

        def fake_run_git(*args: str) -> str:
            if args[0] == "rev-parse":
                return "0" * 40 + "\n"
            if args[0] == "cat-file":
                return ""
            if args[0] == "diff":
                return "src/c/ama_sha3.c\n"
            ref, _, path = args[1].partition(":")
            if path != guard.ARM_BASELINE_PATH:
                raise subprocess.CalledProcessError(1, "git")
            return json.dumps(before if ref == "BASE" else after)

        monkeypatch.setattr(guard, "_run_git", fake_run_git)
        failures = guard._check_validity_window("BASE", "HEAD")
        assert len(failures) == 1, failures
        message = failures[0]
        assert "calibration_evidence still names commit 'abc1234'" in message
        assert "src/c/ama_sha3.c" in message
        assert "no floor re-measured" not in message
        assert "no floor was re-measured" not in message

        # And the acknowledgement route still clears it: with the drift
        # acknowledged and the floors genuinely re-measured, the extension
        # stands.
        after["metadata"]["floor_drift_acknowledged"] = [
            {"path": "src/c/ama_sha3.c", "reason": "re-measured in this pass"}
        ]
        assert guard._check_validity_window("BASE", "HEAD") == []

    @pytest.mark.requires_git_history
    def test_the_current_tree_satisfies_the_rule(self) -> None:
        """This branch must not itself be extending a window silently."""

        import benchmarks.check_baseline_justification as guard

        try:
            assert guard._check_validity_window("origin/main", "HEAD") == []
        except subprocess.CalledProcessError:  # pragma: no cover - shallow clone
            pytest.skip("origin/main is not available in this checkout")

    @pytest.mark.requires_git_history
    def test_the_working_tree_satisfies_it_too(self) -> None:
        """The same rule, one commit earlier.

        The test above compares ``origin/main`` to ``HEAD``, so it can only see
        drift that has already been committed — which is a push too late.  A
        branch that edits a floored file and pushes before acknowledging it gets
        the answer from CI, on a red check, after the fact; that happened on this
        branch, twice, for ``src/c/ama_dilithium.c`` and then for
        ``ama_cryptography/secure_memory.py`` and ``src/c/PROVENANCE.md``.

        ``git diff <commit> -- <paths>`` with no second ref includes the working
        tree, so this one fails while the edit is still local.  In CI the working
        tree is clean and the two tests are the same assertion.
        """

        import benchmarks.check_baseline_justification as guard

        repo_root = Path(__file__).resolve().parent.parent
        for path in guard.ALL_BASELINE_PATHS:
            # The metadata comes from the file on disk, not from HEAD: this is a
            # working-tree check, and the acknowledgement is written in the same
            # edit that causes the drift.
            baseline = repo_root / path
            if not baseline.is_file():  # pragma: no cover - baseline absent
                pytest.skip(f"{path} is not present in the working tree")
            metadata = json.loads(baseline.read_text(encoding="utf-8")).get("metadata", {})
            assert metadata, f"{path} carries no metadata block"
            commit = guard._calibration_commit(metadata)
            assert commit is not None, f"{path} records no calibration commit"
            try:
                changed = guard._run_git(
                    "diff", "--name-only", commit, "--", *guard._FLOORED_CODE_PATHS
                )
            except subprocess.CalledProcessError:  # pragma: no cover - shallow clone
                pytest.skip(f"calibration commit {commit} is not in this checkout")
            unacknowledged = sorted(
                name
                for name in (line.strip() for line in changed.splitlines())
                if name and not guard._drift_is_acknowledged(metadata, name)
            )
            assert not unacknowledged, (
                f"{path}: these floored files differ from the calibration commit "
                f"{commit} and are not in metadata.floor_drift_acknowledged:\n"
                + "".join(f"    {name}\n" for name in unacknowledged)
                + "  Add a {path, reason} entry for each — measured, not asserted — "
                "before committing. Leaving it to CI costs a red check and a cycle."
            )

    def test_a_missing_base_ref_raises_rather_than_passing(self) -> None:
        """Real git, no fake: a ref that is not in the checkout is an error.

        Before ``_require_commit`` the loaders swallowed the failed ``git
        show`` as "file absent at that ref", every comparison became ``{}``
        against ``{}``, and the window check returned no failures.  In a
        depth-1 checkout — every CI pytest lane until this pass — that made
        ``test_the_current_tree_satisfies_the_rule`` a pass that checked
        nothing, and its skip branch for the missing ref dead code.
        """

        import benchmarks.check_baseline_justification as guard

        with pytest.raises(subprocess.CalledProcessError):
            guard._check_validity_window("no-such-ref-for-this-test", "HEAD")

    def test_the_cli_rejects_an_empty_base_ref(self, capsys: pytest.CaptureFixture[str]) -> None:
        """``git show :path`` reads the index, so an empty ``--base-ref`` used
        to compare HEAD with itself and print OK — exit 0 on a guard that had
        compared nothing.  ``github.event.pull_request.base.sha`` is empty on
        any trigger that is not a pull request, which is exactly the run in
        which nobody is looking at the output."""
        import benchmarks.check_baseline_justification as guard

        assert guard.main(["--base-ref", "", "--head-ref", "HEAD"]) == 2
        err = capsys.readouterr().err
        assert "does not resolve to a commit" in err
        assert "OK:" not in capsys.readouterr().out


class TestReleaseParsing:
    """The release parser must be exact, and must not be quadratic.

    ``re.fullmatch(r"(\\d+)\\.(\\d+)\\.(\\d+)")`` — three unbounded quantifiers
    separated by literals — is the shape CodeQL reports as a polynomial ReDoS.
    Measured before the rewrite: 4.2x per doubling, 1,545 ms on a 16,000-character
    run. The parsed value comes from a JSON file in this repository rather than
    from a remote party, so the exposure was small; a version parser simply has
    no need of a regex, and "the input is trusted today" is a weaker guarantee
    than not being quadratic at all.
    """

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("4.0.0", (4, 0, 0)),
            (" 3.1.0 ", (3, 1, 0)),
            ("10.20.30", (10, 20, 30)),
            ("4.0", None),
            ("4.0.0.1", None),
            ("4..0", None),
            ("a.b.c", None),
            ("", None),
            ("-1.0.0", None),
            ("99999.0.0", None),  # beyond the component width bound
            ("٤.٠.٠", None),  # non-ASCII digits: isdigit() is true, int() would accept
            (None, None),
            (4.0, None),
        ],
    )
    def test_parses_exactly(self, value: object, expected: tuple[int, ...] | None) -> None:
        import benchmarks.check_baseline_justification as guard

        assert guard._release_tuple(value) == expected

    def test_is_linear_on_a_long_run_of_digits(self) -> None:
        """The input that cost 1.5 s before."""
        import time

        import benchmarks.check_baseline_justification as guard

        pathological = "0" * 200_000
        start = time.perf_counter()
        assert guard._release_tuple(pathological) is None
        elapsed = time.perf_counter() - start
        assert elapsed < 0.5, f"parsing 200k digits took {elapsed:.2f}s"

    def test_ordering_is_by_component_not_lexicographic(self) -> None:
        """The comparison the window rule depends on.

        Each parse is asserted non-None first: the return type is Optional, and
        comparing through it would make the ordering assertions unreachable on
        a parser regression rather than failing them.
        """
        import benchmarks.check_baseline_justification as guard

        for higher, lower in (("4.10.0", "4.9.0"), ("10.0.0", "9.9.9")):
            a = guard._release_tuple(higher)
            b = guard._release_tuple(lower)
            assert a is not None and b is not None, (higher, lower)
            assert a > b


class TestProvenanceRecordsTheMeasuredTree:
    """The tree state in the provenance block must describe the measured tree.

    ``_provenance`` used to sample ``git status --porcelain`` at the moment the
    markdown was rendered. A normal run writes ``benchmarks/benchmark-results.
    json`` — a tracked file — before rendering, so the working tree was always
    dirty by then and every report the tool had ever produced carried
    ``(working tree DIRTY)``, including reports produced from a pristine
    checkout.

    A field that always prints the same value carries no information; one that
    always prints the alarming value trains the reader to ignore it. The state
    is now captured once, before the first measurement.
    """

    def test_the_snapshot_is_used_in_preference_to_a_live_query(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(br, "_TREE_STATE", ("c0ffee" * 6 + "abcd", False, ()))

        def _fail(*args: str) -> str:
            raise AssertionError("_provenance queried git despite a captured snapshot")

        monkeypatch.setattr(br, "_git", _fail)
        rendered = dict(br._provenance())["Commit"]
        assert "DIRTY" not in rendered
        assert "c0ffee" in rendered

    def test_a_dirty_snapshot_is_reported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The flag must still fire when the tree really was modified."""
        monkeypatch.setattr(br, "_TREE_STATE", ("deadbeef", True, ()))
        assert "working tree DIRTY" in dict(br._provenance())["Commit"]

    def test_writing_the_report_files_does_not_make_the_snapshot_dirty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The regression itself, exercised through the ordering that caused it.

        ``capture_tree_state`` reads a clean tree; the run then modifies it;
        the rendered provenance must still describe what was measured.
        """
        observed: list[tuple[str, ...]] = []

        def _fake_git(*args: str, **_kwargs: Any) -> str:
            observed.append(args)
            # Clean on the first status query, dirty on every later one — the
            # shape a run has once it has written its own tracked output.
            if args[0] == "status":
                return "" if len(observed) <= 2 else " M benchmarks/benchmark-results.json"
            return "1234567890abcdef"

        monkeypatch.setattr(br, "_git", _fake_git)
        monkeypatch.setattr(br, "_TREE_STATE", None)

        captured = br.capture_tree_state()
        assert captured[1] is False, "precondition: the tree was clean when measuring began"

        monkeypatch.setattr(br, "_TREE_STATE", captured)
        assert "DIRTY" not in dict(br._provenance())["Commit"]

    def test_without_a_snapshot_it_still_produces_a_block(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Direct calls (tests, embeddings) must not crash on the fallback."""
        monkeypatch.setattr(br, "_TREE_STATE", None)
        block = dict(br._provenance())
        assert "Commit" in block and "Aggregation" in block

    def test_git_failures_degrade_rather_than_raise(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """An unavailable git is neither a modified tree nor a clean one.

        This asserted ``dirty is False`` — which pinned the defect along with
        the property: False renders as ``"tree": "clean"``, a statement about
        a tree nothing had inspected.  The property it named ("must not be
        reported as a modified tree") still holds; the state is now ``None``.
        """

        def _boom(*args: str, **_kwargs: Any) -> str:
            raise OSError("no git here")

        monkeypatch.setattr(subprocess, "run", _boom)
        monkeypatch.setattr(br, "_TREE_STATE", None)
        commit, dirty, paths = br.capture_tree_state()
        assert commit == "unknown"
        assert dirty is not True, "an unavailable git must not be reported as a modified tree"
        assert dirty is None, "an unavailable git must not be reported as a clean tree either"
        assert paths == ()


class TestTheTreeRowNamesWhatIsDirty:
    """A dirty tree is described by its paths, not only by a flag.

    Every CI benchmark lane re-signs ``ama_cryptography/_integrity_signature.py``
    for the native library it just built before the package will import, so
    every record those lanes produced read ``DIRTY`` for that one file — and
    the record could not distinguish it from uncommitted changes to a
    primitive.  The paths make the two distinguishable from the record alone.
    """

    def test_the_first_porcelain_line_keeps_its_leading_status_column(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Porcelain v1 puts a SPACE in column one for an unstaged change, so
        the first line of the output begins with whitespace.  A helper that
        strips the whole output before the parser sees it eats that space
        and the parser then eats the path's first character: a record
        produced on this tree read ``ma_cryptography/_integrity_digest.txt``.
        This drives the real ``_git`` through a fake subprocess, so the
        strip is in the loop; the tests above fake ``_git`` itself and
        never saw it."""

        class _Completed:
            def __init__(self, stdout: str) -> None:
                self.stdout = stdout
                # A real CompletedProcess always carries one, and _git reads
                # it: a failed command is not an empty answer.
                self.returncode = 0

        def fake_run(argv: list[str], **kwargs: Any) -> _Completed:
            if argv[1] == "status":
                return _Completed(
                    " M ama_cryptography/_integrity_digest.txt\n"
                    " M ama_cryptography/_integrity_signature.py\n"
                )
            return _Completed("abc123\n")

        monkeypatch.setattr(subprocess, "run", fake_run)
        commit, dirty, paths = br.capture_tree_state()
        assert (commit, dirty) == ("abc123", True)
        assert paths == (
            "ama_cryptography/_integrity_digest.txt",
            "ama_cryptography/_integrity_signature.py",
        )

    def test_capture_parses_the_porcelain_paths(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _fake_git(*args: str, **_kwargs: Any) -> str:
            if args[0] == "status":
                return " M ama_cryptography/_integrity_signature.py\n?? scratch/notes.txt"
            return "1234567890abcdef"

        monkeypatch.setattr(br, "_git", _fake_git)
        monkeypatch.setattr(br, "_TREE_STATE", None)
        commit, dirty, paths = br.capture_tree_state()
        assert commit == "1234567890abcdef"
        assert dirty is True
        assert paths == ("ama_cryptography/_integrity_signature.py", "scratch/notes.txt")

    def test_a_clean_tree_captures_no_paths(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            br, "_git", lambda *args, **_kw: "" if args[0] == "status" else "abc123"
        )
        monkeypatch.setattr(br, "_TREE_STATE", None)
        assert br.capture_tree_state() == ("abc123", False, ())

    def test_the_tree_row_names_the_paths_in_both_records(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            br, "_TREE_STATE", ("b" * 40, True, ("ama_cryptography/_integrity_signature.py",))
        )
        tree_cell = dict(br._provenance())["Tree"]
        assert tree_cell == (
            "DIRTY (uncommitted changes: ama_cryptography/_integrity_signature.py)"
        )
        provenance = br.generate_report([])["provenance"]
        assert provenance["tree"] == tree_cell
        assert provenance["commit"] == "b" * 40, "the paths belong on the Tree row only"

    def test_a_dirty_tree_with_no_captured_paths_still_reads_dirty(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(br, "_TREE_STATE", ("c" * 40, True, ()))
        assert dict(br._provenance())["Tree"] == "DIRTY (uncommitted changes)"

    def test_a_long_list_is_truncated_by_count_not_dropped(self) -> None:
        paths = tuple(f"src/c/file{i}.c" for i in range(br._MAX_DIRTY_PATHS_LISTED + 3))
        row = br._tree_row(True, paths)
        assert row.startswith("DIRTY (uncommitted changes: src/c/file0.c, ")
        assert f"src/c/file{br._MAX_DIRTY_PATHS_LISTED - 1}.c and 3 more)" in row
        assert f"src/c/file{br._MAX_DIRTY_PATHS_LISTED}.c" not in row

    def test_the_bindings_row_says_which_python_path_was_timed(self) -> None:
        """The record states whether the Cython bindings or ctypes ran.

        Both are legitimate configurations of the same tree; the hash, MAC,
        KDF and signature rows move between them, so a record without the
        row cannot be compared with another.
        """
        provenance = br.generate_report([])["provenance"]
        row = provenance["python_bindings"]
        assert "compiled bindings" in row
        assert ("imported" in row) or ("ctypes path" in row)


class TestTheRecordNamesHowTheMeasuredLibraryWasBuilt:
    """The record carries the measured library's build configuration.

    AGENTS.md 8.7 forbids publishing a figure without its build flags, and the
    generated ARCHITECTURE.md block called itself "everything needed to
    reproduce these numbers" while saying the runner did not record them.
    The library cannot report its own flags; its digest pins the binary, so
    the build tree whose copy has that digest built it, and its CMake cache
    says how.  The digest stands in for a SHA3-256 here: the lookup takes the
    hash function, and the property under test is which tree it believes.
    """

    LIBRARY = "libama_cryptography.so.5.0.0"

    @staticmethod
    def _identity(data: bytes) -> bytes:
        return data

    def _tree(self, root: Path, name: str, library: bytes, build_type: str, avx512: str) -> Path:
        tree = root / name
        (tree / "lib").mkdir(parents=True)
        (tree / "lib" / self.LIBRARY).write_bytes(library)
        (tree / "CMakeCache.txt").write_text(
            "# This is the CMakeCache file.\n"
            "//Choose the type of build\n"
            f"CMAKE_BUILD_TYPE:STRING={build_type}\n"
            "CMAKE_C_FLAGS:STRING=\n"
            f"CMAKE_C_FLAGS_{build_type.upper()}:STRING=-O3 -DNDEBUG\n"
            f"AMA_ENABLE_AVX512:BOOL={avx512}\n"
            "AMA_USE_NATIVE_PQC:BOOL=ON\n"
            "AMA_HAVE_FAT_LTO:INTERNAL=1\n",
            encoding="utf-8",
        )
        probe = tree / "CMakeFiles" / "4.4.3"
        probe.mkdir(parents=True)
        (probe / "CMakeCCompiler.cmake").write_text(
            'set(CMAKE_C_COMPILER "/usr/bin/cc")\n'
            'set(CMAKE_C_COMPILER_ID "GNU")\n'
            'set(CMAKE_C_COMPILER_VERSION "13.3.0")\n',
            encoding="utf-8",
        )
        return tree

    def test_the_tree_holding_the_measured_bytes_is_the_one_recorded(self, tmp_path: Path) -> None:
        measured = b"the measured object"
        other = self._tree(tmp_path, "other", b"a rebuild since", "Debug", "OFF")
        match = self._tree(tmp_path, "match", measured, "Release", "ON")
        recorded = br._cmake_build_configuration(
            self.LIBRARY, measured.hex(), [other, match], self._identity
        )
        assert recorded.startswith("GNU 13.3.0; cmake "), recorded
        for option in (
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_C_FLAGS=",
            "'-DCMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG'",
            "-DAMA_ENABLE_AVX512=ON",
            "-DAMA_USE_NATIVE_PQC=ON",
        ):
            assert option in recorded, (option, recorded)
        assert "Debug" not in recorded, "the configuration of a tree with other bytes"
        assert "AMA_HAVE_FAT_LTO" not in recorded, "a configure-time probe is not an option"
        assert "`" not in recorded, "the JSON value carries no markdown"

    def test_no_tree_with_the_measured_bytes_is_said_to_be_unrecorded(self, tmp_path: Path) -> None:
        other = self._tree(tmp_path, "other", b"a rebuild since", "Release", "ON")
        uncached = self._tree(tmp_path, "uncached", b"the measured object", "Release", "ON")
        (uncached / "CMakeCache.txt").unlink()
        recorded = br._cmake_build_configuration(
            self.LIBRARY, b"the measured object".hex(), [other, uncached], self._identity
        )
        assert recorded.startswith(br.BUILD_CONFIGURATION_NOT_RECORDED), recorded
        assert "--cmake-build-dir" in recorded, "the remedy is named"

    @pytest.mark.parametrize(
        "probe",
        [
            None,
            'set(CMAKE_C_COMPILER_ID "GNU")\n',
            'set(CMAKE_C_COMPILER_VERSION "13.3.0")\n',
            'set(CMAKE_C_COMPILER_ID "")\nset(CMAKE_C_COMPILER_VERSION "13.3.0")\n',
        ],
    )
    def test_a_tree_that_does_not_name_its_compiler_records_nothing(
        self, tmp_path: Path, probe: str | None
    ) -> None:
        """The bytes match, but the tree cannot say what compiled them, so it
        cannot say how to rebuild them: no probe, or one missing the ID or the
        version, is "not recorded", which the claims gate refuses."""
        measured = b"the measured object"
        tree = self._tree(tmp_path, "match", measured, "Release", "ON")
        target = tree / "CMakeFiles" / "4.4.3" / "CMakeCCompiler.cmake"
        if probe is None:
            target.unlink()
        else:
            target.write_text(probe, encoding="utf-8")
        recorded = br._cmake_build_configuration(
            self.LIBRARY, measured.hex(), [tree], self._identity
        )
        assert recorded.startswith(br.BUILD_CONFIGURATION_NOT_RECORDED), recorded
        assert "compiler" in recorded, recorded

    def test_a_missing_digest_matches_no_tree(self, tmp_path: Path) -> None:
        """An empty library "hashes" to the empty digest under the identity;
        a record with no digest must still not be matched to it."""
        empty = self._tree(tmp_path, "empty", b"", "Release", "ON")
        recorded = br._cmake_build_configuration(self.LIBRARY, "", [empty], self._identity)
        assert recorded.startswith(br.BUILD_CONFIGURATION_NOT_RECORDED), recorded

    def test_the_lookup_starts_from_the_trees_named_on_the_command_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from ama_cryptography import _self_test, pqc_backends

        measured = b"the measured object"
        named = self._tree(tmp_path, "named", measured, "Release", "ON")
        attestation = {
            "native_backend": {
                "loaded": True,
                "path": str(tmp_path / "pkg" / self.LIBRARY),
                "preload_digest_hex": measured.hex(),
            }
        }
        monkeypatch.setattr(_self_test, "module_attestation", lambda: attestation)
        monkeypatch.setattr(pqc_backends, "native_sha3_256", self._identity)
        monkeypatch.setattr(br, "_CMAKE_BUILD_DIRS", [named])
        recorded = br._native_build_configuration()
        assert "-DAMA_ENABLE_AVX512=ON" in recorded, recorded
        assert recorded.endswith("(from named, a build tree outside the checkout)"), recorded

    def test_the_report_carries_the_row(self) -> None:
        assert "build_configuration" in br.generate_report([])["provenance"]


class TestARunCanRequireTheBuildItsBaselineDescribes:
    """``--require-build-option``: the floors describe one build, so measure that one.

    The benchmark job built the library twice: with ``-march=native`` in
    ``./build`` and, through ``pip install -e``, as setup.py builds it.  Its
    comments said the figures were the first one's.  They were the second's
    (the package loads the copy in its own directory first; the provenance of
    run 47530308051 records ``-DAMA_ENABLE_NATIVE_ARCH=OFF (from
    build/python-cmake)`` on both architectures), and the baselines were
    measured on that.  Which of the two the package loads is a search order,
    and nothing failed if it changed: the floors would have been compared
    with another library's figures.  The runner knows the configuration of
    what it loaded, by digest, and with this flag refuses to measure anything
    else.

    Every row here is a PIN but the two that measure (CHANGELOG, 2026-12-05,
    seven mutations): the helper answering "nothing unmet" fails eight rows,
    ``main`` without the check fails the two refusals, and the job without
    the flag, or with a second configure, fails the workflow row.  The two
    rows in which the run goes on to measure failed under none of them: they
    hold that the flag refuses only what it should, and are SMOKE.
    """

    RECORDED = (
        "GNU 13.3.0; cmake -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS= "
        "'-DCMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG' -DAMA_ENABLE_AVX512=OFF "
        "-DAMA_ENABLE_NATIVE_ARCH=OFF -DAMA_USE_NATIVE_PQC=ON (from build/python-cmake)"
    )

    def test_an_option_the_configuration_records_is_met(self) -> None:
        assert br.unmet_build_options(self.RECORDED, ["AMA_ENABLE_NATIVE_ARCH=OFF"]) == []
        assert (
            br.unmet_build_options(
                self.RECORDED, ["AMA_ENABLE_NATIVE_ARCH=OFF", "CMAKE_BUILD_TYPE=Release"]
            )
            == []
        )
        assert br.unmet_build_options(self.RECORDED, []) == []

    def test_another_value_of_the_option_is_not(self) -> None:
        host_tuned = self.RECORDED.replace("NATIVE_ARCH=OFF", "NATIVE_ARCH=ON")
        assert br.unmet_build_options(host_tuned, ["AMA_ENABLE_NATIVE_ARCH=OFF"]) == [
            "AMA_ENABLE_NATIVE_ARCH=OFF"
        ]
        assert br.unmet_build_options(
            host_tuned, ["CMAKE_BUILD_TYPE=Release", "AMA_ENABLE_NATIVE_ARCH=OFF"]
        ) == ["AMA_ENABLE_NATIVE_ARCH=OFF"], "only what is unmet is reported"

    @pytest.mark.parametrize(
        "option",
        [
            "AMA_ENABLE_NATIVE_ARCH=OF",  # a prefix of the value
            "ENABLE_NATIVE_ARCH=OFF",  # a suffix of the name
            "AMA_ENABLE_NATIVE_ARCH",  # the name alone
            "NDEBUG",  # a flag inside a quoted CMAKE_C_FLAGS value, not an option
            "CMAKE_C_FLAGS_RELEASE=-O3",  # part of a quoted value
            "AMA_ENABLE_SVE2=OFF",  # an option the line does not list
        ],
    )
    def test_only_a_whole_recorded_argument_meets_an_option(self, option: str) -> None:
        assert br.unmet_build_options(self.RECORDED, [option]) == [option]

    def test_a_quoted_value_is_one_argument(self) -> None:
        assert br.unmet_build_options(self.RECORDED, ["CMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG"]) == []

    @pytest.mark.parametrize(
        "where",
        [
            "build/probe -DAMA_ENABLE_NATIVE_ARCH=OFF extra",
            "-DAMA_ENABLE_NATIVE_ARCH=OFF",
            "x) cmake -DAMA_ENABLE_NATIVE_ARCH=OFF (from y",
            "it's -DAMA_ENABLE_NATIVE_ARCH=OFF",  # and an unbalanced quote after the arguments
        ],
    )
    def test_the_build_directory_is_not_read_as_arguments(self, where: str) -> None:
        """PIN (review of 3a7bd9a): the line ends with the tree's path, and a
        path is not a configure argument whatever it spells."""
        host_tuned = self.RECORDED.replace("NATIVE_ARCH=OFF", "NATIVE_ARCH=ON").replace(
            "build/python-cmake", where
        )
        assert where in host_tuned
        assert br.unmet_build_options(host_tuned, ["AMA_ENABLE_NATIVE_ARCH=OFF"]) == [
            "AMA_ENABLE_NATIVE_ARCH=OFF"
        ]
        assert br.unmet_build_options(host_tuned, ["AMA_ENABLE_NATIVE_ARCH=ON"]) == []

    def test_a_tree_named_like_an_option_is_described_and_still_refused(
        self, tmp_path: Path
    ) -> None:
        """The same, through the function that writes the line: a tree
        outside the checkout is named by its directory, spaces and all."""
        tree = tmp_path / "probe -DAMA_ENABLE_NATIVE_ARCH=OFF extra"
        tree.mkdir()
        entries = {
            "CMAKE_BUILD_TYPE": ("STRING", "Release"),
            "CMAKE_C_FLAGS": ("STRING", ""),
            "CMAKE_C_FLAGS_RELEASE": ("STRING", "-O3 -DNDEBUG"),
            "AMA_ENABLE_NATIVE_ARCH": ("BOOL", "ON"),
        }
        configuration = br._describe_cmake_tree(tree, entries, "GNU 13.3.0")
        assert "-DAMA_ENABLE_NATIVE_ARCH=OFF extra" in configuration
        assert br.unmet_build_options(configuration, ["AMA_ENABLE_NATIVE_ARCH=OFF"]) == [
            "AMA_ENABLE_NATIVE_ARCH=OFF"
        ]
        assert (
            br.unmet_build_options(
                configuration, ["AMA_ENABLE_NATIVE_ARCH=ON", "CMAKE_C_FLAGS_RELEASE=-O3 -DNDEBUG"]
            )
            == []
        )

    @pytest.mark.parametrize(
        "configuration",
        [
            "cmake -DAMA_ENABLE_NATIVE_ARCH=OFF (from build)",  # no compiler before it
            "; cmake -DAMA_ENABLE_NATIVE_ARCH=OFF (from build)",  # nor here
            "GNU 13.3.0; -DAMA_ENABLE_NATIVE_ARCH=OFF (from build)",  # no cmake
            "GNU 13.3.0; cmake (from build -DAMA_ENABLE_NATIVE_ARCH=OFF)",  # no arguments
        ],
    )
    def test_a_line_without_its_shape_records_nothing(self, configuration: str) -> None:
        assert br.unmet_build_options(configuration, ["AMA_ENABLE_NATIVE_ARCH=OFF"]) == [
            "AMA_ENABLE_NATIVE_ARCH=OFF"
        ]

    @pytest.mark.parametrize(
        "configuration",
        [
            br.BUILD_CONFIGURATION_NOT_RECORDED + ": no native library was loaded",
            # The sentence names the option; it is still not a record of it.
            br.BUILD_CONFIGURATION_NOT_RECORDED + ": -DAMA_ENABLE_NATIVE_ARCH=OFF",
            "GNU 13.3.0; cmake '-DCMAKE_C_FLAGS=-O3 -DAMA_ENABLE_NATIVE_ARCH=OFF",  # unbalanced
            # Unbalanced after an argument that was read: a damaged line, not a shorter one.
            "GNU 13.3.0; cmake -DAMA_ENABLE_NATIVE_ARCH=OFF '-DCMAKE_C_FLAGS=-O3",
            # The sentence, with a configure line inside it.
            br.BUILD_CONFIGURATION_NOT_RECORDED
            + ": GNU 13.3.0; cmake -DAMA_ENABLE_NATIVE_ARCH=OFF (from build)",
        ],
    )
    def test_a_configuration_that_is_not_recorded_meets_nothing(self, configuration: str) -> None:
        assert br.unmet_build_options(configuration, ["AMA_ENABLE_NATIVE_ARCH=OFF"]) == [
            "AMA_ENABLE_NATIVE_ARCH=OFF"
        ]

    def _main(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        configuration: str,
        *required: str,
    ) -> tuple[int, list[str]]:
        measured: list[str] = []

        def run_all(baseline: object, verbose: bool = False) -> list[br.BenchmarkResult]:
            measured.append("run")
            return []

        monkeypatch.setattr(br, "run_all_benchmarks", run_all)
        monkeypatch.setattr(br, "capture_dispatch_report", lambda: "stub")
        monkeypatch.setattr(br, "_DISPATCH_REPORT", None)
        monkeypatch.setattr(br, "_TREE_STATE", None)
        monkeypatch.setattr(br, "_native_build_configuration", lambda: configuration)
        path = tmp_path / "baseline.json"
        path.write_text(
            json.dumps(
                {
                    "metadata": {"runner_cpu_class": "x86_64"},
                    "thresholds": {"regression_threshold_percent": 10},
                    "benchmarks": {},
                    "pqc_benchmarks": {},
                }
            ),
            encoding="utf-8",
        )
        argv = ["benchmark_runner.py", "--baseline", str(path)]
        for option in required:
            argv += ["--require-build-option", option]
        monkeypatch.setattr(sys, "argv", argv)
        return br.main(), measured

    def test_a_host_tuned_library_is_refused_before_anything_is_measured(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        host_tuned = self.RECORDED.replace("NATIVE_ARCH=OFF", "NATIVE_ARCH=ON").replace(
            "build/python-cmake", "build"
        )
        status, measured = self._main(
            monkeypatch, tmp_path, host_tuned, "AMA_ENABLE_NATIVE_ARCH=OFF"
        )
        out = capsys.readouterr().out
        assert status == 2, out
        assert measured == [], "the refusal comes before the first figure"
        assert "not recorded for it: -DAMA_ENABLE_NATIVE_ARCH=OFF" in out, out
        assert "-DAMA_ENABLE_NATIVE_ARCH=ON" in out and "(from build)" in out, out

    def test_a_library_of_unrecorded_configuration_is_refused(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        unrecorded = br.BUILD_CONFIGURATION_NOT_RECORDED + ": no CMake build tree searched"
        status, measured = self._main(
            monkeypatch, tmp_path, unrecorded, "AMA_ENABLE_NATIVE_ARCH=OFF"
        )
        assert status == 2 and measured == [], capsys.readouterr().out

    def test_the_required_build_is_measured(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        _status, measured = self._main(
            monkeypatch, tmp_path, self.RECORDED, "AMA_ENABLE_NATIVE_ARCH=OFF"
        )
        assert measured == ["run"]

    def test_a_run_that_requires_nothing_is_not_asked_how_it_was_built(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        unrecorded = br.BUILD_CONFIGURATION_NOT_RECORDED + ": no CMake build tree searched"
        _status, measured = self._main(monkeypatch, tmp_path, unrecorded)
        assert measured == ["run"], "a local run without the flag still measures"

    def test_the_benchmark_job_requires_the_build_its_baselines_were_measured_on(self) -> None:
        """The flag is on CI's command line, and the job builds no second
        library for the package to find: one configure, the harness tree."""
        workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        start = workflow.index("\n  benchmark-regression:\n")
        job = workflow[start : workflow.index("\n  constant-time-check:\n", start)]
        command = job[job.index("python benchmarks/benchmark_runner.py") :]
        command = command[: command.index("\n\n")]
        assert "--require-build-option AMA_ENABLE_NATIVE_ARCH=OFF \\\n" in command, command
        configures = re.findall(r"^\s+cmake -B (\S+)", job, re.M)
        assert configures == ["build-harness"], configures
        assert "pip install -e" in job, "the measured library is the one pip builds"


class TestTheHarnessTreeRunsTheReturnAddressTest:
    """``test_pac_ret_epilogue`` pins a correction only gcc up to 14.2 needs.

    The lanes that run ``ctest`` for AArch64 cross-compile with ubuntu-26.04's
    gcc 15.2, which emits one authentication and so runs the test's build and
    refusal rows as SMOKE (measured 2026-12-05).  The hosted AArch64 runner's
    own gcc is 13.3, and the benchmark job's harness tree is the one tree CI
    configures with it.  These rows hold the test to that tree: each failed
    when the thing it names was taken out of the workflow (CHANGELOG,
    2026-12-05), so each is a PIN of the wiring.  That the image's gcc still
    has the defect is not something a file can say; the lane's log does.
    ``ctest`` exits 0 when its pattern matches nothing (measured, cmake
    4.5.1: 0 without ``--no-tests=error``, 8 with it), which is why the
    option is part of what is held.
    """

    @staticmethod
    def _job() -> dict[str, Any]:
        workflow = yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        )
        job = workflow["jobs"]["benchmark-regression"]
        assert isinstance(job, dict)
        return job

    def _harness_commands(self) -> list[list[str]]:
        steps = [
            step["run"]
            for step in self._job()["steps"]
            if "cmake -B build-harness" in (step.get("run") or "")
        ]
        assert len(steps) == 1, f"{len(steps)} steps configure build-harness"
        joined = steps[0].replace("\\\n", " ")
        return [shlex.split(line) for line in joined.splitlines() if line.strip()]

    def test_the_harness_step_runs_the_test_and_fails_if_it_is_not_there(self) -> None:
        commands = self._harness_commands()
        runs = [command for command in commands if command[0] == "ctest"]
        assert runs == [
            [
                "ctest",
                *("--test-dir", "build-harness"),
                *("-R", "^test_pac_ret_epilogue$"),
                "--no-tests=error",
                "--verbose",
            ]
        ], runs

    def test_the_harness_tree_registers_tests(self) -> None:
        """Without ``AMA_BUILD_TESTS`` the tree has no test of that name, and
        ``--no-tests=error`` is what would say so."""
        configure = self._harness_commands()[0]
        assert configure[:3] == ["cmake", "-B", "build-harness"], configure
        assert "-DAMA_BUILD_TESTS=ON" in configure
        assert "-DAMA_ENABLE_NATIVE_ARCH=ON" in configure
        registered = (REPO_ROOT / "tests" / "c" / "CMakeLists.txt").read_text(encoding="utf-8")
        assert "add_test(NAME test_pac_ret_epilogue\n" in registered

    def test_the_aarch64_leg_is_the_image_whose_compiler_has_the_defect(self) -> None:
        """ubuntu-24.04-arm ships gcc 13.3.  A move of this leg to another
        image is a change to what the test's PIN rests on, and is made here
        too, with the new image's compiler measured."""
        legs = self._job()["strategy"]["matrix"]["include"]
        arm = [leg["os"] for leg in legs if leg["runner_cpu_class"] == "aarch64"]
        assert arm == ["ubuntu-24.04-arm"], arm


class TestBothRecordsCarryProvenance:
    """The JSON record is the machine-readable one; it had no provenance.

    ``benchmark-report.md`` recorded commit, host, sampling and aggregation;
    ``benchmarks/benchmark-results.json`` recorded none of it. That put the two
    published records on different footings, and left the record another tool
    is most likely to consume unable to say what produced it.
    """

    def test_the_json_report_carries_the_same_fields_as_the_markdown(self) -> None:
        report = br.generate_report([])
        assert "provenance" in report, "the JSON record must carry provenance"
        rendered = {br._provenance_key(label) for label, _ in br._provenance()}
        assert set(report["provenance"]) == rendered, "the two blocks must not drift apart"

    def test_keys_are_machine_readable(self) -> None:
        keys = set(br.generate_report([])["provenance"])
        assert "extra_whole_run_repeats" in keys
        assert all(k == k.lower() and " " not in k for k in keys)

    def test_the_shipped_json_record_has_provenance(self) -> None:
        """The committed record, not just a freshly generated one."""
        path = Path(__file__).resolve().parent.parent / "benchmarks" / "benchmark-results.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        provenance = record.get("provenance")
        assert provenance, f"{path.name} was regenerated without provenance"
        assert provenance.get("commit", "").strip("`") not in ("", "unknown")
        assert "version" in provenance and "host" in provenance

    def test_the_shipped_records_code_derived_rows_match_the_generator(self) -> None:
        """Rows that are pure functions of runner code must match that code.

        ``sampling``, ``extra_whole_run_repeats``, ``aggregation`` and
        ``reading_these_numbers`` do not describe the host or the moment of
        the run — they describe the measurement METHOD, and the method is the
        runner's code.  When the estimator changes and the record is not
        regenerated, the committed numbers were produced by a rule the record
        no longer states — the shipped record carried ``"batches sized to
        span >= 0.15s"`` (the predicted-count qualification rule) after the
        runner had replaced that estimator with measured-wall-clock credit,
        and no test could see it: the markdown round-trip test renders from
        the recorded block, so both artefacts agreed with each other while
        both disagreed with the code.

        Host-dependent rows (commit, host, cpu, python, native backend,
        command, timestamp) are deliberately NOT compared: they legitimately
        differ between the measurement run and whoever runs this test.
        """
        path = Path(__file__).resolve().parent.parent / "benchmarks" / "benchmark-results.json"
        recorded = json.loads(path.read_text(encoding="utf-8"))["provenance"]
        live = dict(br._provenance())
        for label in (
            "Sampling",
            "Extra whole-run repeats",
            "Aggregation",
            "Reading these numbers",
        ):
            key = br._provenance_key(label)
            expected = br._provenance_json_value(live[label])
            assert recorded.get(key) == expected, (
                f"benchmark-results.json provenance.{key} does not match what "
                f"benchmark_runner.py would record today:\n"
                f"  recorded: {recorded.get(key)!r}\n"
                f"  code:     {expected!r}\n"
                f"The numbers in the record were produced under a different "
                f"measurement rule than the record describes. Re-run "
                f"benchmark_runner.py to regenerate benchmark-results.json and "
                f"benchmark-report.md together rather than editing the field."
            )


class TestTheRecordedCommandIsTheCommandThatRan:
    """It was a hard-coded string that omitted the flag writing the record.

    Every real run passes ``--output`` as well as ``--baseline``/``--markdown``,
    so copying the recorded command would not reproduce the JSON file it was
    printed in.
    """

    def test_the_flags_actually_used_are_recorded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            sys,
            "argv",
            ["benchmarks/benchmark_runner.py", "--baseline", "b.json", "--output", "o.json"],
        )
        rendered = br._invocation()
        assert "--output o.json" in rendered
        assert "--baseline b.json" in rendered

    def test_arguments_needing_quoting_are_quoted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            sys, "argv", ["benchmarks/benchmark_runner.py", "--baseline", "a file.json"]
        )
        assert "'a file.json'" in br._invocation()

    def test_an_absolute_script_path_is_made_repository_relative(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        absolute = str(Path(br.__file__).resolve())
        monkeypatch.setattr(sys, "argv", [absolute, "--verbose"])
        rendered = br._invocation()
        assert rendered.startswith("python benchmarks/benchmark_runner.py")
        assert str(Path(absolute).parent.parent) not in rendered

    def test_the_script_path_is_rendered_the_same_on_every_platform(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The Windows regression, asserted as the property it violated.

        ``str(Path(...))`` yields ``benchmarks\\benchmark_runner.py`` on
        Windows, and ``shlex.quote`` then wraps it in single quotes because a
        backslash is a POSIX metacharacter — producing
        ``python 'benchmarks\\benchmark_runner.py'``, which is neither valid
        Windows nor comparable with the same run recorded on Linux. A
        provenance field that renders differently per platform cannot be used
        to compare two measurements, which is most of what it is for.
        """
        monkeypatch.setattr(sys, "argv", [str(Path(br.__file__).resolve())])
        rendered = br._invocation()
        assert "\\" not in rendered, f"platform-specific separator leaked: {rendered!r}"
        assert "'" not in rendered, f"the script path was needlessly quoted: {rendered!r}"
        assert rendered == "python benchmarks/benchmark_runner.py"

    def test_caller_arguments_are_reproduced_verbatim(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Only the script path is normalised; the caller's strings are not.

        Rewriting an argument the caller actually passed would make the field
        describe a command that did not run — the defect it was added to fix.
        """
        monkeypatch.setattr(
            sys, "argv", ["benchmarks/benchmark_runner.py", "--baseline", r"C:\\bench\\b.json"]
        )
        assert r"C:\\bench\\b.json" in br._invocation()

    def test_an_unrelated_script_path_degrades_to_its_basename(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["/opt/elsewhere/runner.py"])
        assert br._invocation() == "python runner.py"

    def test_an_empty_argv_does_not_raise(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "argv", [])
        assert "benchmark_runner.py" in br._invocation()


class TestPqcRowsAreHardGated:
    """A measured AEAD/PQC/X25519 row must be able to fail the run.

    These rows were built ``optional=True``, which ``main()`` maps to
    warn-and-exit-0 — so all nine populated floors had an infinite blind
    spot while both baseline files described a 15–25% firing threshold and
    cited the 2.1x AES-GCM wrapper regression as the case the recalibration
    prevents.  Reproduced against the real arm baseline: halving the
    aes_256_gcm_encrypt floor's measured rate printed ``[WARN]`` and exited
    0.  A row is only built after a successful measurement (the None path
    skips an absent backend before any row exists), so "optional" carried
    no availability meaning — only the blind spot.
    """

    def _run_one_pqc_row(
        self, monkeypatch: pytest.MonkeyPatch, measured_rate: float | None
    ) -> list[br.BenchmarkResult]:
        baseline = {
            "thresholds": {"regression_threshold_percent": 10},
            "benchmarks": {},
            "pqc_benchmarks": {
                "aes_256_gcm_encrypt": {
                    "description": "synthetic",
                    "baseline_value": 1000.0,
                    "tolerance_percent": 15,
                }
            },
        }
        monkeypatch.setattr(br, "_measure_benchmark", lambda name, func: measured_rate)
        return br.run_all_benchmarks(baseline)

    def test_a_breached_measured_row_fails_the_run(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results = self._run_one_pqc_row(monkeypatch, measured_rate=400.0)  # -60%
        assert len(results) == 1
        row = results[0]
        assert row.passed is False
        assert row.optional is False, (
            "a measured PQC row must be hard-gated — optional=True is the "
            "warn-and-exit-0 blind spot the baseline notes claim does not exist"
        )
        # main()'s failure collapse: the row must survive the filter.
        failed = [r for r in results if not r.passed and not r.optional]
        assert failed, "the breached row must reach the CI-failing branch"

    def test_a_healthy_measured_row_passes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        results = self._run_one_pqc_row(monkeypatch, measured_rate=1000.0)
        assert len(results) == 1 and results[0].passed is True

    def test_an_absent_backend_still_skips_without_a_row(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        results = self._run_one_pqc_row(monkeypatch, measured_rate=None)
        assert results == [], "no measurement, no row — the only meaning 'optional' ever had"

    def test_no_populated_baseline_row_is_optional(self) -> None:
        """Both committed baseline files must carry optional=false everywhere."""
        for name in ("baseline.json", "arm-baseline.json"):
            data = json.loads((Path(br.__file__).parent / name).read_text(encoding="utf-8"))
            offenders = [
                key
                for key, row in data.get("pqc_benchmarks", {}).items()
                if row.get("optional") is True
            ]
            assert offenders == [], f"{name}: rows opted back out of the gate: {offenders}"


class TestTheReportDoesNotInvertItsOwnColumn:
    """A row 43% slower than its floor rendered as ``+43.0%`` under "Delta".

    ``regression_percent`` is ``-pct_change`` and ``pct_change`` is positive
    when FASTER, so the number is positive when the primitive is SLOWER.  The
    machine-readable sibling names the field honestly
    (``regression_percent`` in ``benchmark-results.json``); the human-facing
    table called the same number "Delta", which a reader takes to mean change
    in throughput, and nothing in the header, legend or provenance block said
    otherwise.  Only the artefact a person reads was ambiguous.
    """

    @staticmethod
    def _render(rows: list[tuple[float, float, float]]) -> str:
        results = [
            br.BenchmarkResult(
                name=f"row{i}",
                description=f"row {i}",
                ops_per_second=ops,
                baseline_value=floor,
                tolerance_percent=45.0,
                regression_percent=regression,
                passed=True,
            )
            for i, (ops, floor, regression) in enumerate(rows)
        ]
        return br.generate_markdown_report(results, br.generate_report(results))

    def test_the_column_is_named_for_the_field_it_carries(self) -> None:
        md = self._render([(100.0, 200.0, 50.0)])
        assert "| Regression |" in md
        assert "| Delta |" not in md

    def test_the_legend_states_the_direction(self) -> None:
        md = self._render([(100.0, 200.0, 50.0)])
        assert "positive means SLOWER" in md

    def test_a_slower_row_renders_positive_and_a_faster_row_negative(self) -> None:
        """The property itself, in both directions.

        Slower than the floor is ``+``; faster is ``-``.  Whichever convention
        is chosen, the legend and the sign must agree, and this is what would
        catch a future "fix" that negated one without the other.
        """
        md = self._render([(100.0, 200.0, 50.0), (300.0, 200.0, -50.0)])
        slower = next(line for line in md.splitlines() if "| row 0 |" in line)
        faster = next(line for line in md.splitlines() if "| row 1 |" in line)
        assert "+50.0%" in slower, slower
        assert "-50.0%" in faster, faster

    def test_the_published_report_matches_the_generator(self) -> None:
        """The committed artefact must be what the current generator emits.

        Rendered from the committed ``benchmark-results.json``, so this
        compares presentation only — the numbers are that run's, not this
        host's.
        """
        data = json.loads(
            (REPO_ROOT / "benchmarks" / "benchmark-results.json").read_text(encoding="utf-8")
        )
        results = [br.BenchmarkResult(**row) for row in data["results"]]
        expected = br.generate_markdown_report(results, data)
        published = (REPO_ROOT / "benchmark-report.md").read_text(encoding="utf-8")
        assert published == expected, (
            "benchmark-report.md is not what benchmark_runner would produce from "
            "benchmarks/benchmark-results.json; regenerate it rather than editing "
            "it by hand"
        )


class TestTheTwoPublishedArtefactsCannotDisagreeByARounding:
    """The markdown must render the numbers the JSON record stores.

    ``generate_report()`` quantises every published measurement to
    ``PUBLISHED_DECIMALS`` (2); the table displays fewer digits than that.  The
    table used to format the RAW value, so wherever the two roundings disagree
    the pair contradicted itself: ``hkdf_derive``'s regression was
    6.747801524276505%,
    which the table rendered ``+6.7%`` while the JSON stored ``6.75``, from
    which the same generator renders ``+6.8%``.

    ``test_the_published_report_matches_the_generator`` above caught that
    instance, but only because the committed record happened to contain a
    half-way value.  A later run whose numbers all round the same way would
    make that assertion pass over the same defect, so the property is pinned
    here directly, on values chosen to exercise it in both columns.
    """

    @staticmethod
    def _rendered_both_ways(result: br.BenchmarkResult) -> tuple[str, str]:
        """The page from live results, and from those results JSON round-tripped.

        The same ``report`` dict feeds both renders, so the timestamp and
        provenance are identical and any difference is the measurements.
        """
        report = br.generate_report([result])
        from_live = br.generate_markdown_report([result], report)
        stored = [br.BenchmarkResult(**row) for row in json.loads(json.dumps(report))["results"]]
        return from_live, br.generate_markdown_report(stored, report)

    def test_a_half_way_regression_renders_identically_from_both(self) -> None:
        """6.7478 -> raw ``+6.7%``; stored as 6.75 -> ``+6.8%``.

        The three numbers are the repaired record's own: ``hkdf_derive`` at
        122,478.37 ops/sec against a 131,341 floor is a regression of
        6.747801524276505%.  ``BenchmarkResult`` does not derive
        ``regression_percent`` from the other two, so a fixture is free to set
        them inconsistently — this one does not, because a reader checking the
        arithmetic should find it holds.
        """
        result = br.BenchmarkResult(
            name="row0",
            description="row 0",
            ops_per_second=122478.37,
            baseline_value=131341.0,
            tolerance_percent=45.0,
            regression_percent=6.747801524276505,
            passed=True,
        )
        from_live, from_json = self._rendered_both_ways(result)
        assert from_live == from_json
        assert "+6.8%" in from_live

    def test_a_half_way_throughput_renders_identically_from_both(self) -> None:
        """The Ops/sec column has the same hazard: 1.4999 -> ``1``; 1.5 -> ``2``."""
        result = br.BenchmarkResult(
            name="row0",
            description="row 0",
            ops_per_second=1.4999,
            baseline_value=2.0,
            tolerance_percent=45.0,
            regression_percent=25.005,  # (2.0 - 1.4999) / 2.0 * 100, exactly
            passed=True,
        )
        from_live, from_json = self._rendered_both_ways(result)
        assert from_live == from_json

    def test_an_ordinary_row_is_unaffected(self) -> None:
        """The control: quantising must not move a number that needs no rounding."""
        result = br.BenchmarkResult(
            name="row0",
            description="row 0",
            ops_per_second=1234.0,
            baseline_value=1000.0,
            tolerance_percent=45.0,
            regression_percent=-23.4,
            passed=True,
        )
        from_live, from_json = self._rendered_both_ways(result)
        assert from_live == from_json
        assert "| 1,234 |" in from_live
        assert "-23.4%" in from_live


class TestADescriptionIsOneTableCell:
    """A ``|`` in a description must not split its row of the report.

    ``ed25519_sign``'s ledger description names the ``seed || A`` key layout.
    Rendered raw, the two pipes made the description three cells, and every
    figure after it — Ops/sec, Baseline, Regression — sat two columns to the
    right of its header.  Pinned on the property (the row has exactly as many
    cells as the header) rather than on one escaping spelling.
    """

    @staticmethod
    def _cells(row: str) -> list[str]:
        # Split on the pipes Markdown treats as separators: unescaped ones.
        inner = row.strip()
        assert inner.startswith("|") and inner.endswith("|"), row
        cells: list[str] = []
        current = ""
        escaped = False
        for character in inner[1:-1]:
            if character == "|" and not escaped:
                cells.append(current)
                current = ""
            else:
                current += character
            escaped = character == "\\" and not escaped
        cells.append(current)
        return cells

    def test_a_piped_description_renders_as_one_cell(self) -> None:
        description = "signature generation with the 64-byte seed || A key"
        result = br.BenchmarkResult(
            name="row0",
            description=description,
            ops_per_second=35287.0,
            baseline_value=38811.0,
            tolerance_percent=45.0,
            regression_percent=9.08,
            passed=True,
        )
        page = br.generate_markdown_report([result], br.generate_report([result]))
        header = next(line for line in page.splitlines() if line.startswith("| Primitive |"))
        row = next(line for line in page.splitlines() if "seed" in line and "35,287" in line)
        assert len(self._cells(row)) == len(self._cells(header)), row
        assert self._cells(row)[1].strip() == "35,287", row

    def test_the_published_report_has_no_split_row(self) -> None:
        """Every row of the committed report has the header's column count."""
        page = (REPO_ROOT / "benchmark-report.md").read_text(encoding="utf-8")
        lines = page.splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("| Primitive |"))
        width = len(self._cells(lines[start]))
        rows: list[str] = []
        for line in lines[start + 2 :]:
            if not line.startswith("|"):
                break  # the results table ends at its first non-row line
            rows.append(line)
        assert len(rows) >= 10, rows
        for row in rows:
            assert len(self._cells(row)) == width, row


class TestTheJsonProvenanceIsMachineReadable:
    """The JSON block's values must be values, not rendered markdown.

    `_provenance()` renders ONE list for two artefacts, which is the point.
    What it emits is markdown, and `generate_report()` copied it into the JSON
    verbatim, so `provenance.commit` carried the markdown backticks and — on a
    dirty tree — the ``(working tree DIRTY)`` suffix as well:

        "commit": "`3ce4b588…`"                     (clean)
        "commit": "`3ce4b588…` (working tree DIRTY)" (dirty)

    Splitting cleanliness into its own "Tree" row was supposed to fix exactly
    this, and did not touch the commit row.  A consumer comparing the field to
    `git rev-parse HEAD` gets a mismatch it cannot interpret, in both states.
    """

    def test_commit_is_a_bare_hash_on_a_clean_tree(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(br, "_TREE_STATE", ("a" * 40, False, ()))
        provenance = br.generate_report([])["provenance"]
        assert provenance["commit"] == "a" * 40, provenance["commit"]
        assert provenance["tree"] == "clean"

    def test_commit_is_a_bare_hash_on_a_dirty_tree(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(br, "_TREE_STATE", ("b" * 40, True, ()))
        provenance = br.generate_report([])["provenance"]
        assert provenance["commit"] == "b" * 40, (
            "the dirty marker is still glued to the commit id, which is what "
            "the Tree row was added to stop"
        )
        assert "DIRTY" in provenance["tree"]

    def test_the_markdown_still_shows_the_dirt_on_the_commit_row(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The human-facing rendering is unchanged: only the JSON was wrong."""
        monkeypatch.setattr(br, "_TREE_STATE", ("c" * 40, True, ()))
        commit_cell = dict(br._provenance())["Commit"]
        assert commit_cell.startswith("`c" + "c" * 39 + "`")
        assert "working tree DIRTY" in commit_cell

    def test_no_json_provenance_value_carries_markdown_ticks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(br, "_TREE_STATE", ("d" * 40, False, ()))
        provenance = br.generate_report([])["provenance"]
        ticked = {k: v for k, v in provenance.items() if isinstance(v, str) and "`" in v}
        assert not ticked, f"markdown formatting reached the JSON block: {ticked}"


class TestARunThatMeasuredNothingIsNotAPass:
    """The regression gate must not exit 0 on zero measured rows.

    Every ``continue`` in :func:`run_all_benchmarks` — a baseline that does not
    name the benchmark, a primitive absent from the build — is silent to the
    exit code.  With all of them taken, ``main()`` printed "All benchmarks
    within acceptable range" and returned 0, so the CI job was green *because*
    it had stopped measuring.

    Reproduced before the fix against a copy of the shipped baseline with every
    key renamed, which passes ``--require-populated-baseline`` (that flag only
    rejects zero ``baseline_value``s): **19 populated floors, 0 benchmarks
    measured, exit 0**.

    The three states below are separated because they mean different things. A
    baseline name with no function behind it is a rename — the floor is still
    in the JSON, still justified, and can never fire again — so it is fatal
    everywhere. A name whose function exists but produced no measurement is the
    documented "primitive absent from this build" skip: legitimate locally,
    never true of the CI job, so it is fatal exactly under
    ``--require-populated-baseline``.  The reverse of a rename -- a benchmark
    function with no floor -- is a deleted gate, and is fatal everywhere too.
    """

    @staticmethod
    def _baseline(core: dict[str, Any], pqc: dict[str, Any]) -> dict[str, Any]:
        return {
            "metadata": {"runner_cpu_class": "x86_64"},
            "thresholds": {"regression_threshold_percent": 10},
            "benchmarks": core,
            "pqc_benchmarks": pqc,
        }

    @staticmethod
    def _entry(value: float = 1000.0) -> dict[str, Any]:
        return {"description": "synthetic", "baseline_value": value, "tolerance_percent": 15}

    @classmethod
    def _complete(
        cls,
        *,
        drop: tuple[str, ...] = (),
        core_extra: dict[str, Any] | None = None,
        pqc_extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """A floor for every benchmark function, as both shipped baselines have.

        The runner refuses a function with no floor, so a fixture naming one
        primitive now fails on that check before reaching the one a test is
        about.  Each test therefore starts from a complete baseline and makes
        exactly the one change it exercises, which is also what keeps each
        assertion pinned to a single check rather than to whichever of several
        happens to fire first.
        """
        core = {name: cls._entry() for name in br.BENCHMARK_FUNCTIONS if name not in drop}
        pqc = {name: cls._entry() for name in br.PQC_BENCHMARK_FUNCTIONS if name not in drop}
        core.update(core_extra or {})
        pqc.update(pqc_extra or {})
        return cls._baseline(core, pqc)

    def _run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        baseline: dict[str, Any],
        *,
        strict: bool,
        rate: float | None = 1000.0,
        skip: tuple[str, ...] = (),
    ) -> int:
        path = tmp_path / "baseline.json"
        path.write_text(json.dumps(baseline), encoding="utf-8")
        argv = ["benchmark_runner.py", "--baseline", str(path)]
        if strict:
            argv.append("--require-populated-baseline")
        monkeypatch.setattr(sys, "argv", argv)
        monkeypatch.setattr(
            br, "_measure_benchmark", lambda name, func: None if name in skip else rate
        )
        return br.main()

    def test_a_healthy_run_still_passes(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Non-vacuity: without this, every assertion below could pass on a
        ``main()`` that had simply become unable to return 0."""
        rc = self._run(monkeypatch, tmp_path, self._complete(), strict=True)
        assert rc == 0, "a measured, in-tolerance row must still exit 0"

    def test_a_baseline_naming_no_known_benchmark_is_fatal(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A rename leaves the floor in the JSON and unenforceable forever."""
        rc = self._run(
            monkeypatch,
            tmp_path,
            self._complete(core_extra={"renamed_ed25519_sign": self._entry()}),
            strict=False,
        )
        assert rc != 0, (
            "a baseline entry no benchmark function answers to is a floor that "
            "can never fire; the run skipped it and exited 0"
        )

    def test_it_is_fatal_without_the_strict_flag_too(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The rename case does not depend on how the run was invoked."""
        rc = self._run(
            monkeypatch,
            tmp_path,
            self._complete(pqc_extra={"renamed_kyber_keygen": self._entry()}),
            strict=False,
        )
        assert rc != 0

    def test_an_empty_baseline_is_fatal(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Nothing requested, nothing measured, nothing compared."""
        rc = self._run(monkeypatch, tmp_path, self._baseline({}, {}), strict=False)
        assert rc != 0, "a run that compared nothing against anything is not a pass"

    def test_an_unmeasured_primitive_is_fatal_under_the_strict_flag(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A ``None`` rate is the "primitive absent from this build" skip.

        One name skipped and every other one measured, so the only check that
        can fire is the strict-flag one.  This used to skip the only name in
        a one-entry baseline, which left nothing measured, so the run failed
        on the "no benchmark was measured" check instead and would have kept
        failing with the strict-flag check deleted.
        """
        name = next(iter(br.BENCHMARK_FUNCTIONS))
        rc = self._run(
            monkeypatch,
            tmp_path,
            self._complete(),
            strict=True,
            skip=(name,),
        )
        assert rc != 0, (
            "--require-populated-baseline is the CI invocation; a floor that was "
            "skipped there cannot fire and must not read as a pass"
        )

    def test_the_same_run_is_tolerated_without_the_flag(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A local build that knowingly covers less is still usable — but says so.

        This is the other half of the test above: without it, the strict-flag
        assertion would pass equally against a runner that rejected every
        unmeasured entry, which would make a developer build unusable.
        """
        rc = self._run(
            monkeypatch,
            tmp_path,
            self._complete(),
            strict=False,
            rate=None,
        )
        assert rc != 0, "zero measured rows is fatal regardless of the flag"
        assert "NO BENCHMARK WAS MEASURED" in capsys.readouterr().out

    def test_a_partial_measurement_without_the_flag_only_notes_it(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """One measured and one skipped: usable locally, and reported."""
        skipped = list(br.BENCHMARK_FUNCTIONS)[1]
        rc = self._run(monkeypatch, tmp_path, self._complete(), strict=False, skip=(skipped,))
        out = capsys.readouterr().out
        assert rc == 0, "one good row on a partial build is a usable local run"
        assert (
            skipped in out and "not measured" in out
        ), "a skipped floor must be named, or the run silently covers less than it claims"

    @pytest.mark.parametrize(
        "dropped", [next(iter(br.BENCHMARK_FUNCTIONS)), next(iter(br.PQC_BENCHMARK_FUNCTIONS))]
    )
    @pytest.mark.parametrize("strict", [False, True])
    def test_a_benchmark_with_no_floor_is_fatal(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        dropped: str,
        strict: bool,
    ) -> None:
        """Deleting a floor must not retire the gate while the benchmark lives.

        The loops ``continue`` past a function the baseline does not name, and
        the coverage checks only looked from the baseline towards the
        functions.  Reproduced before the fix with the shipped baseline.json
        minus ``ed25519_sign``, under ``--require-populated-baseline``: 19
        measured, 19 passed, exit 0, signing never measured.
        """
        rc = self._run(monkeypatch, tmp_path, self._complete(drop=(dropped,)), strict=strict)
        out = capsys.readouterr().out
        assert rc != 0, (
            f"{dropped} has a benchmark function and no floor, so the run never "
            f"measured it and still exited 0"
        )
        assert "NO FLOOR" in out and dropped in out, "the run must name what it did not gate"

    def test_every_benchmark_function_has_a_floor_in_both_shipped_baselines(self) -> None:
        """The check above is what CI runs; this is the standing state of the tree."""
        for filename in ("baseline.json", "arm-baseline.json"):
            doc = json.loads((REPO_ROOT / "benchmarks" / filename).read_text(encoding="utf-8"))
            for section, table in (
                ("benchmarks", br.BENCHMARK_FUNCTIONS),
                ("pqc_benchmarks", br.PQC_BENCHMARK_FUNCTIONS),
            ):
                missing = sorted(set(table) - set(doc.get(section, {})))
                assert not missing, (
                    f"{filename} [{section}] has no floor for {missing}; the runner "
                    f"would never measure them"
                )

    def test_the_dispatch_tables_are_module_level_and_populated(self) -> None:
        """The coverage check reads them; empty tables would make it vacuous."""
        assert len(br.BENCHMARK_FUNCTIONS) >= 8
        assert len(br.PQC_BENCHMARK_FUNCTIONS) >= 8
        overlap = set(br.BENCHMARK_FUNCTIONS) & set(br.PQC_BENCHMARK_FUNCTIONS)
        assert not overlap, f"a name in both tables is ambiguous: {sorted(overlap)}"

    def test_every_shipped_baseline_name_has_a_benchmark_behind_it(self) -> None:
        """The check above is what CI runs; this is the standing state of the tree."""
        runnable = set(br.BENCHMARK_FUNCTIONS) | set(br.PQC_BENCHMARK_FUNCTIONS)
        for name in ("baseline.json", "arm-baseline.json"):
            doc = json.loads((REPO_ROOT / "benchmarks" / name).read_text(encoding="utf-8"))
            requested = set(doc.get("benchmarks", {})) | set(doc.get("pqc_benchmarks", {}))
            assert requested, f"{name} names no benchmarks at all"
            assert not (requested - runnable), (
                f"{name} names {sorted(requested - runnable)}, which no benchmark "
                f"function answers to — those floors cannot fire"
            )


class TestJustificationMustAccountForTheChange:
    """A floor change is justified by text that explains *that* change.

    The guard used to concatenate every commit message on the branch that
    touched a baseline JSON and scan the blob for "a name, a number, a runner"
    anywhere in it.  On a long branch that is unfalsifiable, and measured on
    this one it already was: 25 commits, 86,892 bytes of accumulated message
    text, already containing a measurement, a runner token, and all 19
    primitive names before any new commit was written.

    Demonstrated end to end against the real branch — a commit whose entire
    message was ``wip``, halving ``ed25519_sign``'s floor, passed with an empty
    PR body and **exit 0**, the guard reporting that "every changed baseline is
    named, a measurement value is cited, and a CI runner is identified".  All
    of it came from text written for unrelated changes.

    Each change is now attributed to the commit that last wrote that number.
    "Last", not "any": an earlier commit justified the value it wrote, and a
    later commit moving the same floor is a new claim needing its own evidence.
    That distinction is not theoretical — the first version of this fix used
    ``any`` and the ``wip`` commit still passed, riding on the recalibration
    commit that had set the previous value.
    """

    JUSTIFIED = "recalibrate: ed25519_sign measured at 53885 ops/sec on ubuntu-latest"

    @staticmethod
    def _git(repo: Path, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=repo, capture_output=True, text=True, check=True
        ).stdout

    def _repo(self, tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "benchmarks").mkdir(parents=True)
        self._git(repo.parent, "init", "-q", "repo")
        self._git(repo, "config", "user.email", "t@example.com")
        self._git(repo, "config", "user.name", "t")
        return repo

    def _write(self, repo: Path, value: float) -> None:
        (repo / "benchmarks" / "baseline.json").write_text(
            json.dumps(
                {
                    "metadata": {},
                    "thresholds": {"regression_threshold_percent": 10},
                    "benchmarks": {"ed25519_sign": {"description": "d", "baseline_value": value}},
                    "pqc_benchmarks": {},
                }
            ),
            encoding="utf-8",
        )

    def _commit(self, repo: Path, value: float, message: str) -> None:
        self._write(repo, value)
        self._git(repo, "add", "-A")
        self._git(repo, "commit", "-q", "-m", message)

    def _run(self, repo: Path, pr_body: str = "") -> int:
        script = REPO_ROOT / "benchmarks" / "check_baseline_justification.py"
        base = self._git(repo, "rev-parse", "HEAD~1").strip()
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--base-ref",
                base,
                "--head-ref",
                "HEAD",
                "--pr-body",
                pr_body,
            ],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        return proc.returncode

    def test_a_justified_change_passes(self, tmp_path: Path) -> None:
        """Non-vacuity: without this, every failure below could be the guard
        having become unable to pass anything at all."""
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 53885, self.JUSTIFIED)
        assert self._run(repo) == 0

    def test_an_unjustified_change_fails(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 53885, "wip")
        assert self._run(repo) == 1

    def test_a_later_commit_cannot_ride_on_an_earlier_justification(self, tmp_path: Path) -> None:
        """The exact shape the branch exhibited, and what ``any`` got wrong."""
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 53885, self.JUSTIFIED)
        self._commit(repo, 26942, "wip")
        base = self._git(repo, "rev-parse", "HEAD~2").strip()
        script = REPO_ROOT / "benchmarks" / "check_baseline_justification.py"
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--base-ref",
                base,
                "--head-ref",
                "HEAD",
                "--pr-body",
                "",
            ],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 1, (
            "the halving commit rode on the earlier recalibration's "
            "justification; a floor moved again is a new claim"
        )
        assert "ed25519_sign" in proc.stderr

    def test_another_commits_message_does_not_justify_this_change(self, tmp_path: Path) -> None:
        """Justification from a sibling commit is what made the guard vacuous."""
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        # A commit that says all the right words but moves nothing...
        (repo / "notes.txt").write_text("x", encoding="utf-8")
        self._git(repo, "add", "-A")
        self._git(repo, "commit", "-q", "-m", self.JUSTIFIED)
        # ...and the commit that actually moves the floor, saying nothing.
        self._commit(repo, 53885, "wip")
        base = self._git(repo, "rev-parse", "HEAD~2").strip()
        script = REPO_ROOT / "benchmarks" / "check_baseline_justification.py"
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--base-ref",
                base,
                "--head-ref",
                "HEAD",
                "--pr-body",
                "",
            ],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 1

    def test_the_pr_body_still_justifies(self, tmp_path: Path) -> None:
        """The documented escape hatch: a body written for THIS pull request."""
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 53885, "wip")
        assert self._run(repo, pr_body=self.JUSTIFIED) == 0

    def test_all_three_requirements_must_share_one_text(self, tmp_path: Path) -> None:
        """A name here and a number there is not a line-item justification."""
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 53885, "ed25519_sign was re-measured")  # no number, no runner
        assert self._run(repo) == 1
        assert self._run(repo, pr_body="53885 ops/sec on ubuntu-latest") == 1, (
            "splitting the name from the number and runner across two texts is "
            "the blend the attributed check exists to refuse"
        )

    # ---- a LOWERED floor must be supported by the number it cites ----------
    #
    # Measured before these rules: "wip: ed25519_sign 999999 ops/sec on x86_64"
    # justified a 10x cut.  Name, unit, runner token: all present, none of them
    # bearing on the value written.

    CUT_OK = (
        "trim: ed25519_sign measured at 31,900 ops/sec on ubuntu-latest, "
        "benchmark-regression run 34084425292"
    )

    def test_a_cut_whose_cited_number_does_not_bracket_the_floors_fails(
        self, tmp_path: Path
    ) -> None:
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 3300, "wip: ed25519_sign 999999 ops/sec on x86_64 run 34084425292")
        assert self._run(repo) == 1

    def test_a_cut_needs_a_ci_run_or_job_id(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 31000, "trim: ed25519_sign measured at 31,900 ops/sec on ubuntu-latest")
        assert self._run(repo) == 1

    def test_a_small_cut_with_a_bracketing_number_and_a_run_id_passes(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 31000, self.CUT_OK)
        assert self._run(repo) == 0

    def test_a_deep_cut_must_say_recalibration(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        deep = "ed25519_sign measured at 20,000 ops/sec on ubuntu-latest, run 34084425292"
        self._commit(repo, 19000, deep)
        assert self._run(repo) == 1
        self._commit(repo, 18000, "RECALIBRATION: " + deep.replace("20,000", "18,500"))
        # The last commit is the one that stands; it names the marker.
        assert self._run(repo) == 0

    def test_a_raised_floor_keeps_the_three_token_rule(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 53885, self.JUSTIFIED)  # no run id: fine, the gate got stricter
        assert self._run(repo) == 0

    def test_an_unchanged_baseline_still_needs_nothing(self, tmp_path: Path) -> None:
        """A commit that touches the file without moving a floor is not a claim."""
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._write(repo, 33000)
        (repo / "benchmarks" / "baseline.json").write_text(
            (repo / "benchmarks" / "baseline.json").read_text(encoding="utf-8") + "\n",
            encoding="utf-8",
        )
        self._git(repo, "add", "-A")
        self._git(repo, "commit", "-q", "-m", "whitespace")
        assert self._run(repo) == 0

    # ---- a DELETED floor is the deepest cut there is ------------------------
    #
    # Reproduced before these rules: deleting `ed25519_sign` from the JSON
    # reached the guard as `38811 -> None` and `45 -> None`, not two numbers,
    # so only the three-token rule applied, and this message passed with no
    # run id and no RECALIBRATION.  The runner then skipped the function for
    # good and every run stayed green.

    REMOVAL = "drop ed25519_sign and its tolerance_percent: 38,811 ops/sec on ubuntu-latest"
    #: Every rule a lowered floor must meet, met.  It must still not carry a
    #: removal whose benchmark lives on: no measurement supports "never
    #: measure this".
    REMOVAL_WITH_EVERYTHING = (
        "RECALIBRATION: drop ed25519_sign and its tolerance_percent, measured at "
        "30,000 ops/sec on ubuntu-latest, benchmark-regression run 34084425292"
    )

    TOLERANCE_KEY_DELETED = (
        "tidy: ed25519_sign tolerance_percent inherits the default, 38,811 ops/sec on x86_64"
    )

    @staticmethod
    def _entry(value: float, tolerance: float | None = 45) -> dict[str, Any]:
        entry: dict[str, Any] = {"description": "d", "baseline_value": value}
        if tolerance is not None:
            entry["tolerance_percent"] = tolerance
        return entry

    @staticmethod
    def _write_doc(repo: Path, entries: dict[str, Any], threshold: float = 10) -> None:
        (repo / "benchmarks" / "baseline.json").write_text(
            json.dumps(
                {
                    "metadata": {},
                    "thresholds": {"regression_threshold_percent": threshold},
                    "benchmarks": entries,
                    "pqc_benchmarks": {},
                }
            ),
            encoding="utf-8",
        )

    @staticmethod
    def _write_runner(repo: Path, names: list[str]) -> None:
        """A runner whose tables name ``names``.  Parsed by the guard, never run."""
        rows = "".join(f'    "{name}": run_{name},\n' for name in names)
        (repo / "benchmarks" / "benchmark_runner.py").write_text(
            "BENCHMARK_FUNCTIONS: dict[str, object] = {\n"
            + rows
            + "}\n\nPQC_BENCHMARK_FUNCTIONS: dict[str, object] = {}\n",
            encoding="utf-8",
        )

    def _commit_all(self, repo: Path, message: str) -> None:
        self._git(repo, "add", "-A")
        self._git(repo, "commit", "-q", "-m", message)

    def _removal_repo(self, tmp_path: Path) -> Path:
        repo = self._repo(tmp_path)
        self._write_doc(
            repo, {"ed25519_sign": self._entry(38811), "ed25519_verify": self._entry(20000)}
        )
        self._write_runner(repo, ["ed25519_sign", "ed25519_verify"])
        self._commit_all(repo, "seed")
        return repo

    def test_deleting_a_live_benchmarks_floor_is_refused(self, tmp_path: Path) -> None:
        repo = self._removal_repo(tmp_path)
        self._write_doc(repo, {"ed25519_verify": self._entry(20000)})
        self._commit_all(repo, self.REMOVAL)
        assert self._run(repo) == 1, (
            "the benchmark still exists, so deleting its floor retires its gate; "
            "the three-token message used to be enough"
        )
        assert self._run(repo, pr_body=self.REMOVAL_WITH_EVERYTHING) == 1, (
            "no text carries a removal while the benchmark lives, however "
            "complete: the remedy is to keep the floor or retire the function"
        )

    def test_a_floor_retired_with_its_benchmark_keeps_the_three_token_rule(
        self, tmp_path: Path
    ) -> None:
        """Non-vacuity: a genuine retirement is still possible, and still named."""
        repo = self._removal_repo(tmp_path)
        self._write_doc(repo, {"ed25519_verify": self._entry(20000)})
        self._write_runner(repo, ["ed25519_verify"])
        self._commit_all(repo, self.REMOVAL)
        assert self._run(repo) == 0

        silent = self._removal_repo(tmp_path / "silent")
        self._write_doc(silent, {"ed25519_verify": self._entry(20000)})
        self._write_runner(silent, ["ed25519_verify"])
        self._commit_all(silent, "wip")
        assert self._run(silent) == 1, "a retirement still has to be a line item"

    def test_a_removal_is_refused_when_the_runner_cannot_be_read(self, tmp_path: Path) -> None:
        """An unanswerable "is the benchmark gone?" refuses rather than waves through."""
        repo = self._removal_repo(tmp_path)
        self._write_doc(repo, {"ed25519_verify": self._entry(20000)})
        (repo / "benchmarks" / "benchmark_runner.py").unlink()
        self._commit_all(repo, self.REMOVAL)
        assert self._run(repo) == 1

    def test_deleting_the_tolerance_key_is_judged_by_the_fallback_it_gets(
        self, tmp_path: Path
    ) -> None:
        """``tolerance_percent: 5`` deleted under a 45% default is a 5 -> 45 raise.

        The runner applies ``thresholds.regression_threshold_percent`` to an
        entry with no ``tolerance_percent``, so the deletion lowers the
        effective floor exactly as editing the number to 45 would.  Read
        literally it was ``5 -> None`` and needed only the three-token rule.

        The property is enforced twice, so this pins the property rather than
        either rule (measured by mutation): without the fallback resolution the
        literal ``5 -> None`` is refused as a removal; without both, it passes.
        The test below is the one the fallback alone carries -- unresolved, a
        deletion that TIGHTENS the gate is refused as a removal too.
        """
        repo = self._repo(tmp_path)
        self._write_doc(repo, {"ed25519_sign": self._entry(38811, tolerance=5)}, threshold=45)
        self._write_runner(repo, ["ed25519_sign"])
        self._commit_all(repo, "seed")
        self._write_doc(repo, {"ed25519_sign": self._entry(38811, tolerance=None)}, threshold=45)
        self._commit_all(repo, self.TOLERANCE_KEY_DELETED)
        assert self._run(repo) == 1

    def test_deleting_the_tolerance_key_toward_a_stricter_default_stays_cheap(
        self, tmp_path: Path
    ) -> None:
        """Non-vacuity: 45 -> the 10% default tightens the gate, so three tokens do."""
        repo = self._repo(tmp_path)
        self._write_doc(repo, {"ed25519_sign": self._entry(38811, tolerance=45)}, threshold=10)
        self._write_runner(repo, ["ed25519_sign"])
        self._commit_all(repo, "seed")
        self._write_doc(repo, {"ed25519_sign": self._entry(38811, tolerance=None)}, threshold=10)
        self._commit_all(repo, self.TOLERANCE_KEY_DELETED)
        assert self._run(repo) == 0

    def test_the_replaced_algorithm_would_have_passed_the_same_history(
        self, tmp_path: Path
    ) -> None:
        """The two algorithms, side by side, on one repository.

        The old one is reproduced here rather than described: concatenate every
        commit message in ``base..head`` that touched a baseline JSON, then look
        for a name, a number and a runner token anywhere in the blob.  That is
        what shipped, and it calls this history justified.  The guard now
        rejects it.  Without this test the class above would pin the new
        behaviour without recording what it replaced, and the next person to
        find the concatenation "simpler" has no evidence in front of them.
        """
        repo = self._repo(tmp_path)
        self._commit(repo, 33000, "seed")
        self._commit(repo, 53885, self.JUSTIFIED)
        self._commit(repo, 26942, "wip")
        base = self._git(repo, "rev-parse", "HEAD~2").strip()

        import benchmarks.check_baseline_justification as guard

        blob = subprocess.run(
            ["git", "log", f"{base}..HEAD", "--pretty=format:%B", "--", "benchmarks/baseline.json"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        old_verdict = (
            "ed25519_sign" in blob
            and bool(guard._MEASUREMENT_RE.search(blob))
            and any(t in blob.lower() for t in guard._RUNNER_TOKENS)
        )
        assert old_verdict, (
            "the reproduction of the old algorithm no longer accepts this "
            "history, so the comparison below proves nothing — fix the "
            "reproduction, not the assertion"
        )

        script = REPO_ROOT / "benchmarks" / "check_baseline_justification.py"
        proc = subprocess.run(
            [
                sys.executable,
                str(script),
                "--base-ref",
                base,
                "--head-ref",
                "HEAD",
                "--pr-body",
                "",
            ],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 1, (
            "same history, same repository: the blob scan calls it justified "
            "and the attributed check must not"
        )


class TestExpandedSignRowMeasuresTheExpandedPath:
    def test_the_timed_body_signs_through_the_loaded_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The row exists to measure ``Ed25519SigningKey.sign``; a body that
        loaded the key inside the timed operation, or signed through the
        per-call path, would report a different number under the same name."""
        import ama_cryptography.pqc_backends as pb

        calls: list[str] = []
        real_sign = pb.Ed25519SigningKey.sign
        real_init = pb.Ed25519SigningKey.__init__

        def counting_sign(self: Any, message: Any) -> bytes:
            calls.append("sign")
            return real_sign(self, message)

        def counting_init(self: Any, secret_key: Any) -> None:
            calls.append("load")
            real_init(self, secret_key)

        def run_once(operation: Any, iterations: int) -> float:
            calls.append("timed:start")
            operation()
            calls.append("timed:end")
            return 1.0

        monkeypatch.setattr(pb.Ed25519SigningKey, "sign", counting_sign)
        monkeypatch.setattr(pb.Ed25519SigningKey, "__init__", counting_init)
        monkeypatch.setattr(br, "benchmark_operation", run_once)
        assert br.run_ed25519_sign_expanded_benchmark(iterations=1) == 1.0
        # The pairwise test at load signs once through the key; that sign
        # precedes the timed window, which holds exactly one signature.
        assert calls[-3:] == ["timed:start", "sign", "timed:end"]
        assert "load" in calls[: calls.index("timed:start")]


class TestPythonBindingsSummaryReadsWhatWasImported:
    def test_reports_the_imported_bindings_by_name(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from ama_cryptography._build_sign import _BINDING_STEMS

        for stem in _BINDING_STEMS:
            monkeypatch.delitem(sys.modules, f"ama_cryptography.{stem}", raising=False)
        monkeypatch.setitem(sys.modules, f"ama_cryptography.{_BINDING_STEMS[0]}", object())
        summary = br._python_bindings_summary()
        assert (
            summary == f"1 of {len(_BINDING_STEMS)} compiled bindings imported: {_BINDING_STEMS[0]}"
        )

    def test_reports_the_ctypes_path_when_none_was_imported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from ama_cryptography._build_sign import _BINDING_STEMS

        for stem in _BINDING_STEMS:
            monkeypatch.delitem(sys.modules, f"ama_cryptography.{stem}", raising=False)
        summary = br._python_bindings_summary()
        assert summary.startswith(f"none of the {len(_BINDING_STEMS)} compiled bindings imported")
        assert "ctypes path" in summary

    def test_a_file_on_disk_is_not_evidence(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A binding that exists but was never imported is not counted."""
        from ama_cryptography._build_sign import _BINDING_STEMS

        for stem in _BINDING_STEMS:
            monkeypatch.delitem(sys.modules, f"ama_cryptography.{stem}", raising=False)
        assert _BINDING_STEMS[0] not in br._python_bindings_summary()


# The sabotages below break the FIXTURE, never the library: a keypair whose
# public half belongs to another keypair, a public key that is another point,
# a package field that no longer matches.  Patching a signer instead would also
# reach the keygen's pairwise-consistency test, which calls the same module
# attribute — and a failed pairwise test puts the whole module into its FIPS
# error state for the rest of the process (INVARIANT-39/41).


def _mismatched_pair(generate: Callable[[], Any], public: str, secret: str) -> Any:
    """A keypair object whose public half is another keypair's."""
    import types

    ours, theirs = generate(), generate()
    return types.SimpleNamespace(**{public: getattr(theirs, public), secret: getattr(ours, secret)})


def _sabotage_ed25519(monkeypatch: pytest.MonkeyPatch) -> None:
    import ama_cryptography.legacy_compat as lc

    real = lc.generate_ed25519_keypair
    monkeypatch.setattr(
        lc,
        "generate_ed25519_keypair",
        lambda: _mismatched_pair(real, "public_key", "private_key"),
    )


def _sabotage_dilithium(monkeypatch: pytest.MonkeyPatch) -> None:
    import ama_cryptography.pqc_backends as pb

    real = pb.generate_dilithium_keypair
    monkeypatch.setattr(
        pb,
        "generate_dilithium_keypair",
        lambda: _mismatched_pair(real, "public_key", "secret_key"),
    )


def _sabotage_secp256k1(monkeypatch: pytest.MonkeyPatch) -> None:
    """A valid curve point that is not the signer's key: (x, p - y)."""
    real = br._secp256k1_uncompressed_pubkey

    def negated(privkey: bytes) -> bytes:
        point = real(privkey)
        y = int.from_bytes(point[32:], "big")
        return point[:32] + (br._SECP256K1_P - y).to_bytes(32, "big")

    monkeypatch.setattr(br, "_secp256k1_uncompressed_pubkey", negated)


def _sabotage_package(monkeypatch: pytest.MonkeyPatch) -> None:
    """The package's recorded content hash no longer matches its content."""
    import dataclasses

    import ama_cryptography.crypto_api as api

    real_create = api.create_crypto_package

    def tampered(content: bytes, config: Any) -> Any:
        package = real_create(content, config)
        return dataclasses.replace(package, content_hash="00" * 32)

    monkeypatch.setattr(api, "create_crypto_package", tampered)


_VERIFY_ROWS: list[tuple[str, Callable[..., Any], Callable[[pytest.MonkeyPatch], None]]] = [
    ("ed25519_verify", br.run_ed25519_verify_benchmark, _sabotage_ed25519),
    ("dilithium_verify", br.run_dilithium_verify_benchmark, _sabotage_dilithium),
    ("secp256k1_ecdsa_verify", br.run_secp256k1_ecdsa_verify_benchmark, _sabotage_secp256k1),
    ("full_package_verify", br.run_full_package_verify_benchmark, _sabotage_package),
]


class TestVerifyRowsRefuseAFixtureTheyReject:
    """A verify row must not time a verifier that rejects its own fixture.

    Every verifier the runner times returns its verdict and does not raise, and
    the rows discarded it — the secp256k1 row's "probe confirms the fixture
    verifies" included.  A change that made a verifier reject EARLY therefore
    left the row timing the reject path, faster than a verification, so the
    floor passed.  Each case below breaks the fixture the way a real defect
    would (a signature, a public key, a package field) and requires the row to
    raise instead of returning a number; the dilithium and secp256k1 rows also
    prove the refusal is not swallowed by their "primitive absent" skip.
    """

    @pytest.mark.parametrize(
        "row,func,sabotage", _VERIFY_ROWS, ids=[row for row, _f, _s in _VERIFY_ROWS]
    )
    def test_a_rejected_fixture_ends_the_row(
        self,
        monkeypatch: pytest.MonkeyPatch,
        row: str,
        func: Callable[..., Any],
        sabotage: Callable[[pytest.MonkeyPatch], None],
    ) -> None:
        timed: list[int] = []

        def timer(op: Any, *_a: Any, **_k: Any) -> float:
            timed.append(1)
            return 12345.0

        monkeypatch.setattr(br, "benchmark_operation", timer)
        sabotage(monkeypatch)
        with pytest.raises(br.BenchmarkFixtureRejectedError, match=row):
            func()
        assert not timed, f"{row} reached the timer with a fixture its verifier rejects"

    @pytest.mark.parametrize(
        "row,func,sabotage", _VERIFY_ROWS, ids=[row for row, _f, _s in _VERIFY_ROWS]
    )
    def test_a_sound_fixture_is_still_timed(
        self,
        monkeypatch: pytest.MonkeyPatch,
        row: str,
        func: Callable[..., Any],
        sabotage: Callable[[pytest.MonkeyPatch], None],
    ) -> None:
        """Non-vacuity: the check must not fire on the fixture the row really uses."""
        monkeypatch.setattr(br, "benchmark_operation", lambda op, *a, **k: 12345.0)
        assert func() == 12345.0, f"{row} refused its own sound fixture"

    def test_a_truthy_non_bool_verdict_is_not_trusted(self) -> None:
        for verdict in (1, "True", [True], None, False):
            with pytest.raises(br.BenchmarkFixtureRejectedError):
                br._require_accepted(verdict, "row")
        br._require_accepted(True, "row")

    def test_the_refusal_fails_the_run_instead_of_skipping_the_row(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Through main(): exit 2 with the cause named, not a skipped floor."""
        _sabotage_dilithium(monkeypatch)
        monkeypatch.setattr(br, "benchmark_operation", lambda op, *a, **k: 12345.0)
        monkeypatch.setattr(br, "capture_dispatch_report", lambda: "stub")
        monkeypatch.setattr(br, "_DISPATCH_REPORT", None)
        monkeypatch.setattr(br, "_TREE_STATE", None)
        path = tmp_path / "baseline.json"
        path.write_text(
            json.dumps(
                {
                    "metadata": {"runner_cpu_class": "x86_64"},
                    "thresholds": {"regression_threshold_percent": 10},
                    "benchmarks": {},
                    "pqc_benchmarks": {
                        "dilithium_verify": {
                            "description": "synthetic",
                            "baseline_value": 1000.0,
                            "tolerance_percent": 15,
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(sys, "argv", ["benchmark_runner.py", "--baseline", str(path)])
        assert br.main() == 2
        out = capsys.readouterr().out
        assert "dilithium_verify: the verifier returned False" in out


class TestEverySkipNamesItsCause:
    """The unmeasured-floor report prints what each benchmark recorded.

    The three ML-DSA benchmarks ended ``except (ImportError, Exception):
    return None`` without calling ``_unavailable``, and ``main()`` printed
    "skipped — the primitive is absent from this build" for every unmeasured
    name — the misdiagnosis ``_unavailable`` was written to remove.
    """

    @pytest.mark.parametrize(
        "func",
        [
            br.run_dilithium_keygen_benchmark,
            br.run_dilithium_sign_benchmark,
            br.run_dilithium_verify_benchmark,
        ],
        ids=["keygen", "sign", "verify"],
    )
    def test_a_raising_ml_dsa_binding_is_recorded(
        self, monkeypatch: pytest.MonkeyPatch, func: Callable[..., Any]
    ) -> None:
        import ama_cryptography.pqc_backends as pb

        def boom(*_a: Any, **_k: Any) -> Any:
            raise RuntimeError("binding exploded")

        monkeypatch.setattr(pb, "generate_dilithium_keypair", boom)
        monkeypatch.setattr(br, "_LAST_UNAVAILABLE", None)
        assert func() is None
        assert br._unavailable_reason() == "RuntimeError: binding exploded"

    @pytest.mark.parametrize(
        "func,flag",
        [
            (br.run_dilithium_keygen_benchmark, "DILITHIUM_AVAILABLE"),
            (br.run_dilithium_sign_benchmark, "DILITHIUM_AVAILABLE"),
            (br.run_dilithium_verify_benchmark, "DILITHIUM_AVAILABLE"),
            (br.run_kyber_keygen_benchmark, "KYBER_AVAILABLE"),
            (br.run_kyber_encapsulate_benchmark, "KYBER_AVAILABLE"),
            (br.run_secp256k1_ecdsa_sign_benchmark, "_SECP256K1_NATIVE_AVAILABLE"),
            (br.run_secp256k1_ecdsa_verify_benchmark, "_SECP256K1_NATIVE_AVAILABLE"),
            (br.run_x25519_batch4_benchmark, "_X25519_NATIVE_AVAILABLE"),
        ],
    )
    def test_a_backend_flag_that_reads_false_is_named(
        self, monkeypatch: pytest.MonkeyPatch, func: Callable[..., Any], flag: str
    ) -> None:
        import ama_cryptography.pqc_backends as pb

        monkeypatch.setattr(pb, flag, False)
        monkeypatch.setattr(br, "_LAST_UNAVAILABLE", None)
        assert func() is None
        assert flag in br._unavailable_reason()

    def test_the_strict_report_prints_each_recorded_cause(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """An under-sampled row is reported as under-sampled, not as absent."""
        cause = "benchmark_operation completed 1 of 3 full-window batches"

        def undersampled() -> None:
            br._unavailable(RuntimeError(cause))
            return None

        measured = next(iter(br.BENCHMARK_FUNCTIONS))
        # Exactly the rows the synthetic baseline floors: main() refuses a run
        # in which a benchmark function has no floor.
        monkeypatch.setattr(br, "BENCHMARK_FUNCTIONS", {measured: lambda: 1000.0})
        monkeypatch.setattr(br, "PQC_BENCHMARK_FUNCTIONS", {"dilithium_sign": undersampled})
        monkeypatch.setattr(br, "capture_dispatch_report", lambda: "stub")
        monkeypatch.setattr(br, "_DISPATCH_REPORT", None)
        monkeypatch.setattr(br, "_TREE_STATE", None)
        entry = {"description": "synthetic", "baseline_value": 1000.0, "tolerance_percent": 15}
        path = tmp_path / "baseline.json"
        path.write_text(
            json.dumps(
                {
                    "metadata": {"runner_cpu_class": "x86_64"},
                    "thresholds": {"regression_threshold_percent": 10},
                    "benchmarks": {measured: entry},
                    "pqc_benchmarks": {"dilithium_sign": entry},
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(
            sys,
            "argv",
            ["benchmark_runner.py", "--baseline", str(path), "--require-populated-baseline"],
        )
        assert br.main() == 2
        out = capsys.readouterr().out
        assert f"dilithium_sign: skipped — RuntimeError: {cause}" in out
        assert "absent from this build" not in out


class TestTheTreeRowNeverClaimsAnUninspectedTree:
    """``tree: clean`` must mean git looked and found nothing.

    ``_git`` returned ``text or "unknown"`` without reading the exit status, so
    a failed query and a clean tree were the same value, and
    ``capture_tree_state`` read both as "not dirty".  Run from a directory that
    is not a checkout — which is how the wheel-only CI lane runs the runner —
    the record said ``"commit": "unknown"`` beside ``"tree": "clean"``.
    """

    def test_a_query_git_cannot_answer_reads_unknown_in_both_records(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Real git, pointed at a directory that is not a repository."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(br, "_REPO_ROOT", tmp_path, raising=False)
        state = br.capture_tree_state()
        monkeypatch.setattr(br, "_TREE_STATE", state)
        tree = dict(br._provenance())["Tree"]
        assert tree != "clean", "a tree nothing inspected was reported clean"
        assert tree.startswith("unknown")
        provenance = br.generate_report([])["provenance"]
        assert provenance["tree"] == tree
        assert provenance["commit"] == "unknown"

    def test_the_runner_inspects_its_own_repository_from_any_directory(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """The wheel-only lane's shape: cwd outside the checkout the runner is in."""
        monkeypatch.chdir(tmp_path)
        commit, dirty, _paths = br.capture_tree_state()
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        assert commit == head
        assert dirty is not None, "git status of the runner's own checkout was not read"

    def test_an_empty_status_is_still_clean(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Non-vacuity: success with no output is the clean answer."""

        class _Completed:
            def __init__(self, stdout: str) -> None:
                self.stdout = stdout
                self.returncode = 0

        monkeypatch.setattr(
            subprocess,
            "run",
            lambda argv, **_k: _Completed("" if argv[1] == "status" else "abc123\n"),
        )
        assert br.capture_tree_state() == ("abc123", False, ())
        assert br._tree_row(False, ()) == "clean"


class TestTheDispatchRowDescribesTheMeasuringProcess:
    """The Dispatch row is the measuring process's own dispatcher report.

    It was produced by a separate interpreter spawned after the measurements,
    which ran its own initialisation — and its own auto-tune — so the record
    published another process's wiring as the one the numbers ran on.
    """

    def test_the_row_is_this_processes_report_not_a_later_ones(self) -> None:
        """A process whose environment changes after it initialised.

        ``AMA_DISPATCH_ONLY`` is read once, at initialisation, and an
        unrecognised value leaves every kernel at its scalar fallback with an
        unconditional ``[AMA Dispatch] ERROR`` line.  The measuring process
        initialises with it set, then drops it: its own report still names it;
        a report produced afterwards by any other process cannot.
        """
        import os

        code = (
            "import json, os\n"
            "import benchmarks.benchmark_runner as br\n"
            "br._DISPATCH_REPORT = br.capture_dispatch_report()\n"
            "del os.environ['AMA_DISPATCH_ONLY']\n"
            "print('ROW=' + json.dumps(br.generate_report([])['provenance']['dispatch']))\n"
        )
        env = dict(os.environ)
        env.pop("AMA_DISPATCH_VERBOSE", None)
        env.update(
            AMA_DISPATCH_ONLY="not-a-real-slot",
            AMA_DISPATCH_NO_AUTOTUNE="1",
            PYTHONPATH=str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", ""),
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr[-2000:]
        rows = [line for line in proc.stdout.splitlines() if line.startswith("ROW=")]
        assert rows, proc.stdout[-2000:]
        row = json.loads(rows[-1][len("ROW=") :])
        assert "AMA_DISPATCH_ONLY='not-a-real-slot'" in row, row
        # The wiring lines exist only under AMA_DISPATCH_VERBOSE=1, which the
        # capture sets for the initialisation it observes (the ERROR line
        # above is unconditional, so it alone would not show that).
        assert "keccak_f1600 ->" in row, row
        # The capture hides nothing: what the window swallowed went back out.
        assert "[AMA Dispatch] ERROR: AMA_DISPATCH_ONLY='not-a-real-slot'" in proc.stderr

    def test_no_process_is_spawned_to_describe_the_wiring(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _no_children(*_a: Any, **_k: Any) -> Any:
            raise AssertionError("the Dispatch row spawned a process to re-probe the wiring")

        monkeypatch.setattr(br, "_DISPATCH_REPORT", "captured in-process")
        monkeypatch.setattr(br, "_TREE_STATE", ("a" * 40, False, ()))
        monkeypatch.setattr(subprocess, "run", _no_children)
        assert br.generate_report([])["provenance"]["dispatch"] == "captured in-process"
        monkeypatch.setattr(br, "_DISPATCH_REPORT", None)
        assert br._dispatch_wiring_summary().startswith("not captured")

    def test_an_already_initialised_dispatcher_is_reported_as_not_captured(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No report in the window means none — never a substitute."""
        import os

        import ama_cryptography.pqc_backends as pb

        pb.native_sha3_256(b"initialise the dispatcher in this process first")

        def _no_children(*_a: Any, **_k: Any) -> Any:
            raise AssertionError("capture_dispatch_report spawned a process")

        monkeypatch.setattr(subprocess, "run", _no_children)
        monkeypatch.delenv("AMA_DISPATCH_VERBOSE", raising=False)
        report = br.capture_dispatch_report()
        assert report.startswith("not captured"), report
        assert "AMA_DISPATCH_VERBOSE" not in os.environ, "the capture must restore the variable"

    def test_main_captures_before_the_first_measurement(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        events: list[str] = []

        def capture() -> str:
            events.append("capture")
            return "captured"

        def measure(name: str, func: Any) -> float:
            events.append(f"measure:{name}")
            return 1000.0

        monkeypatch.setattr(br, "capture_dispatch_report", capture)
        monkeypatch.setattr(br, "_measure_benchmark", measure)
        monkeypatch.setattr(br, "_DISPATCH_REPORT", None)
        monkeypatch.setattr(br, "_TREE_STATE", None)
        name = next(iter(br.BENCHMARK_FUNCTIONS))
        # Exactly the row the synthetic baseline floors (see above).
        monkeypatch.setattr(br, "BENCHMARK_FUNCTIONS", {name: br.BENCHMARK_FUNCTIONS[name]})
        monkeypatch.setattr(br, "PQC_BENCHMARK_FUNCTIONS", {})
        path = tmp_path / "baseline.json"
        path.write_text(
            json.dumps(
                {
                    "metadata": {"runner_cpu_class": "x86_64"},
                    "thresholds": {"regression_threshold_percent": 10},
                    "benchmarks": {
                        name: {
                            "description": "synthetic",
                            "baseline_value": 1000.0,
                            "tolerance_percent": 15,
                        }
                    },
                    "pqc_benchmarks": {},
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setattr(sys, "argv", ["benchmark_runner.py", "--baseline", str(path)])
        assert br.main() == 0
        assert events[0] == "capture", events
        assert br._DISPATCH_REPORT == "captured"


def test_every_extension_source_is_a_floored_path() -> None:
    """The floor-drift guard watches every source a shipped extension compiles.

    PIN: ``src/cython`` was absent from ``_FLOORED_CODE_PATHS`` while five
    floored rows ran through its bindings, so a binding change that cost
    hkdf_derive 13% (2026-10-08) needed no acknowledgement.  The sources are
    read from ``setup.py``'s ``Extension(sources=[...])`` calls, so a new
    binding outside the watched paths fails here rather than drifting unseen.
    """
    import ast

    import benchmarks.check_baseline_justification as guard

    repo_root = Path(__file__).resolve().parent.parent
    tree = ast.parse((repo_root / "setup.py").read_text(encoding="utf-8"))
    sources: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Extension":
            for keyword in node.keywords:
                if keyword.arg == "sources" and isinstance(keyword.value, ast.List):
                    sources.extend(
                        element.value
                        for element in keyword.value.elts
                        if isinstance(element, ast.Constant) and isinstance(element.value, str)
                    )
    assert sources, "no Extension(sources=[...]) found in setup.py"

    def floored(path: str) -> bool:
        return any(
            path == root or path.startswith(root.rstrip("/") + "/")
            for root in guard._FLOORED_CODE_PATHS
        )

    assert not [path for path in sources if not floored(path)], sources


# ---------------------------------------------------------------------------
# A measurement commit must be pinned by a ref that cannot be deleted in passing
# ---------------------------------------------------------------------------

#: Refs that outlive the branch a measurement was taken on: every tag, and main.
_PINNING_REFS = ("refs/tags", "refs/remotes/origin/main", "refs/heads/main")


def _pinning_refs_containing(commit: str) -> list[str]:
    """Tags and main refs whose history contains ``commit`` (empty if none)."""
    import benchmarks.check_baseline_justification as guard

    listed = guard._run_git(
        "for-each-ref", "--format=%(refname)", "--contains", commit, *_PINNING_REFS
    )
    return [line for line in listed.splitlines() if line.strip()]


@pytest.mark.requires_git_history
def test_every_calibration_commit_is_pinned_by_a_tag_or_main() -> None:
    """Every commit ``metadata.calibration_evidence.runs`` names is reachable
    from a tag or from ``main`` — not merely present in this checkout.

    Measured 2026-11-06: the five calibration commits of the 2026-08-14 passes
    were recorded on pull request #394's branch and squash-merged, so no branch
    ever reached them after that branch was deleted.  ``fetch-depth: 0`` fetches
    branches and tags, not ``refs/pull/*``, so the two history-dependent guards
    in this file and ``test_published_benchmark_artefacts_are_current.py`` went
    from passing (2026-10-12, branch still present) to failing (2026-11-06) on
    an unmodified ``main`` — an object that was reachable only through a
    deletable ref.  Each is now pinned by an annotated ``calibration/<date>/<pass>``
    tag, and this test refuses the next measurement recorded at an unpinned
    commit.  A commit reachable only from a feature branch fails here while that
    branch still exists, which is the moment it can still be fixed.
    """
    import benchmarks.check_baseline_justification as guard

    repo_root = Path(__file__).resolve().parent.parent
    seen: set[str] = set()
    for path in guard.ALL_BASELINE_PATHS:
        baseline = repo_root / path
        if not baseline.is_file():  # pragma: no cover - baseline absent
            pytest.skip(f"{path} is not present in the working tree")
        evidence = json.loads(baseline.read_text(encoding="utf-8"))["metadata"].get(
            "calibration_evidence", {}
        )
        for key, entry in sorted((evidence.get("runs") or {}).items()):
            match = guard._CALIBRATION_COMMIT_RE.search(str(entry))
            assert match is not None, f"{path}: runs.{key} names no commit: {entry!r}"
            commit = match.group(1)
            if commit in seen:
                continue
            seen.add(commit)
            try:
                refs = _pinning_refs_containing(commit)
            except subprocess.CalledProcessError:  # pragma: no cover - shallow clone
                pytest.skip(
                    f"calibration commit {commit} ({path} runs.{key}) is not in this checkout"
                )
            assert refs, (
                f"{path}: calibration commit {commit} (runs.{key}) is reachable from no tag and "
                "not from main. It is pinned only by a branch, which can be deleted — tag it "
                "(calibration/<recorded-date>/<pass>) so fetch-depth: 0 checkouts keep the object."
            )
    assert seen, "no calibration commits were found to check"
