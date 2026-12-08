# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""The framework self-check compares sigma with the threshold it enforces.

``equations.verify_mathematical_foundations`` reports whether each of the five
non-cryptographic frameworks holds.  Framework 4 is the constraint
``sigma_quadratic >= 0.96`` (``SIGMA_QUADRATIC_THRESHOLD``), and its self-check
compared against a literal ``0.9`` under the comment "slightly lower for
random E" -- so a sigma of 0.93, below the constraint the framework exists to
enforce, reported the framework as verified.

The sigma value is supplied here rather than computed, so what is under test
is the comparison and not the random perturbation inside
``initialize_ethical_matrix``.
"""

from __future__ import annotations

import pytest

import ama_cryptography.equations as eq
from ama_cryptography._numeric import Vec


@pytest.mark.parametrize(
    "sigma,expected",
    [(0.90, False), (0.93, False), (0.9599, False), (0.96, True), (4.2, True)],
)
def test_the_sigma_self_check_uses_the_enforced_threshold(
    monkeypatch: pytest.MonkeyPatch, sigma: float, expected: bool
) -> None:
    assert eq.SIGMA_QUADRATIC_THRESHOLD == 0.96
    monkeypatch.setattr(eq, "calculate_sigma_quadratic", lambda state, matrix: sigma)
    results = eq.verify_mathematical_foundations()
    assert results["sigma_quadratic"] is expected
    assert results["frameworks_ready"] is expected


def test_the_unpatched_self_check_passes_with_room_to_spare() -> None:
    """E is diag(phi^3) plus a small symmetric perturbation: sigma is near 4.24."""
    state = Vec([1.0, 1.0, 1.0, 1.0])
    sigmas = [
        eq.calculate_sigma_quadratic(state, eq.initialize_ethical_matrix(4)) for _ in range(200)
    ]
    assert min(sigmas) > 3.5
    assert eq.verify_mathematical_foundations()["sigma_quadratic"] is True
