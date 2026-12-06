# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""Negative controls for ``tools/check_documented_counts.py``.

The gate re-derives every count the documentation pins, on the argument that
"a documented number that has quietly gone wrong is worse than no number,
because a reader takes it as evidence". It was itself unpinned — mentioned in
prose by ``test_documented_examples.py`` and driven by nothing.

That mattered, and the way it mattered is the reason this module exists.
``docs/METRICS_REPORT.md`` carries two different file counts one table apart:
the Lines-of-Code table's ``Files`` column, and "Python test files under
``tests/`` matching the static regex". They are different measures — a raw glob
against a ``def test_`` match — that happened to print the same number. Only
the second was gated. When they diverged, the gated one stayed right and the
ungated one silently went stale, in the document that declares itself
authoritative and says "if a documented count and this report disagree, the
count is the bug". A row whose neighbour is checked reads as checked.

Both directions are pinned below: a wrong number must fail, a renamed row must
fail rather than silently stop being checked, and a correct tree must pass.
The last is not a formality — a checker that reports drift unconditionally is
as useless as one that never does, and rather more likely to be switched off.
"""

from __future__ import annotations

import importlib
import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_tool_module(name: str) -> ModuleType:
    """Import ``tools/<name>.py`` by path.

    Dynamic on purpose: ``tools/`` is not a package on ``sys.path``, so a static
    ``import`` would leave ``mypy --strict tests/`` with an unresolved module —
    which is also why the fuzz-count test below loads the registration gate this
    way rather than importing it.
    """
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    return _load_tool_module("check_documented_counts")


def _synthetic_repo(
    tool: ModuleType,
    tmp_path: Path,
    *,
    lib_py: int = 2,
    c_files: int = 3,
    test_files: int = 4,
    table_overrides: dict[str, int] | None = None,
    lines_overrides: dict[str, int] | None = None,
    composition_overrides: dict[str, int] | None = None,
) -> Path:
    """A miniature tree plus a METRICS_REPORT whose tables describe it.

    By default every gated figure is correct — rendered from the tool's own
    measurement functions — so each test states exactly the one lie it is
    checking rather than inheriting a pile of unrelated mismatches.  The
    report is written twice with an identical line count (a placeholder pass
    to fix the report's own contribution to the whole-project scope, then
    the measured pass), because the report is a tracked ``*.md`` and
    measures itself.
    """
    repo = tmp_path / "repo"
    (repo / "ama_cryptography").mkdir(parents=True)
    (repo / "src" / "c").mkdir(parents=True)
    (repo / "include").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)

    for i in range(lib_py):
        (repo / "ama_cryptography" / f"mod{i}.py").write_text("x = 1\n", encoding="utf-8")
    for i in range(c_files):
        (repo / "src" / "c" / f"file{i}.c").write_text("int x;\n", encoding="utf-8")
    (repo / "include" / "hdr.h").write_text("/* h */\n", encoding="utf-8")
    for i in range(test_files):
        (repo / "tests" / f"test_{i}.py").write_text("def test_a():\n    pass\n", encoding="utf-8")

    def _render(
        table: dict[str, tuple[int, int]],
        composition: dict[str, tuple[int, str]],
        json_lines: int,
    ) -> str:
        for label, files in (table_overrides or {}).items():
            table[label] = (files, table[label][1])
        for label, lines in (lines_overrides or {}).items():
            table[label] = (table[label][0], lines)
        for label, lines in (composition_overrides or {}).items():
            composition[label] = (lines, composition[label][1])
        rows = "\n".join(
            f"| {label} | {files} | {lines:,} |" for label, (files, lines) in table.items()
        )
        comp_rows = "\n".join(
            f"| {label} | {lines:,} | {pct} | x |" for label, (lines, pct) in composition.items()
        )
        return (
            "## Lines of Code\n\n| Scope | Files | Lines |\n|---|---:|---:|\n"
            + rows
            + "\n\n### Scope Composition\n\n"
            + "| Scope | Lines | % of whole | Paths |\n|---|---:|---:|---|\n"
            + comp_rows
            + f"\n\ncorpora ({json_lines:,} lines of `*.json` alone)\n"
        )

    report = repo / "docs" / "METRICS_REPORT.md"
    # Placeholder pass fixes the report's own line count; measured pass fills
    # the real numbers into a byte-different but line-identical document.
    report.write_text(
        _render(
            dict.fromkeys(tool._LOC_TABLE_ROWS, (0, 0)),
            dict.fromkeys(
                (
                    "Library (Python + C + headers)",
                    "Tests",
                    "Top-level Python",
                    "Cython",
                    "Everything else (remainder)",
                    "**Whole-project total**",
                ),
                (0, "0.0%"),
            ),
            0,
        ),
        encoding="utf-8",
    )
    report.write_text(
        _render(
            tool.measure_loc_table(repo),
            tool.measure_scope_composition(repo),
            tool.measure_tracked_json_lines(repo),
        ),
        encoding="utf-8",
    )
    return repo


class TestLocTableFileCounts:
    def test_a_correct_table_is_clean(self, tool: ModuleType, tmp_path: Path) -> None:
        """Non-vacuity for everything below."""
        repo = _synthetic_repo(tool, tmp_path)
        assert tool.check_loc_table_file_counts(repo) == []

    @pytest.mark.parametrize(
        "label",
        [
            "Library Python (`ama_cryptography/*.py`)",
            "Native C (`src/c/**/*.c`, `include/**/*.h`)",
            "Library total (Python + C + headers)",
            "Top-level Python (monitors, benchmarks, demos)",
            "Tests (`tests/**/*.py`)",
            "Cython (`*.pyx`, `*.pxd`)",
            "**Whole project** (source + docs + config)",
        ],
    )
    def test_every_gated_row_is_really_checked(
        self, tool: ModuleType, tmp_path: Path, label: str
    ) -> None:
        """One lie per run, so no row can be covered by another's failure."""
        repo = _synthetic_repo(tool, tmp_path, table_overrides={label: 999})
        problems = tool.check_loc_table_file_counts(repo)
        assert len(problems) == 1
        assert label in problems[0]

    @pytest.mark.parametrize(
        "label",
        [
            "Library Python (`ama_cryptography/*.py`)",
            "Native C (`src/c/**/*.c`, `include/**/*.h`)",
            "Library total (Python + C + headers)",
            "Top-level Python (monitors, benchmarks, demos)",
            "Tests (`tests/**/*.py`)",
            "Cython (`*.pyx`, `*.pxd`)",
            "**Whole project** (source + docs + config)",
        ],
    )
    def test_every_line_total_is_really_checked(
        self, tool: ModuleType, tmp_path: Path, label: str
    ) -> None:
        """The 4.0.0 gate checked only the Files column; the line totals then
        drifted within two days of being re-measured.  Every Lines cell is
        now a gated claim of its own."""
        repo = _synthetic_repo(tool, tmp_path, lines_overrides={label: 999_999})
        problems = tool.check_loc_table_file_counts(repo)
        assert len(problems) == 1
        assert label in problems[0] and "999,999" in problems[0]

    @pytest.mark.parametrize(
        "label",
        [
            "Library (Python + C + headers)",
            "Tests",
            "Everything else (remainder)",
            "**Whole-project total**",
        ],
    )
    def test_scope_composition_rows_are_checked(
        self, tool: ModuleType, tmp_path: Path, label: str
    ) -> None:
        repo = _synthetic_repo(tool, tmp_path, composition_overrides={label: 888_888})
        problems = tool.check_loc_table_file_counts(repo)
        assert problems, "a wrong Scope Composition line total passed the gate"
        assert any(label in p and "888,888" in p for p in problems)

    def test_a_legacy_uncounted_files_cell_is_a_failure(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """A ``—`` Files cell reads as 'not applicable' but means 'never
        measured'; the gate treats it as a wrong count, and the regenerator
        fills the real one."""
        repo = _synthetic_repo(tool, tmp_path)
        report = repo / "docs" / "METRICS_REPORT.md"
        text = report.read_text(encoding="utf-8")
        text = re.sub(
            r"\| Cython \(`\*\.pyx`, `\*\.pxd`\) \| \d+ \|",
            "| Cython (`*.pyx`, `*.pxd`) | — |",
            text,
        )
        report.write_text(text, encoding="utf-8")
        problems = tool.check_loc_table_file_counts(repo)
        assert any("Cython" in p and "— files" in p for p in problems)

    def test_a_renamed_row_fails_rather_than_stops_being_checked(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """The failure mode that produced this whole class of drift.

        A check that simply finds no match and moves on turns a reformatted
        document into a silently unverified one — which reads identically to a
        verified one in the CI log.
        """
        repo = _synthetic_repo(tool, tmp_path)
        report = repo / "docs" / "METRICS_REPORT.md"
        report.write_text(
            report.read_text(encoding="utf-8").replace(
                "| Tests (`tests/**/*.py`) |", "| Test suite |"
            ),
            encoding="utf-8",
        )
        problems = tool.check_loc_table_file_counts(repo)
        assert any("no LoC-table row found" in p for p in problems)

    def test_a_missing_report_is_a_failure(self, tool: ModuleType, tmp_path: Path) -> None:
        empty = tmp_path / "empty"
        empty.mkdir()
        assert tool.check_loc_table_file_counts(empty) != []

    def test_adding_an_untested_helper_file_still_moves_the_count(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """The exact divergence: a ``tests/`` file with no ``def test_`` in it.

        ``conftest.py`` and ``ref_keyformat.py`` are counted by the raw glob and
        not by the regex, which is why the two numbers must be measured
        separately rather than assumed equal.
        """
        repo = _synthetic_repo(tool, tmp_path)
        (repo / "tests" / "conftest.py").write_text("import pytest\n", encoding="utf-8")
        problems = tool.check_loc_table_file_counts(repo)
        assert any("Tests (`tests/**/*.py`)" in p for p in problems)


class TestBuildRewrittenFilesAreNotCounted:
    """``pip install -e .`` re-signs ``ama_cryptography/_integrity_signature.py``
    in place, and the re-signed artefact's length is not the committed one:
    the binding-digest dict is ``{}`` in a tree that has not built the binding
    extensions and one line per bound extension afterwards — six on a CI
    editable install.  Counting it made the LoC table a property of whether a
    build had run: every Windows lane at 7432e0d failed the gate with
    "says 38,195 ... measured 38202" (job 97221692001) while the same gate
    passed on a fresh checkout.  A file the build rewrites must not
    contribute to a statically pinned count.
    """

    def test_the_rewritten_artefact_does_not_move_the_measured_table(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = _synthetic_repo(tool, tmp_path)
        before = tool.measure_loc_table(repo)
        sig = repo / "ama_cryptography" / "_integrity_signature.py"
        # 52 lines, the size a six-binding re-sign produced in CI.
        sig.write_text("DIGEST = '00'\n" * 52, encoding="utf-8")
        after = tool.measure_loc_table(repo)
        assert after == before, (
            "a build-rewritten artefact moved the measured LoC table; the "
            "gate would fail after `pip install -e .` on any tree whose "
            "re-signed artefact differs in length from the committed one"
        )

    def test_the_exclusion_is_a_named_list_not_a_pattern(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """Only the named build-rewritten files are excluded.

        A sibling that merely looks related still counts — otherwise the
        exclusion would be a hole a rename could widen silently.
        """
        repo = _synthetic_repo(tool, tmp_path)
        for rel in tool._LOC_BUILD_REWRITTEN:
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x = 1\n", encoding="utf-8")
        sibling = repo / "ama_cryptography" / "_integrity_helper.py"
        sibling.write_text("x = 1\n", encoding="utf-8")

        tracked = set(tool._loc_tracked_files(repo))
        assert not tracked & tool._LOC_BUILD_REWRITTEN
        assert "ama_cryptography/_integrity_helper.py" in tracked


class TestAggregateTestCounts:
    def test_the_static_measure_ignores_files_without_a_test_function(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = _synthetic_repo(tool, tmp_path, test_files=4)
        (repo / "tests" / "conftest.py").write_text("import pytest\n", encoding="utf-8")
        functions, files = tool.measure_static_test_counts(repo)
        assert (functions, files) == (4, 4)

    def test_a_wrong_aggregate_claim_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = _synthetic_repo(tool, tmp_path, test_files=4)
        (repo / "OVERVIEW.md").write_text(
            "9,999 test functions across 42 Python test files.\n", encoding="utf-8"
        )
        problems = tool.check_aggregate_test_counts(repo)
        assert len(problems) == 2  # one for the function count, one for the file count

    def test_a_correct_aggregate_claim_passes(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = _synthetic_repo(tool, tmp_path, test_files=4)
        (repo / "OVERVIEW.md").write_text(
            "4 test functions across 4 Python test files.\n", encoding="utf-8"
        )
        assert tool.check_aggregate_test_counts(repo) == []

    def test_a_revision_history_row_is_not_treated_as_a_live_claim(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """History records what was true then; matching it would freeze the gate red."""
        repo = _synthetic_repo(tool, tmp_path, test_files=4)
        (repo / "OVERVIEW.md").write_text(
            "| 3.5.0 | 2026-07-30 | 3,057 test functions across 127 Python test files. |\n",
            encoding="utf-8",
        )
        assert tool.check_aggregate_test_counts(repo) == []

    def test_a_wrapped_aggregate_claim_is_checked(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = _synthetic_repo(tool, tmp_path, test_files=4)
        (repo / "OVERVIEW.md").write_text(
            "- 9,999 test\n  functions across 42 Python test files.\n", encoding="utf-8"
        )
        assert len(tool.check_aggregate_test_counts(repo)) == 2

    def test_a_stale_python_test_module_count_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        """PIN: AGENTS.md said 248 against 257, with no pattern that could see it."""
        repo = _synthetic_repo(tool, tmp_path, test_files=4)
        (repo / "AGENTS.md").write_text(
            "| `tests/c/`, `tests/` | 86 C test suites, 3 Python test modules |\n",
            encoding="utf-8",
        )
        problems = tool.check_aggregate_test_counts(repo)
        assert len(problems) == 1 and "3 Python test modules" in problems[0], problems

    def test_a_current_python_test_module_count_passes(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = _synthetic_repo(tool, tmp_path, test_files=4)
        (repo / "AGENTS.md").write_text("4 Python test\nmodules\n", encoding="utf-8")
        assert tool.check_aggregate_test_counts(repo) == []


class TestFuzzTargetCounts:
    """``check_fuzz_target_counts`` — the prose count vs the number built."""

    @staticmethod
    def _repo(tmp_path: Path, body: str) -> Path:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "F.md").write_text(body, encoding="utf-8")
        return repo

    def test_a_matching_count_is_clean(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(tmp_path, "The suite has 15 libFuzzer fuzz targets.\n")
        assert tool.check_fuzz_target_counts(repo, 15) == []

    def test_a_wrong_count_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(tmp_path, "The suite has 12 libFuzzer fuzz targets.\n")
        problems = tool.check_fuzz_target_counts(repo, 15)
        assert problems and "12" in problems[0]

    def test_the_parenthesised_and_trailing_forms_are_both_caught(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = self._repo(tmp_path, "C fuzz harnesses (16 targets); 16 targets in `fuzz/`.\n")
        assert len(tool.check_fuzz_target_counts(repo, 15)) == 2

    def test_a_number_on_a_non_fuzz_line_is_ignored(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(tmp_path, "There are 3 targets for this sprint.\n")
        assert tool.check_fuzz_target_counts(repo, 15) == []

    def test_the_source_file_count_is_not_read_as_a_target_count(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """ "16 ``fuzz_*.c`` sources / 15 entry points" is the correct pairing,
        not a drifted "16 targets" — the gate must not flag it."""
        repo = self._repo(tmp_path, "There are 16 `fuzz_*.c` sources, 15 libFuzzer entry points.\n")
        assert tool.check_fuzz_target_counts(repo, 15) == []

    def test_a_revision_history_row_is_ignored(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(tmp_path, "| 2.1.0 | 2026-03-25 | fuzz testing (12 targets) |\n")
        assert tool.check_fuzz_target_counts(repo, 15) == []

    def test_a_count_written_as_a_word_is_checked(self, tool: ModuleType, tmp_path: Path) -> None:
        """The literal INVARIANTS.md sentence (INVARIANT-46): "builds fifteen
        fuzzers" against a tree that builds sixteen.  Digits only, and a noun
        list without "fuzzers", let it through."""
        repo = self._repo(
            tmp_path,
            "the OSS-Fuzz job pulls `base-builder` and `base-runner` and builds "
            "fifteen fuzzers, roughly ten minutes.\n",
        )
        problems = tool.check_fuzz_target_counts(repo, 16)
        assert len(problems) == 1 and "fifteen" in problems[0]
        assert tool.check_fuzz_target_counts(repo, 15) == []

    def test_a_count_wrapped_across_lines_is_checked(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """The other INVARIANTS.md sentence: "the fifteen C" / "harnesses are",
        wrapped at the line break, in a paragraph that says "fuzz" only on a
        later line.  Per-line matching never saw either half as a claim."""
        repo = self._repo(
            tmp_path,
            "`key_formats.py` are hostile-input parsers in exactly the sense the fifteen C\n"
            "harnesses are — anyone who can hand you a key file reaches them — and\n"
            "they had no harness at all.  So `fuzz/python/fuzz_key_formats.py` was added.\n",
        )
        problems = tool.check_fuzz_target_counts(repo, 16)
        assert len(problems) == 1 and "fifteen" in problems[0]

    def test_a_count_in_a_paragraph_without_fuzzing_is_ignored(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """Paragraph scope, not file scope: a blank line ends the fuzz context."""
        repo = self._repo(
            tmp_path,
            "The fuzz lane is described elsewhere.\n\nThe constant-time gate has twenty targets.\n",
        )
        assert tool.check_fuzz_target_counts(repo, 16) == []

    def test_a_word_inside_another_word_is_not_a_count(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """ "standalone libFuzzer targets" ends in "one"; "non-zero causes the
        fuzzer" contains "zero".  Neither is a claim, and a gate that read them
        as one would be red on correct prose."""
        repo = self._repo(
            tmp_path,
            "Each harness defines LLVMFuzzerTestOneInput and builds as standalone "
            "libFuzzer targets.  Return 0; non-zero causes the fuzzer to abort.\n",
        )
        assert tool.check_fuzz_target_counts(repo, 16) == []

    def test_the_count_is_imported_from_the_registration_gate(self, tool: ModuleType) -> None:
        """The authority is the same tool that enforces registration, so the
        two can never disagree about how many harnesses exist.

        Loaded the same dynamic way the ``tool`` fixture loads its module, so
        ``mypy --strict tests/`` has no unresolved static import to reject.
        """
        registration = _load_tool_module("check_fuzz_target_registration")
        assert (
            tool.count_libfuzzer_entry_points(REPO_ROOT)
            == len(registration._sources(REPO_ROOT))
            > 0
        )


class TestBreakingChangeCounts:
    """``check_breaking_change_counts`` — the restated total vs the CHANGELOG table."""

    _CHANGELOG = (
        "## [4.0.0]\n\n"
        "### Behavioural and breaking changes at a glance\n\n"
        "| # | Kind | Change |\n|---|---|---|\n"
        "| 1 | **Breaking** | a |\n"
        "| 2 | **Breaking** | b |\n"
        "| 3 | Behavioural | c |\n\n"
        "## [3.5.0]\n\nolder\n"
    )

    @staticmethod
    def _repo(tmp_path: Path, changelog: str, doc: str) -> Path:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        (repo / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
        (repo / "docs" / "S.md").write_text(doc, encoding="utf-8")
        return repo

    def test_a_matching_word_count_is_clean(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path,
            self._CHANGELOG,
            "Superseded (two breaking changes — see CHANGELOG `[4.0.0]`).\n",
        )
        assert tool.check_breaking_change_counts(repo) == []

    def test_a_wrong_count_names_the_table_total(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path,
            self._CHANGELOG,
            "Superseded (three breaking changes — see CHANGELOG `[4.0.0]`).\n",
        )
        problems = tool.check_breaking_change_counts(repo)
        assert problems and "enumerates 2" in problems[0]

    def test_a_digit_spelling_also_resolves(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path,
            self._CHANGELOG,
            "There are 2 breaking changes — see CHANGELOG `[4.0.0]`.\n",
        )
        assert tool.check_breaking_change_counts(repo) == []

    def test_a_claim_about_a_missing_section_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path,
            self._CHANGELOG,
            "Superseded (two breaking changes — see CHANGELOG `[9.9.9]`).\n",
        )
        problems = tool.check_breaking_change_counts(repo)
        assert problems and "no such section" in problems[0]

    def test_vague_prose_names_no_count_and_is_skipped(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = self._repo(
            tmp_path,
            self._CHANGELOG,
            "Superseded (several breaking changes — see CHANGELOG `[4.0.0]`).\n",
        )
        assert tool.check_breaking_change_counts(repo) == []

    def test_a_revision_history_row_is_ignored(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path,
            self._CHANGELOG,
            "| 3.5.0 | 2026-07-30 | three breaking changes — see CHANGELOG `[4.0.0]` |\n",
        )
        assert tool.check_breaking_change_counts(repo) == []


class TestBreakingTimesClaims:
    """``BREAKING ×N — see [CHANGELOG] `[X.Y.Z]``` — the revision-table spelling.

    ARCHITECTURE.md's and the CHANGELOG's 5.0.0 rows said ×10 against a table
    of eleven Breaking rows: the "N breaking changes" pattern could not read
    the spelling, the rows were skipped as history, and the CHANGELOG is not
    a scanned document.
    """

    _CHANGELOG = TestBreakingChangeCounts._CHANGELOG

    @staticmethod
    def _repo(tmp_path: Path, changelog_tail: str, doc: str) -> Path:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        (repo / "CHANGELOG.md").write_text(
            TestBreakingTimesClaims._CHANGELOG + changelog_tail, encoding="utf-8"
        )
        (repo / "docs" / "A.md").write_text(doc, encoding="utf-8")
        return repo

    def test_a_matching_history_row_is_clean(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path,
            "",
            "| 4.0.0 | 2026-08-01 | x | Trust anchors. BREAKING ×2 — see CHANGELOG `[4.0.0]`. |\n",
        )
        assert tool.check_breaking_change_counts(repo) == []

    def test_a_wrong_history_row_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        """PIN: a dated row is read too — its section is frozen with it."""
        repo = self._repo(
            tmp_path,
            "",
            "| 4.0.0 | 2026-08-01 | x | Trust anchors. BREAKING ×1 — see CHANGELOG `[4.0.0]`. |\n",
        )
        problems = tool.check_breaking_change_counts(repo)
        assert len(problems) == 1 and "docs/A.md" in problems[0], problems
        assert "enumerates 2" in problems[0]

    def test_a_wrong_row_in_the_changelog_summary_fails(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """PIN: the CHANGELOG's own Version History Summary is read."""
        repo = self._repo(
            tmp_path,
            "\n## Version History Summary\n\n| Version | Date | Description |\n|---|---|---|\n"
            "| 4.0.0 | Unreleased | Trust anchors. BREAKING ×3 — see `[4.0.0]` |\n",
            "nothing here\n",
        )
        problems = tool.check_breaking_change_counts(repo)
        assert len(problems) == 1 and problems[0].startswith("CHANGELOG.md:"), problems

    def test_changelog_prose_quoting_an_old_row_is_not_read(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """Only version rows are read from the CHANGELOG, so an entry recording
        the correction ("the row said BREAKING ×3 — see `[4.0.0]`") does not
        fail the gate it describes."""
        repo = self._repo(
            tmp_path,
            "\n- the summary row said BREAKING ×3 — see `[4.0.0]`, against two rows\n",
            "nothing here\n",
        )
        assert tool.check_breaking_change_counts(repo) == []

    def test_a_claim_about_a_missing_section_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(
            tmp_path, "", "| 9.9.9 | Unreleased | x | BREAKING ×2 — see CHANGELOG `[9.9.9]` |\n"
        )
        problems = tool.check_breaking_change_counts(repo)
        assert problems and "no [9.9.9] section" in problems[0], problems


class TestEntryPointCounts:
    """The gated-surface figures must track the tool the documents cite.

    INVARIANTS.md names ``tools/check_error_state_gating.py`` as "the
    authoritative figure" and then published 85 while the tool reported 86; the
    CHANGELOG's 5.0.0 section repeated the 85 in two places.  Nothing checked
    the sentence against the tool it names, which is precisely the shape this
    module exists to close.
    """

    def test_a_wrong_native_count_is_reported(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        native, _cython = tool.count_error_state_entry_points()
        (repo / "docs" / "SURFACE.md").write_text(
            f"The ERROR state inhibits {native + 7} native entry points.\n",
            encoding="utf-8",
        )
        problems = tool.check_entry_point_counts(repo)
        assert any("native entry points" in p for p in problems), problems

    def test_the_right_native_count_passes(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        native, cython = tool.count_error_state_entry_points()
        (repo / "docs" / "SURFACE.md").write_text(
            f"The ERROR state inhibits {native} native entry points and "
            f"{cython} Cython binding entry points.\n",
            encoding="utf-8",
        )
        assert tool.check_entry_point_counts(repo) == []

    def test_a_wrong_cython_count_is_reported(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        _native, cython = tool.count_error_state_entry_points()
        (repo / "docs" / "SURFACE.md").write_text(
            f"and {cython + 1} Cython binding entry points.\n", encoding="utf-8"
        )
        problems = tool.check_entry_point_counts(repo)
        assert any("Cython binding entry points" in p for p in problems), problems

    def test_a_wrapped_native_count_is_reported(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        native, _cython = tool.count_error_state_entry_points()
        (repo / "docs" / "SURFACE.md").write_text(
            f"The ERROR state inhibits {native + 7} native\nentry points.\n", encoding="utf-8"
        )
        problems = tool.check_entry_point_counts(repo)
        assert any("native entry points" in p for p in problems), problems


class TestConstantTimeMarkerCounts:
    """The declassification-point and barrier totals must track the gate that pins them.

    CONSTANT_TIME_VERIFICATION.md says ``tools/check_ct_markers.py`` "pins the
    54 declassification points and 85 optimizer barriers per file" and went on
    saying 85 while the tool pinned 87, then 84: each change to the pin moved
    the tool's own summary line and nothing made the sentence follow.  The
    same shape as the entry-point figures above.
    """

    @staticmethod
    def _document(tmp_path: Path, text: str) -> Path:
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "CT.md").write_text(text, encoding="utf-8")
        return repo

    def test_the_counts_are_the_marker_gates_own(self, tool: ModuleType) -> None:
        from tools import check_ct_markers as markers

        assert tool.count_ct_markers() == (
            sum(len(sites) for sites in markers.DECLASSIFY_SITES.values()),
            sum(markers.BARRIER_SITES.values()),
        )

    def test_the_counts_follow_the_pins(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Read from the pins each time, not a copy of what they summed to once."""
        from tools import check_ct_markers as markers

        points, barriers = tool.count_ct_markers()
        monkeypatch.setitem(markers.BARRIER_SITES, "src/c/not_a_source.c", 5)
        monkeypatch.setitem(markers.DECLASSIFY_SITES, "src/c/not_a_source.c", ("a", "b"))
        assert tool.count_ct_markers() == (points + 2, barriers + 5)

    def test_the_right_pair_passes(self, tool: ModuleType, tmp_path: Path) -> None:
        points, barriers = tool.count_ct_markers()
        repo = self._document(
            tmp_path,
            f"The gate pins the {points} declassification points and {barriers} "
            "optimizer barriers per file.\n",
        )
        assert tool.check_ct_marker_counts(repo) == []

    def test_a_wrong_barrier_count_is_reported(self, tool: ModuleType, tmp_path: Path) -> None:
        points, barriers = tool.count_ct_markers()
        repo = self._document(
            tmp_path,
            f"pins the {points} declassification points and {barriers + 1} optimizer barriers\n",
        )
        problems = tool.check_ct_marker_counts(repo)
        assert len(problems) == 1 and "optimizer barriers" in problems[0], problems
        assert f"pins {barriers}" in problems[0], problems

    def test_a_wrong_point_count_is_reported(self, tool: ModuleType, tmp_path: Path) -> None:
        points, barriers = tool.count_ct_markers()
        repo = self._document(
            tmp_path,
            f"pins the {points - 1} declassification points and {barriers} optimizer barriers\n",
        )
        problems = tool.check_ct_marker_counts(repo)
        assert len(problems) == 1 and "declassification points" in problems[0], problems

    def test_a_claim_wrapped_across_lines_is_checked(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """The live sentence breaks between the barrier figure and its noun."""
        points, barriers = tool.count_ct_markers()
        repo = self._document(
            tmp_path,
            f"- the tool pins the {points} declassification points and {barriers + 3}\n"
            "  optimizer barriers per file\n",
        )
        assert len(tool.check_ct_marker_counts(repo)) == 1

    def test_the_other_spelling_is_checked(self, tool: ModuleType, tmp_path: Path) -> None:
        points, barriers = tool.count_ct_markers()
        repo = self._document(
            tmp_path,
            f"{points} declassification points and {barriers + 1} optimiser barriers\n",
        )
        assert len(tool.check_ct_marker_counts(repo)) == 1

    def test_the_live_sentence_is_one_of_the_claims_read(self, tool: ModuleType) -> None:
        """The document this family was written for still carries the claim."""
        text = (REPO_ROOT / "CONSTANT_TIME_VERIFICATION.md").read_text(encoding="utf-8")
        assert len(tool._CT_MARKERS_RE.findall(text)) == 1

    def test_the_audit_runs_the_family(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A check ``audit`` does not call is a check the gate does not make."""
        points, barriers = tool.count_ct_markers()
        monkeypatch.setattr(tool, "count_ct_markers", lambda: (points, barriers + 1))
        problems = tool.check_ct_marker_counts(REPO_ROOT)
        assert any("CONSTANT_TIME_VERIFICATION.md" in p for p in problems), problems
        calls: list[Path] = []

        def recorded(repo: Path) -> list[str]:
            calls.append(repo)
            return ["marker"]

        monkeypatch.setattr(tool, "check_ct_marker_counts", recorded)
        audited, _families = tool.audit(REPO_ROOT)
        assert calls == [REPO_ROOT] and "marker" in audited


class TestCSuiteCounts:
    """`N C test suites (M translation units)` must track tests/c.

    Both figures sit in README.md and neither was gated: adding one C test file
    moved them and nothing noticed.
    """

    @staticmethod
    def _repo_with_c_tests(tmp_path: Path, suites: int, helpers: int) -> Path:
        repo = tmp_path / "repo"
        (repo / "tests" / "c").mkdir(parents=True)
        for i in range(suites):
            (repo / "tests" / "c" / f"test_{i}.c").write_text(
                "int main(void){return 0;}\n", encoding="utf-8"
            )
        for i in range(helpers):
            (repo / "tests" / "c" / f"helper_{i}.c").write_text("int h;\n", encoding="utf-8")
        return repo

    def test_measurement_separates_suites_from_translation_units(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        assert tool.measure_c_suite_counts(repo) == (5, 7)

    def test_a_correct_claim_passes(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "M.md").write_text(
            "covered by 5 C test suites (7 translation units).\n", encoding="utf-8"
        )
        assert tool.check_c_suite_counts(repo) == []

    def test_a_stale_suite_count_is_reported(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "M.md").write_text(
            "covered by 4 C test suites (7 translation units).\n", encoding="utf-8"
        )
        problems = tool.check_c_suite_counts(repo)
        assert any("C test suites" in p for p in problems), problems

    def test_a_stale_translation_unit_count_is_reported(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "M.md").write_text(
            "covered by 5 C test suites (9 translation units).\n", encoding="utf-8"
        )
        problems = tool.check_c_suite_counts(repo)
        assert any("translation units" in p for p in problems), problems

    def test_the_bare_form_is_checked_too(self, tool: ModuleType, tmp_path: Path) -> None:
        """README carries both `N C test suites (M TU)` and a bare `N C test suites`."""
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "M.md").write_text("anchored in 3 C test suites\n", encoding="utf-8")
        problems = tool.check_c_suite_counts(repo)
        assert any("C test suites" in p for p in problems), problems

    @pytest.mark.parametrize(
        "text",
        [
            "covered by 4 C\ntest suites (9 translation\nunits).\n",
            "- the C\n  suite is 4 files / 9 translation units.\n",
            "> the C\n> suite is 4 suite files / 9 translation units.\n",
        ],
        ids=["paren-wrapped", "list-continuation", "blockquote-continuation"],
    )
    def test_a_claim_wrapped_across_lines_is_still_checked(
        self, tool: ModuleType, tmp_path: Path, text: str
    ) -> None:
        """PIN: the stale "C\\nsuite is 85 files / 87 translation units" passed
        the gate because the break fell between two words of the claim."""
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "M.md").write_text(text, encoding="utf-8")
        problems = tool.check_c_suite_counts(repo)
        assert any("4" in p for p in problems), problems
        assert any("9" in p for p in problems), problems

    def test_a_paragraph_break_ends_a_claim(self, tool: ModuleType, tmp_path: Path) -> None:
        """The wrap tolerance is a soft wrap, not any whitespace."""
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "M.md").write_text(
            "The list below has 4\n\nC test suites in it.\n", encoding="utf-8"
        )
        assert tool.check_c_suite_counts(repo) == []

    def test_a_history_row_does_not_join_its_neighbours(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """The skipped row is blanked, not deleted, so the lines either side of
        it do not become one soft-wrapped claim."""
        repo = self._repo_with_c_tests(tmp_path, suites=5, helpers=2)
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "M.md").write_text(
            "count 4\n| 3.5.0 | 2026-07-30 | history |\nC test suites\n", encoding="utf-8"
        )
        assert tool.check_c_suite_counts(repo) == []


class TestTheChangelogUnreleasedSectionIsLive:
    """`## [X.Y.Z] - Unreleased` describes the release being built, not history.

    ``_markdown_files`` skips CHANGELOG.md entirely as "historical by
    definition".  That is right for dated sections and wrong for the one at the
    top: both counts these checks were written for had an occurrence there, and
    a wrong figure in the release notes is a wrong figure, not a record.
    """

    @staticmethod
    def _changelog(repo: Path, unreleased_body: str, released_body: str = "") -> None:
        repo.mkdir(parents=True, exist_ok=True)
        (repo / "CHANGELOG.md").write_text(
            "# Changelog\n\n"
            "## [9.9.9] - Unreleased\n\n"
            f"{unreleased_body}\n\n"
            "## [1.0.0] - 2020-01-01\n\n"
            f"{released_body}\n",
            encoding="utf-8",
        )

    def test_the_unreleased_section_is_extracted(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        self._changelog(repo, "LIVE TEXT", "OLD TEXT")
        section = tool.changelog_unreleased_section(repo)
        assert "LIVE TEXT" in section
        assert "OLD TEXT" not in section

    def test_no_unreleased_section_yields_nothing(self, tool: ModuleType, tmp_path: Path) -> None:
        """Right after a release is dated there is no such section."""
        repo = tmp_path / "repo"
        repo.mkdir(parents=True)
        (repo / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [1.0.0] - 2020-01-01\n\nreleased\n", encoding="utf-8"
        )
        assert tool.changelog_unreleased_section(repo) == ""

    def test_a_stale_count_in_the_unreleased_section_is_reported(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = tmp_path / "repo"
        native, _cython = tool.count_error_state_entry_points()
        self._changelog(repo, f"inhibits {native + 5} native entry points")
        problems = tool.check_entry_point_counts(repo)
        assert any("CHANGELOG.md [Unreleased]" in p for p in problems), problems

    def test_a_stale_count_in_a_released_section_is_not_reported(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """Dated sections stay history: they record what was true then."""
        repo = tmp_path / "repo"
        native, _cython = tool.count_error_state_entry_points()
        self._changelog(repo, "nothing to see", f"inhibits {native + 5} native entry points")
        assert tool.check_entry_point_counts(repo) == []


class TestTheGateIsNotVacuousOnThisRepository:
    def test_the_real_tree_matches_every_claim(self, tool: ModuleType) -> None:
        problems, family_counts = tool.audit(REPO_ROOT)
        assert problems == []
        assert sum(family_counts.values()) >= tool.MIN_CLAIMS

    def test_the_claim_patterns_still_match_something(self, tool: ModuleType) -> None:
        """A reformat that stopped every pattern matching would otherwise pass."""
        _problems, family_counts = tool.audit(REPO_ROOT)
        assert sum(family_counts.values()) > 10

    def test_every_family_meets_its_floor_on_the_real_tree(self, tool: ModuleType) -> None:
        """The M15 guarantee: no family is silently below its non-vacuity floor."""
        _problems, family_counts = tool.audit(REPO_ROOT)
        below = tool.families_below_floor(family_counts)
        assert below == [], f"claim families below their floor: {below}"

    def test_every_floored_family_is_actually_produced_by_audit(self, tool: ModuleType) -> None:
        """A floor for a family the counter never emits would be dead — it could
        never rise above 0 and the tree could never pass. Every floored family
        must be a real key ``count_claim_families`` produces."""
        produced = set(tool.count_claim_families(REPO_ROOT))
        floored = set(tool.CLAIM_FAMILY_FLOORS)
        assert floored <= produced, f"floors for families never counted: {floored - produced}"

    def test_every_floor_is_the_count_the_tree_carries(self, tool: ModuleType) -> None:
        """A floor below the tree's count lets that many claims go silent unseen.

        ``c_suite_bare`` was floored at 2 while three documents carried the
        claim, so rewording any one of them out of its pattern left it
        unchecked with every floor still met: the per-family silent drop the
        floors were introduced to catch (audit M15).  The gate reads floors as
        minimums; this is what keeps them equal to the tree, so adding a claim
        raises its floor in the same commit.
        """
        counts = tool.count_claim_families(REPO_ROOT)
        stale = {
            family: (counts.get(family, 0), floor)
            for family, floor in tool.CLAIM_FAMILY_FLOORS.items()
            if counts.get(family, 0) != floor
        }
        assert stale == {}, f"(count on the tree, floor) per family that differs: {stale}"


class TestPerFamilyFloor:
    """A family going silent must fail even while the total stays high (M15)."""

    def test_a_family_dropping_to_zero_is_caught(self, tool: ModuleType) -> None:
        """Reproduce the M15 gap: one family at 0, the rest healthy, aggregate
        far above the old MIN_CLAIMS — the old single-counter check passed; the
        per-family floor fails."""
        healthy = dict(tool.CLAIM_FAMILY_FLOORS)
        healthy["test_count"] = 0  # the six test-count claims reworded away
        below = tool.families_below_floor(healthy)
        assert ("test_count", 0, tool.CLAIM_FAMILY_FLOORS["test_count"]) in below
        # And the aggregate is still far above the old flat floor of 5, which is
        # exactly why the flat floor could not catch this.
        assert sum(healthy.values()) > 5

    def test_a_missing_family_key_is_treated_as_zero(self, tool: ModuleType) -> None:
        below = tool.families_below_floor({})
        below_families = {fam for fam, _c, _f in below}
        assert below_families == set(tool.CLAIM_FAMILY_FLOORS)

    def test_meeting_every_floor_passes(self, tool: ModuleType) -> None:
        exact = dict(tool.CLAIM_FAMILY_FLOORS)
        assert tool.families_below_floor(exact) == []


class TestCollectionFailuresAreNamed:
    """A gate that cannot measure must say so, not report a drift.

    Before this, a pytest that was not importable, or a collection that
    failed, came back as ``pytest collection produced no count`` for every
    documented file — the shape of a documentation drift, when nothing about
    the documentation had changed.  Measured with an interpreter lacking
    pytest: six such rows on this repository.
    """

    @staticmethod
    def _repo_claiming(tmp_path: Path, test_source: str) -> Path:
        repo = tmp_path / "repo"
        (repo / "tests").mkdir(parents=True)
        (repo / "docs").mkdir()
        (repo / "tests" / "test_probe.py").write_text(test_source, encoding="utf-8")
        (repo / "docs" / "NOTES.md").write_text(
            "Coverage: `tests/test_probe.py` — 1 tests.\n", encoding="utf-8"
        )
        return repo

    def test_a_missing_pytest_is_one_finding_naming_the_interpreter(
        self, tool: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = self._repo_claiming(tmp_path, "def test_a():\n    pass\n")
        monkeypatch.setattr(tool, "pytest_is_importable", lambda: False)
        problems = tool.check_test_counts(repo)
        assert len(problems) == 1, problems
        assert "pytest is not importable" in problems[0]
        assert sys.executable in problems[0]
        assert "pip install" in problems[0]
        assert "produced no count" not in problems[0]
        assert isinstance(problems[0], tool.CannotMeasure), "reported as documentation drift"

    def test_a_failed_collection_reports_pytest_s_reason(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = self._repo_claiming(
            tmp_path, "import module_that_does_not_exist_anywhere\n\ndef test_a():\n    pass\n"
        )
        count, reason = tool.collect_test_count_or_reason(repo, "tests/test_probe.py")
        assert count is None
        assert reason.startswith("exit ")
        # The cause, not pytest's closing summary ("no tests collected, 1
        # error in 0.15s"), which names a count of errors and a duration.
        assert "ModuleNotFoundError" in reason, reason
        assert "module_that_does_not_exist_anywhere" in reason, reason
        problems = tool.check_test_counts(repo)
        assert len(problems) == 1, problems
        assert problems[0].startswith("tests/test_probe.py: cannot be collected"), problems[0]

    def test_a_missing_module_is_an_environment_problem_not_drift(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """A collection ModuleNotFoundError names the module and the environment.

        It used to read "pytest collection produced no count" under the
        heading "documented count(s) have drifted", and the refresher then
        said "Regenerate them with" -- for a hook interpreter that simply
        lacked a module one documented test file imported at module scope.
        """
        repo = self._repo_claiming(
            tmp_path, "import module_that_does_not_exist_anywhere\n\ndef test_a():\n    pass\n"
        )
        problems = tool.check_test_counts(repo)
        assert len(problems) == 1, problems
        assert isinstance(problems[0], tool.CannotMeasure), "reported as documentation drift"
        assert "module 'module_that_does_not_exist_anywhere'" in problems[0], problems[0]
        assert "not a documentation drift" in problems[0], problems[0]
        assert "hook's environment" in problems[0], problems[0]

    def test_a_successful_collection_carries_no_reason(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = self._repo_claiming(tmp_path, "def test_a():\n    pass\n")
        assert tool.collect_test_count_or_reason(repo, "tests/test_probe.py") == (1, "")
        assert tool.collect_test_count(repo, "tests/test_probe.py") == 1
        assert tool.check_test_counts(repo) == []

    def test_pytest_is_importable_here(self, tool: ModuleType) -> None:
        """The suite itself runs under pytest, so the predicate must say yes."""
        assert tool.pytest_is_importable() is True


class TestTheCallersEnvironmentDoesNotDecideTheCount:
    """Measured on this repository: ``PYTEST_ADDOPTS=-q`` (which turned the
    gate's ``-q`` into ``-qq`` and removed the "N tests collected" line) and
    ``AMA_POST_DIAGNOSTIC_IMPORT=0`` (which the refresher's ``setdefault``
    kept, so a checkout without its native library failed the conftest's
    import) each produced six "no count" rows against correct counts."""

    _repo_claiming = staticmethod(TestCollectionFailuresAreNamed._repo_claiming)

    def test_pytest_addopts_does_not_change_the_count(
        self, tool: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pins the PROPERTY, which two guards enforce redundantly: the
        collection drops ``PYTEST_ADDOPTS``, and ``--verbosity=-1`` sets the
        verbosity absolutely after any ``-q`` that reaches the command line.
        Measured by mutation: removing either alone leaves this passing;
        removing both fails it."""
        repo = self._repo_claiming(tmp_path, "def test_a():\n    pass\n")
        monkeypatch.setenv("PYTEST_ADDOPTS", "-q")
        assert tool.collect_test_count_or_reason(repo, "tests/test_probe.py") == (1, "")
        assert tool.check_test_counts(repo) == []

    def test_a_callers_diagnostic_import_opt_out_is_overridden(
        self, tool: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = self._repo_claiming(
            tmp_path,
            "import os\n\n"
            "if os.environ.get('AMA_POST_DIAGNOSTIC_IMPORT') != '1':\n"
            "    raise ImportError('collected without the diagnostic import')\n\n"
            "def test_a():\n    pass\n",
        )
        monkeypatch.setenv("AMA_POST_DIAGNOSTIC_IMPORT", "0")
        assert tool.collect_test_count_or_reason(repo, "tests/test_probe.py") == (1, "")
        assert tool.check_test_counts(repo) == []

    def test_a_clean_exit_without_a_count_is_unparseable_not_drift(
        self, tool: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Exit 0 and no "N tests collected" line (what ``-qq`` prints) is a
        tool problem: the gate could not read the answer, and says so."""
        repo = self._repo_claiming(tmp_path, "def test_a():\n    pass\n")

        def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 0, "tests/test_probe.py: 1\n", "")

        monkeypatch.setattr(tool.subprocess, "run", fake_run)
        count, reason = tool.collect_test_count_or_reason(repo, "tests/test_probe.py")
        assert count is None
        assert "could not parse collection output" in reason, reason
        problems = tool.check_test_counts(repo)
        assert len(problems) == 1 and isinstance(problems[0], tool.CannotMeasure), problems


class TestAFailedConftestNamesItsRootCause:
    def test_an_internal_error_reports_the_exception_not_its_remedy(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """A conftest that raises in ``pytest_configure`` is an INTERNALERROR
        traceback, and none of its lines starts with ``E``.  The reason used
        to be the output's last line: for ``ama_cryptography``'s POST failure
        that is the re-sign command at the end of the message, not the "no
        native library found" line that says what is wrong."""
        repo = TestCollectionFailuresAreNamed._repo_claiming(tmp_path, "def test_a():\n    pass\n")
        (repo / "tests" / "conftest.py").write_text(
            "def pytest_configure(config):\n"
            "    raise RuntimeError(\n"
            "        'refused to initialise: self-tests FAILED.\\n\\n'\n"
            "        '  Root cause: no native library found in 3 directories\\n\\n'\n"
            "        '  Remedy:\\n'\n"
            "        '      rebuild and re-sign'\n"
            "    )\n",
            encoding="utf-8",
        )
        count, reason = tool.collect_test_count_or_reason(repo, "tests/test_probe.py")
        assert count is None
        assert "RuntimeError: refused to initialise" in reason, reason
        assert "no native library found" in reason, reason
        assert "re-sign" not in reason, reason


class TestMainSeparatesDriftFromUnmeasurable:
    def test_an_unmeasurable_count_exits_2_under_its_own_heading(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        drift = "README.md: says 3 C test suites; `tests/c/**/test_*.c` counts 4"
        unmeasured = tool.CannotMeasure("tests/test_x.py: cannot be collected in this environment")
        floors = dict(tool.CLAIM_FAMILY_FLOORS)
        monkeypatch.setattr(tool, "audit", lambda: ([unmeasured], floors))
        assert tool.main() == 2
        err = capsys.readouterr().err
        assert "could not be measured" in err and "drifted" not in err, err

        monkeypatch.setattr(tool, "audit", lambda: ([drift], floors))
        assert tool.main() == 1
        err = capsys.readouterr().err
        assert "have drifted" in err and "could not be measured" not in err, err

        monkeypatch.setattr(tool, "audit", lambda: ([drift, unmeasured], floors))
        assert tool.main() == 2
        err = capsys.readouterr().err
        assert drift in err and unmeasured in err, err

    def test_a_git_that_cannot_list_the_tracked_files_exits_2(
        self,
        tool: ModuleType,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        if str(REPO_ROOT) not in sys.path:
            monkeypatch.syspath_prepend(str(REPO_ROOT))
        tracked_files_error = importlib.import_module("tools._repo").TrackedFilesError

        def broken_audit() -> tuple[list[str], dict[str, int]]:
            raise tracked_files_error("git ls-files failed")

        monkeypatch.setattr(tool, "audit", broken_audit)
        assert tool.main() == 2
        assert "cannot enumerate the tracked files" in capsys.readouterr().err


class TestCountsAreTakenOverTrackedFiles:
    """The pre-commit hook runs against the working tree, and an untracked
    ``tests/test_scratch.py`` moved the static test counts: nine count rows
    and the visual assets failed a commit CI would pass, and the regenerator
    the failure named refused to run over the same untracked file.  In a git
    checkout the counts now read the index -- what the commit carries -- and
    a staged new file is counted."""

    @staticmethod
    def _git(repo: Path, *args: str) -> None:
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)

    def test_an_untracked_file_is_not_counted_and_a_staged_one_is(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = tmp_path / "repo"
        (repo / "tests" / "c").mkdir(parents=True)
        (repo / "tests" / "test_kept.py").write_text("def test_a():\n    pass\n", encoding="utf-8")
        (repo / "tests" / "c" / "test_kept.c").write_text("int x;\n", encoding="utf-8")
        self._git(repo, "init", "-q")
        self._git(repo, "add", "tests")
        (repo / "tests" / "test_scratch.py").write_text(
            "def test_b():\n    pass\n", encoding="utf-8"
        )
        (repo / "tests" / "c" / "test_scratch.c").write_text("int y;\n", encoding="utf-8")

        assert tool.measure_static_test_counts(repo) == (1, 1)
        assert tool.measure_c_suite_counts(repo) == (1, 1)

        self._git(repo, "add", "tests/test_scratch.py", "tests/c/test_scratch.c")
        assert tool.measure_static_test_counts(repo) == (2, 2)
        assert tool.measure_c_suite_counts(repo) == (2, 2)

    def test_an_untracked_document_is_not_held_to_the_counts(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """The documents are read on the same terms as the counts: an
        untracked scratch note is not part of the commit, and a stale figure
        in it used to refuse the commit anyway."""
        repo = tmp_path / "repo"
        (repo / "docs").mkdir(parents=True)
        (repo / "docs" / "kept.md").write_text("kept\n", encoding="utf-8")
        self._git(repo, "init", "-q")
        self._git(repo, "add", "docs")
        (repo / "docs" / "scratch.md").write_text("scratch\n", encoding="utf-8")

        names = {path.name for path in tool._markdown_files(repo)}
        assert names == {"kept.md"}

        self._git(repo, "add", "docs/scratch.md")
        assert {path.name for path in tool._markdown_files(repo)} == {"kept.md", "scratch.md"}

    def test_outside_git_every_file_on_disk_is_counted(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        """A source tarball has no index to ask; the walk is the answer there."""
        repo = tmp_path / "tarball"
        (repo / "tests" / "c").mkdir(parents=True)
        for name in ("test_one.py", "test_two.py"):
            (repo / "tests" / name).write_text("def test_a():\n    pass\n", encoding="utf-8")
        (repo / "tests" / "c" / "test_one.c").write_text("int x;\n", encoding="utf-8")
        assert tool.measure_static_test_counts(repo) == (2, 2)
        assert tool.measure_c_suite_counts(repo) == (1, 1)


class TestInventoryListsAreCheckedNameForName:
    """README's inventories state a count and then list what they count.  The
    gate read only the count, so a heading of 29 translation units over a list
    of 28 passed (PR #415: ``ama_base64.c``, and ``_secret_material`` missing
    from the module list).  Where a list follows the count, it must name
    exactly the tracked files."""

    @staticmethod
    def _repo(tmp_path: Path, c_list: str, py_list: str) -> Path:
        repo = tmp_path / "repo"
        (repo / "src" / "c").mkdir(parents=True)
        for name in ("one.c", "two.c"):
            (repo / "src" / "c" / name).write_text("int x;\n", encoding="utf-8")
        (repo / "ama_cryptography").mkdir()
        for name in ("__init__.py", "__main__.py", "m.py", "n.py"):
            (repo / "ama_cryptography" / name).write_text("\n", encoding="utf-8")
        (repo / "README.md").write_text(
            "Top-level `src/c/*.c` — 2 translation units:\n\n"
            f"{c_list}\n\n"
            "### Python package (`ama_cryptography/`, 2 modules + `__init__` + `__main__`)\n\n"
            f"{py_list}\n\nNext section.\n",
            encoding="utf-8",
        )
        return repo

    def test_complete_lists_are_clean(self, tool: ModuleType, tmp_path: Path) -> None:
        """Asides in parentheses name other things and are not entries; a
        generated ``.py`` the paragraph mentions is not a module entry."""
        repo = self._repo(
            tmp_path,
            "`one.c`, `two.c`.",
            "`m` (wraps `chmod`), `n`, `__main__`. The build writes `_generated.py`.",
        )
        assert tool.check_source_inventory_counts(repo) == []

    def test_an_omitted_unit_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        """PIN: without the list check the count (2) alone passes this."""
        repo = self._repo(tmp_path, "`one.c`.", "`m`, `n`, `__main__`.")
        assert tool.check_source_inventory_counts(repo) == [
            "README.md: the top-level src/c list omits ['two.c']"
        ]

    def test_an_omitted_module_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        """PIN, likewise for the package list."""
        repo = self._repo(tmp_path, "`one.c`, `two.c`.", "`m`, `__main__`.")
        assert tool.check_source_inventory_counts(repo) == [
            "README.md: the package module list omits ['n']"
        ]

    def test_a_name_not_in_the_tree_fails(self, tool: ModuleType, tmp_path: Path) -> None:
        repo = self._repo(tmp_path, "`one.c`, `two.c`, `gone.c`.", "`m`, `n`, `gone`.")
        assert tool.check_source_inventory_counts(repo) == [
            "README.md: the top-level src/c list names ['gone.c'], not in the tree",
            "README.md: the package module list names ['gone'], not in the tree",
        ]

    def test_a_count_with_no_list_is_checked_as_a_count_only(
        self, tool: ModuleType, tmp_path: Path
    ) -> None:
        repo = self._repo(tmp_path, "Prose, not a list.", "Prose, not a list.")
        assert tool.check_source_inventory_counts(repo) == []
