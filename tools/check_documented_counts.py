#!/usr/bin/env python3
# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""
Verify every count the documentation pins against the thing it counts.

Why
---
``docs/KEY_FORMATS.md`` said "``tests/test_key_formats.py`` — 301 tests". It was
true when it was written. Nothing checked it, so the only question was how long
until it stopped being true — and a documented number that has quietly gone
wrong is worse than no number, because a reader takes it as evidence and a
maintainer takes it as a baseline.

The same shape appears throughout: "15 vectors", "1530 vectors across …",
"41 tests". Each is a second declaration of a fact that lives somewhere else —
the same class of duplication ``check_version_consistency.py`` polices for
version strings, and the same failure mode.

So rather than deleting the numbers (they are genuinely useful — "the negative
space is 300 tests" tells a reviewer something "there are tests" does not), they
are *checked*.

What is checked
---------------
Five claim shapes, recognised anywhere under ``docs/``, ``tests/`` and the
repository root:

1. ``tests/<name>.py`` — N tests``  → pytest's own collection count.
2. ``<name>.json`` — N records``    → the corpus file's ``records`` array.
3. ``wycheproof_vectors/`` — N vectors across `a`, `b`, `c``
                                    → the manifest's per-file ``actualTests``.
4. ``N native entry points`` / ``N Cython binding entry points``
                                    → ``tools/check_error_state_gating.py``,
                                      which those documents already name as
                                      authoritative while carrying a figure
                                      that had drifted away from it.
5. ``N C test suites (M translation units)``
                                    → ``tests/c/**/test_*.c`` and
                                      ``tests/c/**/*.c``.  Adding a C test used
                                      to move both numbers with nothing
                                      watching.

A claim naming a file that does not exist is a failure too: a count for a
deleted corpus is the most misleading kind.

Prose claims are matched across a soft line wrap (``_GAP``): Markdown reflows
prose, and a claim that escaped this gate because an editor broke a line
between two of its words is still a claim.

Exit code:
    0  every documented count matches
    1  at least one has drifted
    2  at least one could not be measured here (pytest absent, a documented
       test file that cannot be collected in this interpreter, collection
       output that could not be parsed, or git unable to list the tracked
       files); drift found alongside it is still printed
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Callable

REPO = Path(__file__).resolve().parent.parent

#: Where documentation lives. Markdown only — a count inside source is a
#: comment about that source and is reviewed with it.
DOC_ROOTS = ("docs", "tests", "wiki", ".")

#: `tests/test_key_formats.py` — 301 tests
#: Both phrasings in use: "`tests/x.py` — 12 tests" and "`tests/x.py` (12 tests)".
#: The parenthesised form was outside the pattern, so INVARIANT-35's claim that
#: `tests/test_secp256k1_ecdsa.py` had 32 tests sat two off the real number
#: while this gate reported green.
_TEST_COUNT_RE = re.compile(r"`(tests/[A-Za-z0-9_/]+\.py)`\s*(?:[—-]\s*|\()(\d+)\s+tests\b")

#: `rfc9881_ml_dsa.json` — 15 records
_RECORD_COUNT_RE = re.compile(r"`([A-Za-z0-9_./-]+\.json)`\s*[—-]\s*(\d+)\s+records\b")

#: `wycheproof_vectors/` — 1530 vectors across `a`, `b`, `c`
_WYCHEPROOF_RE = re.compile(r"`wycheproof_vectors/`\s*[—-]\s*(\d+)\s+vectors\s+across\s+([^|]+)")
_BACKTICKED = re.compile(r"`([A-Za-z0-9_.-]+)`")


def _is_historical_record(path: Path, repo: Path) -> bool:
    """``tools/_repo.py``'s one definition of the project's historical record."""
    root = str(Path(__file__).resolve().parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)
    from tools._repo import is_historical_record

    return is_historical_record(path.absolute(), repo=repo.absolute())


def _markdown_files(repo: Path) -> list[Path]:
    """The Markdown documents under ``DOC_ROOTS`` whose claims are checked.

    In a git checkout, only the ones git tracks: the counts are taken over
    tracked files (:func:`_tracked_or_walked`), and a document is held to them
    on the same terms, so an untracked scratch note quoting a stale figure no
    longer refuses a commit that CI's clean checkout would pass.  Outside git,
    every document on disk.
    """
    tracked_paths = {(repo / name).resolve() for name in _worktree_names(repo, ":(glob)**/*.md")}
    seen: dict[Path, None] = {}
    for root in DOC_ROOTS:
        base = repo / root
        if not base.is_dir():
            continue
        pattern = "*.md" if root == "." else "**/*.md"
        for path in sorted(base.glob(pattern)):
            if any(part in {".git", "build", "node_modules"} for part in path.parts):
                continue
            if path.resolve() not in tracked_paths:
                continue
            if _is_historical_record(path, repo):
                # CHANGELOG.md and the development journals under
                # docs/changelog/: historical by definition, like the version
                # checker.  The CHANGELOG's live section is read separately,
                # by changelog_unreleased_section().
                continue
            seen.setdefault(path.resolve(), None)
    return list(seen)


class CannotMeasure(str):
    """A finding that says the gate could not MEASURE, not that a count drifted.

    A ``str``, so every caller that joins, prints or compares findings keeps
    working; the type is the classification.  :func:`main` reports these under
    their own heading and exits 2, and ``tools/refresh_derived_docs.py``
    reports that exit as an error rather than as drift, because regenerating
    the documents cannot fix an interpreter that lacks a module or a
    collection whose output could not be read -- and a message that says
    "regenerate" for those sends the reader to the wrong fix.
    """


def pytest_is_importable() -> bool:
    """Whether the interpreter that will collect the counts can import pytest.

    Collection runs ``sys.executable -m pytest``; with pytest absent every
    target used to come back as "collection produced no count", which reads
    as a drift in the documentation when the gate could not measure at all.
    """
    return importlib.util.find_spec("pytest") is not None


def collect_test_count(repo: Path, relative: str) -> int | None:
    """How many tests pytest actually collects from one file, or ``None``."""
    return collect_test_count_or_reason(repo, relative)[0]


#: The caller's environment variables that change what collection prints or
#: collects.  ``PYTEST_ADDOPTS`` is appended to every pytest command line, so a
#: developer's ``PYTEST_ADDOPTS=-q`` turned this gate's ``-q`` into ``-qq``,
#: which drops the "N tests collected" line: measured, six documented files
#: read as "produced no count" against counts that were correct.
_COLLECTION_ENV_REMOVED = ("PYTEST_ADDOPTS",)

#: Set, not defaulted.  ``tests/conftest.py`` imports ``ama_cryptography``, and
#: since INVARIANT-39 a failed POST (a checkout whose native library is not
#: built) makes that import raise; collection then yields no count for every
#: documented file.  Collection enumerates test functions and runs no
#: cryptography, so the diagnostic import -- module stays in ERROR, every
#: cryptographic operation refused -- is exactly what it needs, whatever the
#: caller exported.  ``setdefault`` in ``tools/refresh_derived_docs.py`` kept
#: a caller's ``AMA_POST_DIAGNOSTIC_IMPORT=0`` and reproduced the six false
#: rows; the value is therefore forced here, where the collection runs.
_COLLECTION_ENV_FORCED = {"AMA_POST_DIAGNOSTIC_IMPORT": "1"}


def _collection_env() -> dict[str, str]:
    """The environment the collection subprocess runs under."""
    env = {key: value for key, value in os.environ.items() if key not in _COLLECTION_ENV_REMOVED}
    env.update(_COLLECTION_ENV_FORCED)
    return env


def _exception_summary(lines: list[str]) -> str:
    """The exception a traceback ended in, and the first line of its message.

    ``lines`` is a traceback with any ``INTERNALERROR>`` prefix removed.  The
    exception line is the first unindented line after the LAST ``Traceback``
    header (frames and source lines are indented).  A multi-line message puts
    its substance on the next non-blank line -- ``ama_cryptography``'s POST
    failure reads "refused to initialise: ... FAILED." and then "Root cause:
    ... no native library found ..." -- so that line is kept with it.  The
    LAST line of such a message is its remedy (a re-sign command), which is
    what this gate used to report as the reason.
    """
    starts = [i for i, line in enumerate(lines) if line.startswith("Traceback ")]
    if not starts:
        return ""
    tail = lines[starts[-1] + 1 :]
    for index, line in enumerate(tail):
        if line.strip() and not line[:1].isspace():
            detail = next((rest.strip() for rest in tail[index + 1 :] if rest.strip()), "")
            return f"{line.strip()} {detail}".strip()
    return ""


def _collection_failure_reason(output: str) -> str:
    """The line of a failed collection's output that names its cause."""
    lines = output.splitlines()
    # pytest's own error line (``E   ModuleNotFoundError: ...``) over its
    # closing summary (``no tests collected, 1 error in 0.15s``), which names
    # the count of errors but not their cause.
    errors = [line[1:].strip() for line in lines if line.startswith("E ")]
    if errors:
        return errors[-1]
    # A conftest that raised in ``pytest_configure`` is an INTERNALERROR
    # traceback, whose lines never start with ``E``.
    internal = [
        line[len("INTERNALERROR>") :].removeprefix(" ")
        for line in lines
        if line.startswith("INTERNALERROR>")
    ]
    summary = _exception_summary(internal)
    if summary:
        return summary
    return next((line.strip() for line in reversed(lines) if line.strip()), "")


def collect_test_count_or_reason(repo: Path, relative: str) -> tuple[int | None, str]:
    """How many tests pytest actually collects from one file.

    Uses pytest's own collection rather than counting ``def test_`` lines:
    parametrisation multiplies a single definition into many cases, and it is
    the collected number the documentation is quoting.

    Returns the count and an empty string, or ``None`` and the reason, so a
    collection that fails (a module the file imports is missing, a syntax
    error, a conftest that raised) is reported as what it is rather than as a
    documented figure that no longer matches.  The caller's environment is
    not allowed to decide the answer: ``PYTEST_ADDOPTS`` is removed, the
    diagnostic import is forced (see ``_COLLECTION_ENV_FORCED``), and the
    verbosity is pinned with ``--verbosity=-1``, which is absolute and comes
    after anything the repository's own ``addopts`` contributes -- so the
    summary line this parses is the one pytest prints.  A clean exit whose
    output still carries no count is reported as unparseable, never as zero.
    """
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            relative,
            "--collect-only",
            "--verbosity=-1",
            "-p",
            "no:cacheprovider",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
        env=_collection_env(),
    )
    match = re.search(r"^(\d+)\s+tests? collected", result.stdout, re.M)
    if match:
        return int(match.group(1)), ""
    match = re.search(r"^(\d+)/(\d+) tests collected", result.stdout, re.M)
    if match:
        return int(match.group(2)), ""
    output = result.stdout + result.stderr
    if result.returncode == 0:
        last = next((line.strip() for line in reversed(output.splitlines()) if line.strip()), "")
        return None, (
            "exit 0: could not parse collection output (no 'N tests collected' "
            f"line; last line: {last or 'pytest wrote nothing'!r})"
        )
    reason = _collection_failure_reason(output)
    return None, f"exit {result.returncode}: {reason or 'pytest wrote nothing'}"


#: ``No module named 'yaml'`` as pytest reports it.
_MISSING_MODULE_RE = re.compile(r"ModuleNotFoundError: No module named '([^']+)'")


def _cannot_collect(target: str, reason: str) -> CannotMeasure:
    """The finding for a documented file whose collection produced no count."""
    missing = _MISSING_MODULE_RE.search(reason)
    if missing is None:
        return CannotMeasure(f"{target}: pytest collection produced no count ({reason})")
    return CannotMeasure(
        f"{target}: cannot be collected in this environment: {sys.executable} "
        f"cannot import module '{missing.group(1)}' ({reason}). This is the "
        f"environment, not a documentation drift, and regenerating the documents "
        f"will not fix it. The pre-commit hook's environment carries pytest and "
        f"nothing else, so it lacks '{missing.group(1)}': a test file documented "
        f"with a per-file count may import only the standard library, pytest, "
        f"ama_cryptography and tests at module scope (import anything else "
        f"inside the test that needs it). Elsewhere, install the dev extra "
        f"(pip install -e '.[dev]')."
    )


def check_test_counts(repo: Path) -> list[str]:
    if not pytest_is_importable():
        # Fail closed, but say why: one finding naming the interpreter, not
        # one "no count" row per documented file.
        return [
            CannotMeasure(
                f"pytest is not importable from {sys.executable}, so the documented "
                f"per-file test counts cannot be verified; run this gate from the "
                f"environment that runs the test suite (pip install -e '.[dev]')"
            )
        ]
    problems: list[str] = []
    claims: dict[str, list[tuple[str, int]]] = {}
    for path in _markdown_files(repo):
        for match in _TEST_COUNT_RE.finditer(path.read_text(encoding="utf-8")):
            claims.setdefault(match.group(1), []).append(
                (path.relative_to(repo).as_posix(), int(match.group(2)))
            )
    for target, entries in sorted(claims.items()):
        if not (repo / target).is_file():
            for doc, _ in entries:
                problems.append(f"{doc}: claims a count for {target}, which does not exist")
            continue
        actual, reason = collect_test_count_or_reason(repo, target)
        if actual is None:
            problems.append(_cannot_collect(target, reason))
            continue
        for doc, claimed in entries:
            if claimed != actual:
                problems.append(
                    f"{doc}: says {target} has {claimed} tests; pytest collects {actual}"
                )
    return problems


def check_record_counts(repo: Path) -> list[str]:
    problems: list[str] = []
    corpora = {p.name: p for p in (repo / "tests" / "kat").rglob("*.json")}
    for path in _markdown_files(repo):
        for match in _RECORD_COUNT_RE.finditer(path.read_text(encoding="utf-8")):
            name, claimed = match.group(1), int(match.group(2))
            target = corpora.get(Path(name).name)
            doc = path.relative_to(repo).as_posix()
            if target is None:
                problems.append(f"{doc}: claims {claimed} records for {name}, which does not exist")
                continue
            try:
                records = json.loads(target.read_text(encoding="utf-8")).get("records")
            except json.JSONDecodeError as exc:
                problems.append(f"{doc}: {name} is not valid JSON ({exc})")
                continue
            if not isinstance(records, list):
                problems.append(f"{doc}: {name} has no 'records' array")
                continue
            if len(records) != claimed:
                problems.append(f"{doc}: says {name} has {claimed} records; it has {len(records)}")
    return problems


def check_wycheproof_counts(repo: Path) -> list[str]:
    problems: list[str] = []
    manifest_path = repo / "wycheproof_vectors" / "manifest.json"
    if not manifest_path.is_file():
        return problems
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest.get("files", {})
    for path in _markdown_files(repo):
        for match in _WYCHEPROOF_RE.finditer(path.read_text(encoding="utf-8")):
            claimed = int(match.group(1))
            doc = path.relative_to(repo).as_posix()
            named = _BACKTICKED.findall(match.group(2))
            if not named:
                problems.append(f"{doc}: a Wycheproof count names no corpus files")
                continue
            total = 0
            for stem in named:
                # The documentation names the suite (`ecdsa_secp256r1_sha256`);
                # the manifest keys the vendored file (`..._test.json`). Try
                # both so a document can read naturally without the checker
                # demanding a filename in prose.
                candidates = [stem, f"{stem}.json", f"{stem}_test.json"]
                key = next((k for k in candidates if k in files), candidates[-1])
                entry = files.get(key)
                if entry is None:
                    problems.append(
                        f"{doc}: names Wycheproof corpus {key}, which the manifest " "does not list"
                    )
                    total = -1
                    break
                total += int(entry["actualTests"])
            if total >= 0 and total != claimed:
                problems.append(
                    f"{doc}: says {claimed} vectors across {', '.join(named)}; the "
                    f"manifest totals {total}"
                )
    return problems


#: The gap between two words of a count claim.
#:
#: Markdown reflows prose, so a claim is the same claim whether or not a soft
#: line wrap falls inside it — and every prose pattern here used to spell the
#: gap as one literal space.  A C-suite figure wrapped between "C" and "suite"
#: in the CHANGELOG's live section, and the same stale figure on one line would
#: have failed this gate while the wrapped one passed it: the gate missed the
#: claim it was written for because of where an editor broke a line.  A gap is
#: now any run of spaces and tabs, a single newline, and the ``>`` that
#: continues a blockquote line.  A blank line is not a gap: a paragraph break
#: ends a claim.  Bounded (16, and 64 inside the look-ahead) for the ReDoS
#: reason recorded on ``_AGGREGATE_RE`` below.
_GAP = r"(?:[ \t>]|\n(?![ \t>]{0,64}\n)){1,16}"

#: A figure as the prose writes it: digits, optionally with thousands
#: separators.  Bounded for the same reason as ``_GAP``.
_FIGURE = r"(\d[\d,]{0,14})"

#: Aggregate claims: "3,099 test functions across 130 Python test files".
#:
#: These are the figures docs/METRICS_REPORT.md calls authoritative and README
#: and ARCHITECTURE.md restate. Nothing checked them, so they drifted three
#: releases' worth (3,057/127 against a tree with 3,099/130) while this gate
#: passed — it only ever verified per-file claims. The report even publishes
#: the reproduction command; this just runs it.
#: Every quantifier here is bounded.  Unbounded ``[\d,]+`` / ``\s+`` made
#: ``search`` re-run the quantifier from every start offset — quadratic on a
#: long run of digits (measured 4.0x per doubling, 368 ms at 6,000 chars),
#: the polynomial-ReDoS shape CodeQL reports.  The inputs are Markdown files
#: in this repository rather than anything remote, but a count like "3,534"
#: is never more than a handful of characters and the whitespace between two
#: words is never a kilobyte, so the bounds cost nothing and remove the shape.
_AGGREGATE_RE = re.compile(
    r"([\d,]{1,15})\s{1,8}(?:static\s{1,8})?(?:Python\s{1,8})?"
    r"test\s{1,8}functions\s{1,8}across\s{1,8}([\d,]{1,15})\s{1,8}"
    r"(?:Python\s{1,8})?(?:test\s{1,8})?files?"
)

#: "248 Python test modules" — AGENTS.md's spelling of the same file count.
#: It sat nine below the tree (257) because no pattern here matched it and no
#: pass of ``tools/update_docs.py`` rewrote it, in the one document that calls
#: itself binding and asks to be read before the first tool call.  Checked
#: against the same static measure as ``_AGGREGATE_RE``'s file count.
_PY_TEST_MODULES_RE = re.compile(rf"{_FIGURE}{_GAP}Python{_GAP}test{_GAP}modules\b")

#: Same two numbers, as they appear in the METRICS_REPORT table rows.
_METRICS_FILES_RE = re.compile(
    r"\|\s*Python test files under `tests/` matching the static regex\s*\|\s*([\d,]+)\s*\|"
)
_METRICS_FUNCS_RE = re.compile(
    r"\|\s*Syntactic `def test_` matches under `tests/\*\*/\*\.py`\s*\|\s*\*\*([\d,]+)\*\*\s*\|"
)

#: A revision-history row: "| 3.5.0 | 2026-07-30 | Re-measured ... |".
#:
#: Those rows are records of what was true at a past release, not claims about
#: the current tree, and the repository's convention is to leave them verbatim
#: (see the `baseline_change_log` entries in benchmarks/ and the note in
#: check_version_consistency.py). Matching them would make every historically
#: accurate entry a permanent failure and force the gate to be disabled.
_HISTORY_ROW_RE = re.compile(r"^\|\s*\d+\.\d+\.\d+[^|]*\|\s*20\d\d-\d\d-\d\d\s*\|")


def _without_history_rows(text: str) -> str:
    """``text`` with every revision-history row blanked.

    Blanked, not deleted: a deleted row would join the lines on either side
    of it, and a claim pattern that tolerates a soft wrap (``_GAP``) could then
    read one claim across the gap the row left.  A blank line is a paragraph
    break, which ``_GAP`` never crosses.
    """
    return "\n".join("" if _HISTORY_ROW_RE.match(line) else line for line in text.splitlines())


_DEF_TEST_RE = re.compile(r"^\s*def test_", re.MULTILINE)


#: The Lines of Code table in docs/METRICS_REPORT.md — BOTH columns.
#:
#: History of this gate, kept because each stage failed differently. First
#: nothing was gated, and both columns drifted. Then the Files column was
#: gated (4.0.0) while the line totals were left out on the argument that
#: "``wc -l`` moves on every commit and a gate that fails on every commit is
#: one that gets disabled" — and the totals drifted again, silently, within
#: two days of being re-measured (measured at 8d72b8c: four of seven totals
#: stale). The argument identified a real operational cost but drew the
#: wrong conclusion: the fix for "the gate fails whenever the tree changes"
#: is a one-command regenerator, not an ungated number. ``python
#: tools/update_docs.py --loc`` rewrites every gated figure from the same
#: measurement functions this checker verifies with, so keeping the gate
#: green after a change is one command, and a figure that was not
#: re-measured cannot survive review.
#:
#: Counting rules, stated exactly (the report publishes the matching
#: reproduction commands): files are enumerated with ``git ls-files`` —
#: tracked files only, so virtualenvs, build directories and generated
#: ``src/cython/*.c`` can never leak into a measurement — and lines are
#: counted as ``\n`` bytes per file (exact ``wc -l`` semantics,
#: locale-independent; trailing-newline-free files under-count by one).
#: For a directory that is not a git checkout (this gate's own test
#: fixtures) the enumeration falls back to a sorted filesystem walk
#: excluding ``.git``; the real repository always takes the git path.
_LOC_WHOLE_SUFFIX_RE = re.compile(r"\.(py|c|h|pyx|pxd|md|yml|yaml|toml|json|cmake)$")


def _loc_is_library_python(path: str) -> bool:
    return path.startswith("ama_cryptography/") and path.endswith(".py")


def _loc_is_native_c(path: str) -> bool:
    return (path.startswith("src/c/") or path.startswith("include/")) and path.endswith(
        (".c", ".h")
    )


def _loc_is_top_level_python(path: str) -> bool:
    return "/" not in path and path.endswith(".py")


def _loc_is_tests_python(path: str) -> bool:
    return path.startswith("tests/") and path.endswith(".py")


def _loc_is_cython(path: str) -> bool:
    return path.endswith((".pyx", ".pxd"))


def _loc_is_whole_project(path: str) -> bool:
    if path.startswith("src/cython/") and path.endswith(".c"):
        return False  # cythonize output; .gitignore excludes it, belt-and-braces
    basename = path.rsplit("/", 1)[-1]
    return (
        bool(_LOC_WHOLE_SUFFIX_RE.search(path))
        or basename == "CMakeLists.txt"
        or basename == "Makefile"
    )


#: Row label -> path predicate, in table order. Every row is gated on both
#: columns.
_LOC_TABLE_ROWS: dict[str, Callable[[str], bool]] = {
    "Library Python (`ama_cryptography/*.py`)": _loc_is_library_python,
    "Native C (`src/c/**/*.c`, `include/**/*.h`)": _loc_is_native_c,
    "Library total (Python + C + headers)": lambda p: _loc_is_library_python(p)
    or _loc_is_native_c(p),
    "Top-level Python (monitors, benchmarks, demos)": _loc_is_top_level_python,
    "Tests (`tests/**/*.py`)": _loc_is_tests_python,
    "Cython (`*.pyx`, `*.pxd`)": _loc_is_cython,
    "**Whole project** (source + docs + config)": _loc_is_whole_project,
}


#: Tracked files the BUILD rewrites in place, excluded from every LoC row.
#:
#: Line counts are read from the working tree, and CI runs the suite after
#: ``pip install -e .`` has re-signed the integrity artefact.  The re-signed
#: ``_integrity_signature.py`` is not the committed one: its binding-digest
#: dict is ``{}`` in a tree that has not built the binding extensions and one
#: line per bound extension afterwards — six on a CI editable install — so
#: the same commit measured 38,195 lines for `ama_cryptography/*.py` before
#: the build and 38,202 after it.  That difference is what failed
#: ``test_the_real_tree_matches_every_claim`` on every Windows lane at
#: 7432e0d (job 97221692001: "says 38,195 ... measured 38202") while the
#: same gate passed on a fresh checkout: a number that depends on whether a
#: build has run is not a property of the commit, and no static count can
#: pin it.  The file's own accuracy is enforced by a stronger instrument
#: than a line count — it is the Ed25519-signed integrity artefact the
#: import-time verifier checks byte-for-byte.
_LOC_BUILD_REWRITTEN = frozenset(
    {
        "ama_cryptography/_integrity_signature.py",
        "ama_cryptography/_integrity_digest.txt",
    }
)


def _loc_tracked_files(repo: Path) -> list[str]:
    """Tracked files as repo-relative POSIX paths.

    ``git ls-files`` is authoritative; the sorted filesystem walk exists only
    for non-git fixture directories in this gate's own tests and excludes
    nothing beyond ``.git`` (fixtures are clean by construction).  Files the
    build rewrites in place (``_LOC_BUILD_REWRITTEN``) are excluded in both
    modes, for the reason documented on the constant.
    """
    return [p for p in _worktree_names(repo) if p not in _LOC_BUILD_REWRITTEN]


def measure_loc_table(repo: Path) -> dict[str, tuple[int, int]]:
    """``{row label: (file_count, line_count)}`` for every gated row."""
    counts: dict[str, tuple[int, int]] = {}
    tracked = _loc_tracked_files(repo)
    lines_cache: dict[str, int] = {}

    def _lines(rel: str) -> int:
        if rel not in lines_cache:
            lines_cache[rel] = (repo / rel).read_bytes().count(b"\n")
        return lines_cache[rel]

    for label, predicate in _LOC_TABLE_ROWS.items():
        selected = [p for p in tracked if predicate(p)]
        counts[label] = (len(selected), sum(_lines(p) for p in selected))
    return counts


def measure_scope_composition(repo: Path) -> dict[str, tuple[int, str]]:
    """``{composition row label: (line_count, percent_string)}``.

    The remainder row is derived by subtraction, so the composition always
    sums to the whole-project total by construction.
    """
    table = measure_loc_table(repo)
    whole = table["**Whole project** (source + docs + config)"][1]
    library = table["Library total (Python + C + headers)"][1]
    tests_lines = table["Tests (`tests/**/*.py`)"][1]
    top = table["Top-level Python (monitors, benchmarks, demos)"][1]
    cython = table["Cython (`*.pyx`, `*.pxd`)"][1]
    remainder = whole - library - tests_lines - top - cython

    def _pct(x: int) -> str:
        return f"{x / whole * 100:.1f}%" if whole else "0.0%"

    return {
        "Library (Python + C + headers)": (library, _pct(library)),
        "Tests": (tests_lines, _pct(tests_lines)),
        "Top-level Python": (top, _pct(top)),
        "Cython": (cython, _pct(cython)),
        "Everything else (remainder)": (remainder, _pct(remainder)),
        "**Whole-project total**": (whole, "100%"),
    }


def measure_tracked_json_lines(repo: Path) -> int:
    """Lines across tracked ``*.json`` — the corpus-dominance figure the
    Scope Composition prose quotes."""
    return sum(
        (repo / p).read_bytes().count(b"\n")
        for p in _loc_tracked_files(repo)
        if p.endswith(".json")
    )


def _loc_row_re(label: str) -> re.Pattern[str]:
    # Cells may be bold (``**86,620**``); a legacy Files cell may be ``—``
    # (the 4.0.0 table left three rows uncounted — the checker treats that
    # as a failure and the regenerator fills the real count).
    return re.compile(
        rf"\|\s*{re.escape(label)}\s*\|"
        rf"\s*\**\s*(\d[\d,]*|—)\s*\**\s*\|"
        rf"\s*\**\s*(\d[\d,]*)\s*\**\s*\|"
    )


def _composition_row_re(label: str) -> re.Pattern[str]:
    return re.compile(
        rf"\|\s*{re.escape(label)}\s*\|\s*\**\s*(\d[\d,]*)\s*\**\s*\|\s*\**\s*([\d.]+%)\s*\**\s*\|"
    )


def _num(raw: str) -> int:
    return int(raw.replace(",", ""))


def check_loc_table_file_counts(repo: Path) -> list[str]:
    """Every row of the LoC table must state the file AND line counts it
    measures, and the Scope Composition table must agree with the same
    measurement (function name kept from the Files-only 4.0.0 gate; it now
    gates both columns)."""
    problems: list[str] = []
    report = repo / "docs" / "METRICS_REPORT.md"
    if not report.is_file():
        return [f"{report} is missing; the LoC table cannot be checked"]
    text = report.read_text(encoding="utf-8")

    table = measure_loc_table(repo)
    for label, (files_measured, lines_measured) in table.items():
        matches = _loc_row_re(label).findall(text)
        if not matches:
            problems.append(
                f"docs/METRICS_REPORT.md: no LoC-table row found for {label!r}; "
                "the row was renamed or removed and this check stopped checking it"
            )
            continue
        for claimed_files, claimed_lines in matches:
            if claimed_files == "—" or _num(claimed_files) != files_measured:
                problems.append(
                    f"docs/METRICS_REPORT.md: LoC table says {claimed_files} files for "
                    f"{label}; measured {files_measured}"
                )
            if _num(claimed_lines) != lines_measured:
                problems.append(
                    f"docs/METRICS_REPORT.md: LoC table says {claimed_lines} lines for "
                    f"{label}; measured {lines_measured} "
                    "(re-measure with: python tools/update_docs.py --loc)"
                )

    composition = measure_scope_composition(repo)
    for label, (lines_measured, pct) in composition.items():
        matches2 = _composition_row_re(label).findall(text)
        if not matches2:
            problems.append(f"docs/METRICS_REPORT.md: no Scope Composition row found for {label!r}")
            continue
        for claimed_lines, claimed_pct in matches2:
            if _num(claimed_lines) != lines_measured:
                problems.append(
                    f"docs/METRICS_REPORT.md: Scope Composition says {claimed_lines} "
                    f"lines for {label}; measured {lines_measured}"
                )
            if claimed_pct != pct:
                problems.append(
                    f"docs/METRICS_REPORT.md: Scope Composition says {claimed_pct} "
                    f"for {label}; measured {pct}"
                )

    json_lines = measure_tracked_json_lines(repo)
    for claimed in re.findall(r"\((\d[\d,]*) lines of\s*`\*\.json`", text):
        if _num(claimed) != json_lines:
            problems.append(
                f"docs/METRICS_REPORT.md: prose says {claimed} lines of *.json; "
                f"measured {json_lines}"
            )
    return problems


#: Named on every count this gate can fail on, because a gate that reports a
#: number without the command that fixes it is a gate people work around.  The
#: LoC half already carried ``--loc``; the static test counts had to be found
#: and hand-edited across three documents, which is the asymmetry
#: ``update_docs.update_static_test_counts`` closes.
_REMEASURE_HINT = "re-measure with: python tools/update_docs.py --counts"


def measure_static_test_counts(repo: Path) -> tuple[int, int]:
    r"""Return ``(function_count, file_count)`` for ``tests/**/*.py``.

    Deliberately the same syntactic ``^\s*def test_`` match that
    docs/METRICS_REPORT.md publishes as its reproduction command, not pytest
    collection: a static count and a collected count legitimately differ
    (parametrisation, skips, collection errors), and the documents quote the
    static one. Measuring it a different way here would produce a gate that
    disagrees with correct documentation.

    The files are the ones git tracks (:func:`_tracked_or_walked`), not every
    ``*.py`` on disk: an untracked ``tests/test_scratch.py`` is not part of
    the commit and CI's clean checkout never sees it, but the filesystem walk
    counted it, so the pre-commit hook failed nine count rows (and the visual
    assets) on a tree CI would pass.
    """
    functions = 0
    files = 0
    for path in _tracked_or_walked(repo, "tests", "*.py"):
        hits = len(_DEF_TEST_RE.findall(path.read_text(encoding="utf-8")))
        if hits:
            files += 1
            functions += hits
    return functions, files


def check_aggregate_test_counts(repo: Path) -> list[str]:
    problems: list[str] = []
    functions, files = measure_static_test_counts(repo)

    def _num(raw: str) -> int:
        return int(raw.replace(",", ""))

    for path in _markdown_files(repo):
        rel = path.relative_to(repo).as_posix()
        text = path.read_text(encoding="utf-8")
        live = _without_history_rows(text)
        for claimed_funcs, claimed_files in _AGGREGATE_RE.findall(live):
            if _num(claimed_funcs) != functions:
                problems.append(
                    f"{rel}: claims {claimed_funcs} test functions; "
                    f"`grep -rE '^\\s*def test_' tests/` finds {functions} "
                    f"({_REMEASURE_HINT})"
                )
            if _num(claimed_files) != files:
                problems.append(
                    f"{rel}: claims {claimed_files} test files; {files} contain a "
                    f"test function ({_REMEASURE_HINT})"
                )
        for claimed in _METRICS_FILES_RE.findall(live):
            if _num(claimed) != files:
                problems.append(
                    f"{rel}: table says {claimed} test files; measured {files} "
                    f"({_REMEASURE_HINT})"
                )
        for claimed in _PY_TEST_MODULES_RE.findall(live):
            if _num(claimed) != files:
                problems.append(
                    f"{rel}: claims {claimed} Python test modules; {files} files "
                    f"under tests/ contain a test function ({_REMEASURE_HINT})"
                )
        for claimed in _METRICS_FUNCS_RE.findall(live):
            if _num(claimed) != functions:
                problems.append(
                    f"{rel}: table says {claimed} `def test_` matches; measured "
                    f"{functions} ({_REMEASURE_HINT})"
                )
    return problems


# ---------------------------------------------------------------------------
# Fuzz-target count.
#
# How many libFuzzer harnesses the repository builds is a fact that lives in
# ``fuzz/CMakeLists.txt`` and is already enforced, harness by harness, by
# ``tools/check_fuzz_target_registration.py``.  The prose restates it — README,
# ARCHITECTURE.md, ENHANCED_FEATURES.md, CRYPTO_REVIEW_CHECKLIST.md,
# docs/oss-fuzz-onboarding.md and THREAT_MODEL.md each quote a target count —
# and, unchecked, those restatements had drifted to 11, 12, 13 and 16 across
# six documents, only one of which stated the correct 15, against a tree that
# builds fifteen.  This checks them against the one authority instead of
# maintaining another number by hand: the count is *imported* from the
# registration tool, never re-derived here, so the two cannot disagree.
#
# ``fuzz_rng.c`` is a support translation unit — it supplies
# ``__wrap_ama_randombytes`` to ``fuzz_frost`` — not a harness, which is why the
# authority is "libFuzzer entry points" (16 today), not "``fuzz_*.c`` files"
# (17). A document may legitimately state either, so only the entry-point
# figure — the one that says how many fuzzers actually run — is gated; the
# source-file count is left to the prose.
#
# A count is a count however it is spelled and wherever the line breaks.  The
# rule used to match digits only, one physical line at a time, and only lines
# that themselves said "fuzz".  INVARIANTS.md said the OSS-Fuzz job "builds
# fifteen fuzzers" and called the harnesses "the fifteen C / harnesses" (wrapped
# at the slash, in a paragraph whose fuzz mention is three lines further down)
# against a tree that builds sixteen, and both sentences passed.  The claim is
# therefore read per PARAGRAPH (consecutive non-blank lines, joined), the
# number may be written as a word, and "fuzzers" is a noun it recognises.
_WORD_NUMBERS = {
    word: value
    for value, word in enumerate(
        "zero one two three four five six seven eight nine ten eleven twelve "
        "thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty".split()
    )
}
#: Longest word first, so "sixteen" is never read as "six" and a remainder.
_NUMBER_WORD_ALTERNATION = "|".join(sorted(_WORD_NUMBERS, key=len, reverse=True))

#: Bounded for the same reason as _AGGREGATE_RE above: ``\d+``, ``[\w-]*``
#: and ``\s+`` were all unbounded (4.1x per doubling, 363 ms at 6,000 chars).
#: Two adjectives of at most 40 characters each is the shape this is for
#: ("15 libFuzzer entry points", "16 fuzz targets", "sixteen C harnesses").
#: The leading ``\b`` is load-bearing once words are accepted: without it
#: "standalone libFuzzer targets" reads as "one libFuzzer targets".  "fuzzers"
#: is accepted only in the plural, because "non-zero causes the fuzzer to
#: abort" is an instruction, not a count.
#: The count must not follow a hyphen, dot or word character: "ML-DSA-65 and
#: Ed25519 verifiers the harnesses drive" is an algorithm name, not a count,
#: and without the look-behind the regenerator rewrote it to "ML-DSA-17".
_FUZZ_COUNT_RE = re.compile(
    rf"(?<![\w.-])\b(\d{{1,9}}|{_NUMBER_WORD_ALTERNATION})\s{{1,8}}"
    r"(?:[A-Za-z][\w-]{0,40}\s{1,8}){0,2}(?:targets?|harnesses?|fuzzers)\b",
    re.IGNORECASE,
)


def _fuzz_count_claims(text: str) -> list[str]:
    """The number token of every fuzz-target count claim in ``text``.

    One paragraph at a time — consecutive non-blank lines, whitespace-joined —
    and only paragraphs that mention fuzzing, so an unrelated "N targets"
    elsewhere is not swept in while a claim wrapped across a line break is
    still seen.  Revision-history rows are dropped before joining, for the same
    reason ``check_aggregate_test_counts`` skips them: they record what was
    true at a past release and are meant to read stale.
    """
    claims: list[str] = []
    for paragraph in re.split(r"\n[ \t]*\n", text):
        live = [line.strip() for line in paragraph.splitlines() if not _HISTORY_ROW_RE.match(line)]
        joined = " ".join(live)
        if "fuzz" not in joined.lower():
            continue
        claims.extend(match.group(1) for match in _FUZZ_COUNT_RE.finditer(joined))
    return claims


#: "85 native entry points" / "10 Cython binding entry points" — the figures
#: INVARIANTS.md and the CHANGELOG publish for the error-state gating surface,
#: naming `tools/check_error_state_gating.py` as authoritative while carrying a
#: number that had drifted away from it (85 published, 86 reported).
_NATIVE_ENTRY_RE = re.compile(
    rf"{_FIGURE}{_GAP}native{_GAP}(?:plus{_GAP}\d{{1,9}}{_GAP}Cython{_GAP})?entry{_GAP}points"
)
_CYTHON_ENTRY_RE = re.compile(rf"{_FIGURE}{_GAP}Cython{_GAP}(?:binding{_GAP})?entry{_GAP}points")

#: "the 54 declassification points and 84 optimizer barriers" -- the two
#: totals `tools/check_ct_markers.py` pins per file.  The same shape as the
#: entry-point figures above, one document over: CONSTANT_TIME_VERIFICATION.md
#: names that tool and published 85 barriers while the tool counted 87, through
#: two changes that each moved the pin and neither the sentence.
_CT_MARKERS_RE = re.compile(
    rf"{_FIGURE}{_GAP}declassification{_GAP}points{_GAP}and{_GAP}{_FIGURE}{_GAP}"
    rf"optimi[sz]er{_GAP}barriers"
)

#: "59 C test suites (62 translation units)" and the bare "59 C test suites".
_C_SUITE_PAREN_RE = re.compile(
    rf"{_FIGURE}{_GAP}C{_GAP}test{_GAP}suites{_GAP}\({_FIGURE}{_GAP}translation{_GAP}units\)"
)
_C_SUITE_BARE_RE = re.compile(rf"{_FIGURE}{_GAP}C{_GAP}test{_GAP}suites")

#: The OTHER spellings of the same claim.  The two patterns above match the
#: phrasing README.md happens to use; three live documents said the same thing
#: differently and none of them was checked:
#:
#:   docs/METRICS_REPORT.md  | `test_*.c` files under `tests/c/` ... | 59 |
#:   ARCHITECTURE.md         59 `test_*.c` registered via ctest in `tests/c/`
#:   CHANGELOG.md            the C suite is 59 files / 62 translation units
#:
#: against a tree with 60 and 63 — and docs/METRICS_REPORT.md is the document
#: README calls authoritative, whose own preamble says "if a documented count
#: and this report disagree, the count is the bug".  Here the report was.
_C_SUITE_TABLE_RE = re.compile(
    r"`test_\*\.c`\s+files\s+under\s+`tests/c/`[^|\n]*\|\s*(\d[\d,]*)\s*\|"
)
_C_SUITE_CTEST_RE = re.compile(r"(\d[\d,]*)\s+`test_\*\.c`\s+registered\s+via\s+ctest")
#: "suite files", not "files": a "suite" is a ``tests/c/test_*.c`` and a
#: "translation unit" is any ``.c`` under ``tests/c``, so the second number is
#: the file count and calling the first one "files" made the sentence read as
#: "60 files / 63 files".  The optional group keeps the older spelling
#: matching, so a document that has not been reworded is still checked rather
#: than silently skipped.
_C_SUITE_FILES_UNITS_RE = re.compile(
    rf"C{_GAP}suite{_GAP}is{_GAP}{_FIGURE}{_GAP}(?:suite{_GAP})?files{_GAP}/{_GAP}{_FIGURE}"
    rf"{_GAP}translation{_GAP}units"
)

#: README's version-stamped C library inventory.  Two counts, neither checked:
#: "Top-level `src/c/*.c` — 27 translation units" against a tree with 29 (both
#: ama_pbkdf2.c and ama_sha512.c were added on this branch and compiled
#: unconditionally), and "25 modules + `__init__` + `__main__`" against 27.  An
#: inventory presented with a version number should be measured, not
#: transcribed.
_SRC_C_UNITS_RE = re.compile(
    rf"Top-level{_GAP}`src/c/\*\.c`\s{{0,16}}[—-]\s{{0,16}}{_FIGURE}{_GAP}translation{_GAP}units"
)
_PACKAGE_MODULES_RE = re.compile(
    rf"`ama_cryptography/`,\s{{0,16}}{_FIGURE}{_GAP}modules{_GAP}\+{_GAP}`__init__`{_GAP}\+"
    rf"{_GAP}`__main__`"
)

#: README's `src/c/internal/` line, which states both halves of that directory.
#: It said "5 `.h`" against a tree holding eight, one row from inventories that
#: ARE gated — the shape the 2026-08-01 METRICS_REPORT entry named: "a row whose
#: neighbour is checked reads as checked".
_SRC_C_INTERNAL_RE = re.compile(
    r"`src/c/internal/`\s*[—-]\s*(\d[\d,]*) `\.c`.*?;\s*(\d[\d,]*) `\.h`"
)


def count_error_state_entry_points() -> tuple[int, int]:
    """The authoritative gated-surface counts, from the gate that owns them.

    Imported rather than re-derived, for the reason this module exists: a fact
    is declared once and every other mention is checked against it.
    """
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from tools import check_error_state_gating as gating

    return gating.entry_point_counts()


def count_ct_markers() -> tuple[int, int]:
    """(declassification points, optimizer barriers), from the gate that pins them."""
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from tools import check_ct_markers as markers

    return (
        sum(len(sites) for sites in markers.DECLASSIFY_SITES.values()),
        sum(markers.BARRIER_SITES.values()),
    )


def measure_c_suite_counts(repo: Path) -> tuple[int, int]:
    """(C test suites, C translation units) under ``tests/c``.

    A "suite" is a ``tests/c/test_*.c`` — one executable per file.  A
    "translation unit" is any ``.c`` under ``tests/c``, which additionally
    counts the bench and equivalence helpers that are compiled but are not
    themselves suites.  Both figures appear in README.md, and neither was
    checked by anything: adding a C test moved them and no gate noticed.
    Tracked files only, for the reason given on
    :func:`measure_static_test_counts`.
    """
    suites = len(_tracked_or_walked(repo, "tests/c", "test_*.c"))
    units = len(_tracked_or_walked(repo, "tests/c", "*.c"))
    return suites, units


#: The CHANGELOG is excluded from ``_markdown_files`` as "historical by
#: definition" (as are the development journals under ``docs/changelog/``,
#: which hold only dated history), which is right for released sections and
#: wrong for the one at the top: ``## [X.Y.Z] - Unreleased`` describes the
#: release being built, and a wrong figure there is a wrong figure in the
#: release notes, not a record of what was once true.  Both drifted counts this
#: pair of checks was written for had an occurrence in exactly that section.
_UNRELEASED_HEADING_RE = re.compile(r"^##\s*\[[^\]]+\]\s*-\s*Unreleased\s*$", re.I)
_ANY_VERSION_HEADING_RE = re.compile(r"^##\s*\[")


def changelog_unreleased_section(repo: Path) -> str:
    """The text of the CHANGELOG's ``- Unreleased`` section, or ``""``.

    Returns empty when there is no such section — which is the state right
    after a release is dated — so the checks below simply find nothing rather
    than failing on a file shape they did not expect.

    What it reads is the VERSION section still headed ``Unreleased`` — the
    release notes of the release being built.  It does not read the bare
    ``## [Unreleased]`` section above it, and that is deliberate rather than an
    oversight: the bare section holds dated development entries, the same kind
    that were moved verbatim to ``docs/changelog/`` because a dated entry
    records the tree on its date, and a correction entry quotes the figure it
    corrected ("row 1 of the table said 105 native entry points").  Those
    entries do not ship as they stand: ``tools/check_release_state.py`` refuses
    a tag while the bare section holds anything.
    """
    path = repo / "CHANGELOG.md"
    if not path.is_file():
        return ""
    lines = path.read_text(encoding="utf-8").splitlines()
    out: list[str] = []
    inside = False
    for line in lines:
        if _UNRELEASED_HEADING_RE.match(line):
            inside = True
            continue
        if inside and _ANY_VERSION_HEADING_RE.match(line):
            break
        if inside:
            out.append(line)
    return "\n".join(out)


def _live_documents(repo: Path) -> list[tuple[str, str]]:
    """(display name, text) for every document these checks read.

    Markdown under the documented roots, with history rows filtered, plus the
    CHANGELOG's unreleased section.
    """
    docs: list[tuple[str, str]] = []
    for path in _markdown_files(repo):
        text = path.read_text(encoding="utf-8")
        live = _without_history_rows(text)
        docs.append((path.relative_to(repo).as_posix(), live))
    unreleased = changelog_unreleased_section(repo)
    if unreleased:
        docs.append(("CHANGELOG.md [Unreleased]", unreleased))
    return docs


def check_entry_point_counts(repo: Path) -> list[str]:
    problems: list[str] = []
    try:
        native, cython = count_error_state_entry_points()
    except Exception as exc:  # gate absent or renamed — fail loud, never skip
        return [f"cannot resolve the authoritative entry-point counts: {exc}"]

    def _num(raw: str) -> int:
        return int(raw.replace(",", ""))

    for rel, live in _live_documents(repo):
        for claimed in _NATIVE_ENTRY_RE.findall(live):
            if _num(claimed) != native:
                problems.append(
                    f"{rel}: says {claimed} native entry points; "
                    f"tools/check_error_state_gating.py reports {native}"
                )
        for claimed in _CYTHON_ENTRY_RE.findall(live):
            if _num(claimed) != cython:
                problems.append(
                    f"{rel}: says {claimed} Cython binding entry points; "
                    f"tools/check_error_state_gating.py reports {cython}"
                )
    return problems


def check_c_suite_counts(repo: Path) -> list[str]:
    problems: list[str] = []
    suites, units = measure_c_suite_counts(repo)

    def _num(raw: str) -> int:
        return int(raw.replace(",", ""))

    for rel, live in _live_documents(repo):
        for claimed_suites, claimed_units in _C_SUITE_PAREN_RE.findall(live):
            if _num(claimed_suites) != suites:
                problems.append(
                    f"{rel}: says {claimed_suites} C test suites; "
                    f"`tests/c/**/test_*.c` counts {suites}"
                )
            if _num(claimed_units) != units:
                problems.append(
                    f"{rel}: says {claimed_units} C translation units; "
                    f"`tests/c/**/*.c` counts {units}"
                )
        # The bare form, minus the ones the parenthesised pattern already saw.
        paren_hits = {m[0] for m in _C_SUITE_PAREN_RE.findall(live)}
        for claimed in _C_SUITE_BARE_RE.findall(live):
            if claimed in paren_hits:
                continue
            if _num(claimed) != suites:
                problems.append(
                    f"{rel}: says {claimed} C test suites; "
                    f"`tests/c/**/test_*.c` counts {suites}"
                )
        # The three spellings the patterns above cannot see.
        for claimed in _C_SUITE_TABLE_RE.findall(live) + _C_SUITE_CTEST_RE.findall(live):
            if _num(claimed) != suites:
                problems.append(
                    f"{rel}: says {claimed} `test_*.c` files under tests/c/; "
                    f"the tree has {suites}"
                )
        for claimed_suites, claimed_units in _C_SUITE_FILES_UNITS_RE.findall(live):
            if _num(claimed_suites) != suites:
                problems.append(
                    f"{rel}: says the C suite is {claimed_suites} files; " f"the tree has {suites}"
                )
            if _num(claimed_units) != units:
                problems.append(
                    f"{rel}: says the C suite is {claimed_units} translation units; "
                    f"the tree has {units}"
                )
    return problems


def _worktree_names(repo: Path, *pathspecs: str) -> list[str]:
    """Repo-relative POSIX paths matching ``pathspecs``: in a git checkout the
    files git tracks, outside one (no ``.git``: a source tarball, or a non-git
    fixture directory in this gate's own tests) the files on disk.

    Only the absence of a repository selects the walk.  This used to return
    None on ANY git failure and also listed without ``-z``, so a non-ASCII
    name came back C-quoted and a broken git in a real checkout quietly
    switched the gate to globbing the working tree.  Enumeration now goes
    through ``tools/_repo.py``'s ``worktree_names``: ``-z``, the same
    pathspec match in both modes, and ``TrackedFilesError`` if git fails or a
    tracked path is not a regular file on disk.  Each caller used to pair
    git's list with its own fallback (a glob, a recursive glob, a walk), and
    the glob's names were absolute where git's were relative.
    """
    root = str(Path(__file__).resolve().parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)
    from tools._repo import worktree_names

    return worktree_names(repo, *pathspecs)


def _tracked_or_globbed(repo: Path, pattern: str) -> list[str]:
    # `:(glob)` pathspec magic: without it git's wildmatch lets `*` cross a
    # `/`, so `src/c/*.c` also matched src/c/avx2/*.c and friends -- 61 files
    # where the directory holds 29.  The gate caught it on the first run,
    # which is what it is for.
    return _worktree_names(repo, f":(glob){pattern}")


def _tracked_or_walked(repo: Path, directory: str, pattern: str) -> list[Path]:
    """Files matching ``pattern`` at any depth under ``repo/directory``.

    In a git checkout, the files git tracks -- the index, which is what the
    commit will carry and all a clean CI checkout holds; pre-commit stashes
    unstaged edits, so during the hook their content is the staged content
    too.  Outside git (a source tarball, a fixture directory), the files on
    disk the same pathspec matches; on a ``git archive`` of this tree that is
    the list the recursive glob it replaced returned.
    """
    return [repo / name for name in _worktree_names(repo, f":(glob){directory}/**/{pattern}")]


def _tracked_or_globbed_names(repo: Path, pattern: str) -> list[str]:
    return [Path(p).name for p in _tracked_or_globbed(repo, pattern)]


def measure_source_inventory(repo: Path) -> tuple[int, int]:
    """(top-level ``src/c/*.c`` count, package module count).

    The module count excludes ``__init__.py`` and ``__main__.py``, matching the
    README's own "N modules + ``__init__`` + ``__main__``" phrasing, and reads
    the TRACKED set so a stray scratch file in a working tree is not counted.

    That last sentence was here while the code globbed the filesystem, which is
    the opposite: an untracked ``ama_cryptography/scratch.py`` moved the module
    count and failed the gate against a README that was correct.  It now really
    does ask git, and falls back to the files on disk only where git cannot
    answer — a source tarball with no repository — because refusing to count
    at all there would fail the gate for a reason that has nothing to do with
    the docs.
    """
    units = _tracked_or_globbed(repo, "src/c/*.c")
    modules = [
        name
        for name in _tracked_or_globbed_names(repo, "ama_cryptography/*.py")
        if name not in {"__init__.py", "__main__.py"}
    ]
    return len(units), len(modules)


def measure_internal_sources(repo: Path) -> tuple[int, int]:
    """(``src/c/internal/*.c`` count, ``src/c/internal/*.h`` count)."""
    return (
        len(_tracked_or_globbed(repo, "src/c/internal/*.c")),
        len(_tracked_or_globbed(repo, "src/c/internal/*.h")),
    )


def _enumeration_after(live: str, end: int) -> str | None:
    """The paragraph after the line ending at ``end``, if it is a list of
    backticked names (the README inventories' layout); otherwise None."""
    rest = live[end:].split("\n", 1)
    if len(rest) < 2:
        return None
    body = rest[1].lstrip("\n")
    paragraph = body.split("\n\n", 1)[0]
    return paragraph if paragraph.startswith("`") else None


def _listed_names(paragraph: str) -> set[str]:
    """The backticked names an enumeration lists, outside its parenthetical
    asides (which name other things: ``chmod``, ``AlgorithmType``)."""
    depth, kept = 0, []
    for char in paragraph:
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(depth - 1, 0)
        elif depth == 0:
            kept.append(char)
    return set(re.findall(r"`([^`\s]+)`", "".join(kept)))


def _enumeration_problems(rel: str, what: str, listed: set[str], actual: set[str]) -> list[str]:
    problems = []
    if actual - listed:
        problems.append(f"{rel}: the {what} list omits {sorted(actual - listed)}")
    if listed - actual:
        problems.append(f"{rel}: the {what} list names {sorted(listed - actual)}, not in the tree")
    return problems


def check_source_inventory_counts(repo: Path) -> list[str]:
    """README's version-stamped C and Python inventories, measured.

    Where a count is followed by the list it counts, the list is checked too,
    name for name: a heading of 29 translation units over a list of 28 (PR
    #415, ``ama_base64.c``) passed a gate that read only the number.
    """
    problems: list[str] = []
    units, modules = measure_source_inventory(repo)
    unit_names = {Path(p).name for p in _tracked_or_globbed(repo, "src/c/*.c")}
    module_names = {
        name[: -len(".py")]
        for name in _tracked_or_globbed_names(repo, "ama_cryptography/*.py")
        if name not in {"__init__.py", "__main__.py"}
    }
    internal_c, internal_h = measure_internal_sources(repo)

    def _num(raw: str) -> int:
        return int(raw.replace(",", ""))

    for rel, live in _live_documents(repo):
        for match in _SRC_C_UNITS_RE.finditer(live):
            claimed = match.group(1)
            if _num(claimed) != units:
                problems.append(
                    f"{rel}: says {claimed} top-level src/c translation units; "
                    f"`src/c/*.c` counts {units}"
                )
            listing = _enumeration_after(live, match.end())
            if listing is not None:
                listed = {n for n in _listed_names(listing) if n.endswith(".c")}
                problems += _enumeration_problems(rel, "top-level src/c", listed, unit_names)
        for match in _PACKAGE_MODULES_RE.finditer(live):
            claimed = match.group(1)
            if _num(claimed) != modules:
                problems.append(
                    f"{rel}: says {claimed} package modules besides __init__ and "
                    f"__main__; `ama_cryptography/*.py` counts {modules}"
                )
            listing = _enumeration_after(live, match.end())
            if listing is not None:
                # Module names only: the paragraph also names a generated
                # file (`_integrity_signature.py`) it says is not tracked.
                listed = {n for n in _listed_names(listing) if n.isidentifier()} - {
                    "__init__",
                    "__main__",
                }
                problems += _enumeration_problems(rel, "package module", listed, module_names)
        for claimed_c, claimed_h in _SRC_C_INTERNAL_RE.findall(live):
            if (_num(claimed_c), _num(claimed_h)) != (internal_c, internal_h):
                problems.append(
                    f"{rel}: says src/c/internal/ holds {claimed_c} .c and "
                    f"{claimed_h} .h; the tree holds {internal_c} and {internal_h}"
                )
    return problems


def count_libfuzzer_entry_points(repo: Path) -> int:
    """The authoritative harness count, imported from the registration gate.

    Reusing ``check_fuzz_target_registration._sources`` is deliberate: this
    module's whole thesis is that a fact should be declared once and every other
    mention checked against it, so re-implementing the "a ``fuzz/*.c`` that
    *defines* ``LLVMFuzzerTestOneInput``" detection here would be the exact
    duplication it exists to police.
    """
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    from tools import check_fuzz_target_registration as registration

    return len(registration._sources(repo))


def check_fuzz_target_counts(repo: Path, authoritative: int) -> list[str]:
    """Every prose fuzz-target count must equal the number actually built.

    Scoped to paragraphs that mention fuzzing (see :func:`_fuzz_count_claims`),
    with the count accepted as digits or as an English number word.
    """
    problems: list[str] = []
    for path in _markdown_files(repo):
        rel = path.relative_to(repo).as_posix()
        for token in _fuzz_count_claims(path.read_text(encoding="utf-8")):
            claimed = _resolve_number(token)
            if claimed is not None and claimed != authoritative:
                problems.append(
                    f"{rel}: says {token} fuzz target(s)/harness(es); the "
                    f"repository builds {authoritative} libFuzzer entry point(s)"
                )
    return problems


# ---------------------------------------------------------------------------
# Breaking-change count.
#
# A release's breaking changes are enumerated in that release's CHANGELOG
# section, under "Behavioural and breaking changes at a glance". SECURITY.md's
# supported-versions table and the wiki mirror restate the total — "superseded
# by v4.0 (three breaking changes — see CHANGELOG [4.0.0])" — and both said
# three against a table that lists six. The claim names the section to check, so
# this follows that reference and counts the Breaking rows it points at rather
# than trusting a hand-maintained number beside it.  Number words are resolved
# with the ``_WORD_NUMBERS`` table the fuzz-target count also uses (above).
#: Bounded for the same reason as the two patterns above; this one was the
#: worst of the three (4.0x per doubling, 842 ms at 6,000 chars), because
#: ``[^)\n]*?`` rescans the tail from every start offset.  The claim it
#: matches — "(4 breaking changes ... CHANGELOG 4.0.0)" — fits comfortably
#: inside 300 characters.
_BREAKING_CLAIM_RE = re.compile(
    r"\(?\s{0,8}(\d{1,9}|[A-Za-z]{1,20})\s{1,8}breaking\s{1,8}changes?\b[^)\n]{0,300}?"
    r"CHANGELOG\s{0,8}`?\[?(\d{1,9}\.\d{1,9}\.\d{1,9})\]?`?",
    re.IGNORECASE,
)
_CHANGELOG_BREAKING_ROW_RE = re.compile(r"^\|\s*\d+\s*\|\s*\*{0,2}Breaking\*{0,2}\s*\|", re.M)

#: The revision-table spelling of the same total: "BREAKING x11 — see
#: CHANGELOG `[5.0.0]`" (ARCHITECTURE.md) and "BREAKING x11 — see `[5.0.0]`"
#: (the CHANGELOG's own Version History Summary), where the "x" is the
#: multiplication sign U+00D7 in the documents.  ``_BREAKING_CLAIM_RE`` reads
#: "N breaking changes" and matches neither spelling, the rows carrying it were
#: skipped as revision history, and the CHANGELOG is not a scanned document at
#: all — so both rows said x10 for a section whose table enumerates eleven,
#: and nothing looked.
_BREAKING_TIMES_RE = re.compile(
    rf"BREAKING{_GAP}\u00d7\s{{0,4}}(\d{{1,9}}){_GAP}[—-]{_GAP}see{_GAP}(?:CHANGELOG{_GAP})?"
    r"`?\[(\d{1,9}\.\d{1,9}\.\d{1,9})\]`?"
)

#: A row of a version table ("| 5.0.0 | Unreleased | … |"): the only lines of
#: CHANGELOG.md the ``BREAKING xN`` check reads, so an entry that quotes a
#: superseded row in prose is not mistaken for the row itself.
_VERSION_ROW_RE = re.compile(r"^\|\s*v?\d+\.\d+\.\d+\s*\|")


def _resolve_number(token: str) -> int | None:
    """A digit string or an English number word; ``None`` for prose like
    "several", which names no count to check against."""
    if token.isdigit():
        return int(token)
    return _WORD_NUMBERS.get(token.lower())


def count_changelog_breaking_rows(repo: Path, version: str) -> int | None:
    """Breaking rows in the CHANGELOG ``[version]`` glance table, or ``None`` if
    that section does not exist."""
    changelog = repo / "CHANGELOG.md"
    if not changelog.is_file():
        return None
    text = changelog.read_text(encoding="utf-8")
    start = re.search(rf"^##\s*\[{re.escape(version)}\]", text, re.M)
    if not start:
        return None
    rest = text[start.end() :]
    following = re.search(r"^##\s*\[", rest, re.M)
    section = rest[: following.start()] if following else rest
    return len(_CHANGELOG_BREAKING_ROW_RE.findall(section))


def breaking_times_claims(repo: Path) -> list[tuple[str, str, str]]:
    """``(document, claimed total, cited version)`` for every ``BREAKING xN``.

    Read from every scanned Markdown file with revision-history rows
    INCLUDED, and from the version rows of CHANGELOG.md's summary table.  The
    other families skip history rows because such a row records a figure that
    was true at a past release and has legitimately moved since.  This one
    cannot move that way: it names the CHANGELOG section it totals, and a
    dated section's glance table is frozen with its release, so the row and
    the table are two records of one fact and a disagreement is an error in
    one of them, never drift.
    """
    claims: list[tuple[str, str, str]] = []
    for path in _markdown_files(repo):
        rel = path.relative_to(repo).as_posix()
        for token, version in _BREAKING_TIMES_RE.findall(path.read_text(encoding="utf-8")):
            claims.append((rel, token, version))
    changelog = repo / "CHANGELOG.md"
    if changelog.is_file():
        rows = "\n".join(
            line if _VERSION_ROW_RE.match(line) else ""
            for line in changelog.read_text(encoding="utf-8").splitlines()
        )
        for token, version in _BREAKING_TIMES_RE.findall(rows):
            claims.append(("CHANGELOG.md", token, version))
    return claims


def check_breaking_change_counts(repo: Path) -> list[str]:
    problems: list[str] = []
    for rel, token, version in breaking_times_claims(repo):
        actual = count_changelog_breaking_rows(repo, version)
        if actual is None:
            problems.append(
                f"{rel}: says BREAKING \u00d7{token} for {version}, but CHANGELOG has no "
                f"[{version}] section to count"
            )
        elif int(token) != actual:
            problems.append(
                f"{rel}: says BREAKING \u00d7{token} for {version}; CHANGELOG "
                f"[{version}] enumerates {actual} Breaking rows"
            )
    for path in _markdown_files(repo):
        rel = path.relative_to(repo).as_posix()
        text = path.read_text(encoding="utf-8")
        live = _without_history_rows(text)
        for token, version in _BREAKING_CLAIM_RE.findall(live):
            claimed = _resolve_number(token)
            if claimed is None:
                continue
            actual = count_changelog_breaking_rows(repo, version)
            if actual is None:
                problems.append(
                    f"{rel}: cites CHANGELOG [{version}] for a breaking-change "
                    "count, but no such section exists to count"
                )
                continue
            if claimed != actual:
                problems.append(
                    f"{rel}: says {token} breaking change(s) for {version}; "
                    f"CHANGELOG [{version}] enumerates {actual}"
                )
    return problems


def check_ct_marker_counts(repo: Path) -> list[str]:
    """Every "N declassification points and M optimizer barriers" names the pins."""
    try:
        points, barriers = count_ct_markers()
    except Exception as exc:  # gate absent or renamed -- fail loud, never skip
        return [f"cannot resolve the authoritative constant-time marker counts: {exc}"]
    problems: list[str] = []
    for rel, live in _live_documents(repo):
        for claimed_points, claimed_barriers in _CT_MARKERS_RE.findall(live):
            if int(claimed_points.replace(",", "")) != points:
                problems.append(
                    f"{rel}: says {claimed_points} declassification points; "
                    f"tools/check_ct_markers.py pins {points}"
                )
            if int(claimed_barriers.replace(",", "")) != barriers:
                problems.append(
                    f"{rel}: says {claimed_barriers} optimizer barriers; "
                    f"tools/check_ct_markers.py pins {barriers}"
                )
    return problems


def count_claim_families(repo: Path = REPO) -> dict[str, int]:
    """How many documented-count claims each family's pattern matches.

    The non-vacuity guard, per family.  A single aggregate counter (the old
    ``checked`` int) could not tell "42 metrics-table rows still match, so the
    total is healthy" from "the six test-count claims were reworded to em-dashes
    and now match nothing" — the family that went silent hid behind the families
    that did not, and a flatly false test count would then pass because the
    pattern that would have caught it no longer fired (audit M15).  Keyed by
    family so :data:`CLAIM_FAMILY_FLOORS` can floor each one independently.
    """
    counts: dict[str, int] = dict.fromkeys(CLAIM_FAMILY_FLOORS, 0)
    for path in _markdown_files(repo):
        text = path.read_text(encoding="utf-8")
        counts["test_count"] += len(_TEST_COUNT_RE.findall(text))
        counts["record_count"] += len(_RECORD_COUNT_RE.findall(text))
        counts["wycheproof"] += len(_WYCHEPROOF_RE.findall(text))
        counts["aggregate"] += len(_AGGREGATE_RE.findall(text))
        counts["metrics_files"] += len(_METRICS_FILES_RE.findall(text))
        counts["metrics_funcs"] += len(_METRICS_FUNCS_RE.findall(text))
        counts["native_entry"] += len(_NATIVE_ENTRY_RE.findall(text))
        counts["cython_entry"] += len(_CYTHON_ENTRY_RE.findall(text))
        counts["ct_markers"] += len(_CT_MARKERS_RE.findall(text))
        counts["c_suite_bare"] += len(_C_SUITE_BARE_RE.findall(text))
        live_lines = [line for line in text.splitlines() if not _HISTORY_ROW_RE.match(line)]
        counts["fuzz"] += len(_fuzz_count_claims(text))
        counts["breaking"] += len(_BREAKING_CLAIM_RE.findall("\n".join(live_lines)))
        counts["py_test_modules"] += len(_PY_TEST_MODULES_RE.findall(text))
        if path.name == "METRICS_REPORT.md":
            # Each LoC-table row contributes two gated claims (Files, Lines);
            # each Scope Composition row contributes two (Lines, %); the
            # *.json prose figure contributes one.
            for label in _LOC_TABLE_ROWS:
                counts["loc_rows"] += 2 * len(_loc_row_re(label).findall(text))
            for comp_label in (
                "Library (Python + C + headers)",
                "Tests",
                "Top-level Python",
                "Cython",
                "Everything else (remainder)",
                "**Whole-project total**",
            ):
                counts["comp_rows"] += 2 * len(_composition_row_re(comp_label).findall(text))
            counts["json_lines"] += len(re.findall(r"\((\d[\d,]*) lines of\s*`\*\.json`", text))
    counts["breaking_times"] = len(breaking_times_claims(repo))
    return counts


def audit(repo: Path = REPO) -> tuple[list[str], dict[str, int]]:
    """Returns ``(problems, family_counts)``.

    ``family_counts`` is the non-vacuity guard, per claim family: if any
    family's pattern stops matching — because a document was reformatted, a count
    reworded to prose, or a backtick moved — :func:`main` fails it against
    :data:`CLAIM_FAMILY_FLOORS` even while other families keep the total high.
    """
    problems: list[str] = []
    family_counts = count_claim_families(repo)
    problems += check_record_counts(repo)
    problems += check_wycheproof_counts(repo)
    problems += check_test_counts(repo)
    problems += check_aggregate_test_counts(repo)
    problems += check_loc_table_file_counts(repo)
    try:
        fuzz_authoritative = count_libfuzzer_entry_points(repo)
    except Exception as exc:  # registration tool absent or renamed — fail loud
        problems.append(f"cannot resolve the authoritative fuzz-target count: {exc}")
    else:
        problems += check_fuzz_target_counts(repo, fuzz_authoritative)
    problems += check_breaking_change_counts(repo)
    problems += check_entry_point_counts(repo)
    problems += check_ct_marker_counts(repo)
    problems += check_c_suite_counts(repo)
    problems += check_source_inventory_counts(repo)
    return problems, family_counts


#: Per-family non-vacuity floors (audit M15).  Each is the minimum number of
#: claims that family's pattern must match across the scanned documents.  A
#: single aggregate floor could not notice one family going silent while the
#: metrics tables kept the total near 42; these floor each family so a reworded
#: test-count claim, a moved backtick, or a line-wrap that splits "entry points"
#: across two lines fails the gate instead of quietly leaving a claim unchecked.
#:
#: Each value IS the count the current tree carries, and
#: ``tests/test_documented_counts_gate.py`` holds it there: it fails when any
#: family's count differs from its floor in either direction.  The gate itself
#: reads a floor as a MINIMUM, so it only fails a family that falls below one;
#: the test is what stops a floor lagging the tree.  A lagging floor is the
#: M15 gap again at a smaller scale: ``c_suite_bare`` sat at 2 while the tree
#: carried 3 claims, so one of the three could be reworded out of its pattern
#: and go unchecked with every floor still met.  Adding a claim therefore means
#: raising its floor in the same commit; removing or rewording one means
#: lowering it, which is the deliberate, visible act pinning is for — the same
#: discipline ``tools/check_stdlib_hash_boundary.py`` uses for its per-file
#: pinned counts.
CLAIM_FAMILY_FLOORS: dict[str, int] = {
    "test_count": 6,
    "record_count": 7,
    "wycheproof": 1,
    "aggregate": 4,
    "metrics_files": 1,
    "metrics_funcs": 1,
    "native_entry": 1,
    "cython_entry": 1,
    "ct_markers": 1,
    "c_suite_bare": 3,
    # 13, not 14: the fourteenth match was "ML-DSA-65 ... harnesses" in
    # ARCHITECTURE.md, an algorithm name the pattern misread as a count (see
    # _FUZZ_COUNT_RE); the look-behind retired it.
    "fuzz": 13,
    "breaking": 4,
    "breaking_times": 5,
    "py_test_modules": 1,
    "loc_rows": 14,
    "comp_rows": 12,
    "json_lines": 1,
}

#: Kept as the aggregate floor's derived value so external references (and the
#: OK line) have a single "total claims expected" number.  Per-family flooring
#: below subsumes it, but a mismatch between the sum and this constant would mean
#: a family was added to one and not the other.
MIN_CLAIMS = sum(CLAIM_FAMILY_FLOORS.values())


def families_below_floor(family_counts: dict[str, int]) -> list[tuple[str, int, int]]:
    """``[(family, count, floor), …]`` for every family under its floor.

    Includes a family absent from ``family_counts`` (treated as 0), so a family
    whose pattern was deleted outright is caught rather than skipped.
    """
    below: list[tuple[str, int, int]] = []
    for family, floor in CLAIM_FAMILY_FLOORS.items():
        count = family_counts.get(family, 0)
        if count < floor:
            below.append((family, count, floor))
    return below


def main() -> int:
    root = str(Path(__file__).resolve().parent.parent)
    if root not in sys.path:
        sys.path.insert(0, root)
    from tools._repo import TrackedFilesError

    try:
        problems, family_counts = audit()
    except TrackedFilesError as exc:
        # The counts are taken over the files git tracks; a git that cannot
        # say which those are leaves nothing to compare, which is not a drift.
        print(f"ERROR: cannot enumerate the tracked files to count: {exc}", file=sys.stderr)
        return 2
    drifted = [problem for problem in problems if not isinstance(problem, CannotMeasure)]
    unmeasured = [problem for problem in problems if isinstance(problem, CannotMeasure)]
    if drifted:
        print(f"FAIL: {len(drifted)} documented count(s) have drifted:", file=sys.stderr)
        for problem in drifted:
            print(f"  - {problem}", file=sys.stderr)
    if unmeasured:
        print(
            f"ERROR: {len(unmeasured)} documented count(s) could not be measured in "
            "this environment. That is not a documentation drift, and regenerating "
            "the documents will not fix it:",
            file=sys.stderr,
        )
        for problem in unmeasured:
            print(f"  - {problem}", file=sys.stderr)
        return 2
    if drifted:
        return 1
    below = families_below_floor(family_counts)
    if below:
        print(
            f"FAIL: {len(below)} claim family(ies) matched fewer documented counts "
            "than their non-vacuity floor — a claim was reworded, moved, or "
            "wrapped so its pattern no longer fires, and a checker that finds "
            "nothing to check passes vacuously:",
            file=sys.stderr,
        )
        for family, count, floor in below:
            print(f"  - {family}: matched {count}, floor {floor}", file=sys.stderr)
        return 1
    total = sum(family_counts.values())
    print(f"OK    documented counts ({total} checked across {len(family_counts)} families)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
