# Copyright (C) 2025-2026 Steel Security Advisors LLC
# SPDX-License-Identifier: Apache-2.0
"""Automated provenance checks for the vendored key-format conformance corpus.

``tools/build_keyformat_corpus.py`` re-derives ``tests/kat/keyformats/`` from
the documents the bytes came from. Its ``--verify`` half runs offline and
checks the properties ``tests/test_key_formats.py`` cannot: that every corpus
file is *present*, that each one records the exact document revision it was
extracted from, that every record's PEM body is well-formed DER, and that the
deliberately-inconsistent PQ records still exist.

Until this module was written that verifier ran only when a human typed the
command. ``tools/refresh_wycheproof_corpus.py`` has had
``tests/test_wycheproof_corpus_provenance.py`` driving its offline half since
the Wycheproof corpus landed; this is the same contract for the same class of
artefact, and it is deliberately written to the same shape.

Both directions are pinned. A provenance check that cannot fail is not a
provenance check, so every class of problem the verifier reports is reproduced
here against a scratch copy of the corpus and required to be caught.
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import shutil
import sys
import urllib.request
import urllib.response
from email import message_from_string
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import http_fetch  # noqa: E402 -- repo-root path insert above (FETCH-003)

TOOL_PATH = REPO_ROOT / "tools" / "build_keyformat_corpus.py"
CORPUS = REPO_ROOT / "tests" / "kat" / "keyformats"


def _load_tool() -> ModuleType:
    """Load tools/build_keyformat_corpus.py — tools/ is not on sys.path, so
    importlib.util is the cleanest handle (mirrors tests/test_headers.py)."""
    spec = importlib.util.spec_from_file_location("build_keyformat_corpus", TOOL_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    return _load_tool()


@pytest.fixture
def scratch(tmp_path: Path) -> Path:
    """A writable copy of the real corpus, so failure directions are exercised
    against the real bytes rather than a synthetic stand-in."""
    target = tmp_path / "keyformats"
    shutil.copytree(CORPUS, target)
    return target


# ---------------------------------------------------------------------------
# The anchor: the vendored corpus verifies clean, on every run, without network
# ---------------------------------------------------------------------------
def test_vendored_corpus_verifies_offline(tool: ModuleType) -> None:
    problems = tool.verify_offline()
    assert problems == [], "the vendored key-format corpus did not verify:\n" + "\n".join(problems)


def test_the_scratch_copy_also_verifies_clean(tool: ModuleType, scratch: Path) -> None:
    """The failure-direction tests below all corrupt ``scratch``; if a pristine
    copy did not verify, every one of them would pass for the wrong reason."""
    assert tool.verify_offline(scratch) == []


def test_the_cli_entry_point_agrees_with_the_library_one(
    tool: ModuleType, scratch: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``report_offline`` is what CI runs; it must not diverge from what the
    tests drive. Checked in both directions — clean and dirty."""
    assert tool.report_offline(scratch) == 0
    (scratch / "rfc8410_okp.json").unlink()
    assert tool.report_offline(scratch) == 1
    assert "PROBLEM" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Failure directions — one per class of problem the verifier claims to catch
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename",
    sorted(("rfc9881_ml_dsa.json", "lamps_ml_kem.json", "rfc8410_okp.json", "jose_cose.json")),
)
def test_a_missing_corpus_file_is_caught(tool: ModuleType, scratch: Path, filename: str) -> None:
    (scratch / filename).unlink()
    problems = tool.verify_offline(scratch)
    assert any(filename in p and "missing" in p for p in problems), problems


def test_an_absent_source_revision_is_caught(tool: ModuleType, scratch: Path) -> None:
    """The provenance property proper: bytes whose origin revision is not
    recorded cannot be re-derived from the document they claim to come from."""
    path = scratch / "rfc9881_ml_dsa.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["source"]["revision"]
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(scratch)
    assert any("source.revision" in p for p in problems), problems


def test_an_entirely_absent_source_block_is_caught(tool: ModuleType, scratch: Path) -> None:
    path = scratch / "lamps_ml_kem.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["source"]
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(scratch)
    assert any("no 'source' block" in p for p in problems), problems


def test_corrupt_base64_is_caught(tool: ModuleType, scratch: Path) -> None:
    path = scratch / "rfc9881_ml_dsa.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"][0]["pem_b64"] = "!!!not base64!!!"
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(scratch)
    assert any("bad base64" in p for p in problems), problems


def test_a_body_that_is_not_der_is_caught(tool: ModuleType, scratch: Path) -> None:
    """Valid base64 of the wrong thing is the shape a page-furniture bug
    produces: it decodes cleanly and is not a key."""
    path = scratch / "rfc8410_okp.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"][0]["pem_b64"] = base64.b64encode(b"RFC 8410  Ed25519").decode()
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(scratch)
    assert any("DER SEQUENCE" in p for p in problems), problems


def test_an_empty_record_list_is_caught(tool: ModuleType, scratch: Path) -> None:
    path = scratch / "jose_cose.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"] = []
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(scratch)
    assert any("'records' is missing or empty" in p for p in problems), problems


@pytest.mark.parametrize("filename", ["rfc9881_ml_dsa.json", "lamps_ml_kem.json"])
def test_an_emptied_negative_corpus_is_caught(
    tool: ModuleType, scratch: Path, filename: str
) -> None:
    """The regression this check exists for.

    ``extract_pem_blocks`` once relabelled the deliberately-inconsistent
    Appendix C.4 keys as valid ones, because indented numbered list items
    matched the section-heading pattern. The negative corpus emptied itself and
    every gate consuming it went vacuous — while still reporting green, because
    the remaining records all parsed.
    """
    path = scratch / filename
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"] = [r for r in data["records"] if r.get("kind") != "inconsistent"]
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(scratch)
    assert any("no 'inconsistent' records" in p for p in problems), problems


# ---------------------------------------------------------------------------
# Issue #440: the positive half, and each record's own class
# ---------------------------------------------------------------------------
PQ_CORPORA = ["rfc9881_ml_dsa.json", "lamps_ml_kem.json"]


def _rewrite(scratch: Path, filename: str, change: Any) -> list[dict[str, Any]]:
    """Apply ``change`` to a scratch corpus's records; return them as written."""
    path = scratch / filename
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data["records"])
    path.write_text(json.dumps(data), encoding="utf-8")
    records: list[dict[str, Any]] = data["records"]
    return records


def _vendored(filename: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = json.loads((CORPUS / filename).read_text(encoding="utf-8"))[
        "records"
    ]
    return records


@pytest.mark.parametrize("filename", PQ_CORPORA)
def test_a_corpus_with_no_valid_records_is_caught(
    tool: ModuleType, scratch: Path, filename: str
) -> None:
    """The issue's mutation, exactly: every ``valid`` relabelled
    ``inconsistent``, with payloads, record count, labels, sections and
    provenance untouched.  The offline gate required the negative class and
    never the positive one, and the upstream comparison did not read ``kind``.
    Both now fail, and each says what moved."""

    def relabel(records: list[dict[str, Any]]) -> None:
        for record in records:
            record["kind"] = "inconsistent"

    mutated = _rewrite(scratch, filename, relabel)
    assert len(mutated) == tool.EXPECTED_JSON[filename]["records"]
    problems = [p for p in tool.verify_offline(scratch) if p.startswith(filename)]
    assert any("carries no 'valid' records" in p for p in problems), problems
    assert any("class composition" in p for p in problems), problems
    relabelled = [p for p in problems if "kind is 'inconsistent', but its section" in p]
    assert len(relabelled) == tool.EXPECTED_JSON[filename]["classes"]["valid"], problems

    upstream = tool.compare_records(filename, mutated, _vendored(filename))
    assert len(upstream) == tool.EXPECTED_JSON[filename]["classes"]["valid"], upstream
    assert all("has kind='inconsistent'" in p and "makes it 'valid'" in p for p in upstream)


@pytest.mark.parametrize("filename", PQ_CORPORA)
def test_one_record_moved_between_the_classes_is_caught(
    tool: ModuleType, scratch: Path, filename: str
) -> None:
    """Both classes still present, record count unchanged, one valid key now
    tested as a bad one.  Class presence alone cannot see it."""

    def relabel(records: list[dict[str, Any]]) -> None:
        next(r for r in records if r["kind"] == "valid")["kind"] = "inconsistent"

    mutated = _rewrite(scratch, filename, relabel)
    problems = [p for p in tool.verify_offline(scratch) if p.startswith(filename)]
    assert not any("carries no" in p for p in problems), problems
    assert sum("kind is 'inconsistent', but its section" in p for p in problems) == 1, problems
    assert any("class composition" in p for p in problems), problems
    assert len(tool.compare_records(filename, mutated, _vendored(filename))) == 1


@pytest.mark.parametrize("filename", PQ_CORPORA)
def test_a_record_moved_with_its_heading_is_caught_by_the_count(
    tool: ModuleType, scratch: Path, filename: str
) -> None:
    """A move made consistently -- heading, ``kind`` and ``arm`` together --
    passes the per-record check, which only compares a record with itself.
    The pinned composition is what refuses it offline; upstream refuses it
    because no such record is published under that heading."""
    bad_section = next(r["section"] for r in _vendored(filename) if r["kind"] == "inconsistent")

    def move(records: list[dict[str, Any]]) -> None:
        record = next(r for r in records if r["kind"] == "valid" and r["label"] == "PRIVATE KEY")
        record.update(section=bad_section, kind="inconsistent", arm="unknown")

    mutated = _rewrite(scratch, filename, move)
    problems = [p for p in tool.verify_offline(scratch) if p.startswith(filename)]
    assert len(problems) == 1 and "class composition" in problems[0], problems
    upstream = tool.compare_records(filename, mutated, _vendored(filename))
    assert any("is not in the upstream document" in p for p in upstream), upstream
    assert any("upstream publishes" in p for p in upstream), upstream


@pytest.mark.parametrize("filename", PQ_CORPORA)
def test_a_relabelled_arm_is_caught(tool: ModuleType, scratch: Path, filename: str) -> None:
    """``arm`` tells the round-trip test which CHOICE arm to re-emit, and was
    compared by neither gate."""

    def relabel(records: list[dict[str, Any]]) -> None:
        next(r for r in records if r["arm"] == "seed")["arm"] = "expandedKey"

    mutated = _rewrite(scratch, filename, relabel)
    problems = [p for p in tool.verify_offline(scratch) if p.startswith(filename)]
    assert len(problems) == 1 and "arm is 'expandedKey', but its section" in problems[0], problems
    upstream = tool.compare_records(filename, mutated, _vendored(filename))
    assert len(upstream) == 1 and "has arm='expandedKey'" in upstream[0], upstream


def test_a_record_whose_heading_cannot_be_classified_is_reported_not_raised(
    tool: ModuleType, scratch: Path
) -> None:
    def blank(records: list[dict[str, Any]]) -> None:
        next(r for r in records if r["arm"] == "seed")["section"] = "C.9.  Nothing"

    _rewrite(scratch, "rfc9881_ml_dsa.json", blank)
    problems = tool.verify_offline(scratch)
    assert any("cannot classify" in p for p in problems), problems


def test_the_pinned_composition_is_the_vendored_one(tool: ModuleType) -> None:
    """``classes`` is a pin, so it is held to the corpus it pins: every class
    counted, both present, and the two summing to the record count."""
    for filename, spec in tool.EXPECTED_JSON.items():
        assert spec["needs_negative"] == ("classes" in spec), filename
        if not spec["needs_negative"]:
            continue
        counted: dict[str, int] = {}
        for record in _vendored(filename):
            counted[record["kind"]] = counted.get(record["kind"], 0) + 1
        assert counted == spec["classes"], filename
        assert set(counted) == {"valid", "inconsistent"} and min(counted.values()) > 0
        assert sum(counted.values()) == spec["records"]


@pytest.mark.parametrize("filename", sorted(set(PQ_CORPORA) | {"rfc8554_hss_lms.json"}))
def test_the_upstream_comparison_counts_and_reads_every_field(
    tool: ModuleType, filename: str
) -> None:
    """Identical record lists agree in any order; a record carried twice, one
    dropped, and a change to a field the old key never read each do not."""
    vendored = _vendored(filename)
    assert tool.compare_records(filename, vendored, vendored) == []
    assert tool.compare_records(filename, vendored[::-1], vendored) == []

    twice = tool.compare_records(filename, [*vendored, vendored[0]], vendored)
    assert len(twice) == 1 and "more often than it is published" in twice[0], twice
    dropped = tool.compare_records(filename, vendored[1:], vendored)
    assert len(dropped) == 1 and "upstream publishes" in dropped[0], dropped

    changed = [dict(r) for r in vendored]
    field = "arm" if "arm" in changed[0] else "case"
    changed[0][field] = "tampered"
    problems = tool.compare_records(filename, changed, vendored)
    assert len(problems) == 1 and f"has {field}='tampered'" in problems[0], problems


def test_verify_upstream_applies_the_comparison_to_what_it_fetched(
    tool: ModuleType, scratch: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end, with the documents stood in for by the vendored records:
    a clean corpus agrees, and the issue's relabelling is reported.  Without
    this, ``compare_records`` could be right and ``verify_upstream`` not call
    it."""

    def published(filename: str) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((CORPUS / filename).read_text(encoding="utf-8"))
        return data

    monkeypatch.setattr(tool, "build_pq", published)
    monkeypatch.setattr(tool, "build_okp", lambda: published("rfc8410_okp.json"))
    monkeypatch.setattr(tool, "build_rfc9500_ec", lambda: published("rfc9500_ec.json"))
    monkeypatch.setattr(tool, "build_rfc8554_hss_lms", lambda: published("rfc8554_hss_lms.json"))
    assert tool.verify_upstream(scratch) == []

    def relabel(records: list[dict[str, Any]]) -> None:
        for record in records:
            record["kind"] = "inconsistent"

    _rewrite(scratch, "lamps_ml_kem.json", relabel)
    problems = tool.verify_upstream(scratch)
    assert len(problems) == tool.EXPECTED_JSON["lamps_ml_kem.json"]["classes"]["valid"], problems
    assert all(p.startswith("lamps_ml_kem.json") and "has kind=" in p for p in problems)


# ---------------------------------------------------------------------------
# The tool's own expectations must stay tied to what is on disk
# ---------------------------------------------------------------------------
def test_every_expected_json_file_is_actually_produced(tool: ModuleType) -> None:
    """``EXPECTED_JSON`` drives the presence check, and ``SOURCES`` plus the
    transcribed ``JOSE_COSE`` block drive generation. If they drift apart the
    presence check either demands a file nothing writes or ignores one that
    exists."""
    generated = set(tool.SOURCES) | {"jose_cose.json"}
    assert set(tool.EXPECTED_JSON) == generated
    on_disk = {p.name for p in CORPUS.glob("*.json")}
    assert set(tool.EXPECTED_JSON) == on_disk


def test_the_corpus_contains_no_third_party_key_material(tool: ModuleType) -> None:
    """Every vendored record traces to a standards document, and nothing else.

    This corpus once carried key files generated by another cryptographic
    product, as a stand-in for the EC examples RFC 5915 and RFC 5480 do not
    publish. RFC 9500 §2.3 supplies those directly, so the stand-in is gone —
    and this asserts it stays gone, because "just this once, to cover a gap" is
    exactly how it arrived the first time. Where a document still publishes
    nothing, the substitute is ``tests/ref_keyformat.py``: a second encoder
    written from the RFCs' own ASN.1, which is AMA's work.
    """
    for filename in tool.EXPECTED_JSON:
        data = json.loads((CORPUS / filename).read_text(encoding="utf-8"))
        url = data["source"].get("url", "")
        assert any(
            host in url for host in ("rfc-editor.org", "ietf.org")
        ), f"{filename} claims a source outside the RFC/IETF archives: {url!r}"
    strays = [p.name for p in CORPUS.iterdir() if p.is_dir()]
    assert strays == [], (
        f"unexpected subdirectories in the corpus: {strays}. Every record lives "
        "in a JSON file naming the document it came from."
    )


# ---------------------------------------------------------------------------
# Non-PEM corpora
#
# `verify_offline` used to `continue` on any record without a `pem_b64` field,
# which meant two whole files — the RFC 8554 Appendix F corpus and the
# JOSE/COSE corpus — had their contents examined by nothing on the per-PR path.
# The tool already *knew* the right structural answers for RFC 8554; they lived
# only on the `--specs` build path, which needs the network and runs monthly.
# ---------------------------------------------------------------------------
def _corpus_copy(tmp_path: Path) -> Path:
    target = tmp_path / "keyformats"
    shutil.copytree(CORPUS, target)
    return target


def test_a_gutted_hex_corpus_is_caught(tool: ModuleType, tmp_path: Path) -> None:
    corpus = _corpus_copy(tmp_path)
    assert tool.verify_offline(corpus) == []

    path = corpus / "rfc8554_hss_lms.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"] = data["records"][:1]
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(corpus)
    assert any("carries 1 records" in p for p in problems), problems


def test_a_truncated_hex_vector_is_caught(tool: ModuleType, tmp_path: Path) -> None:
    """A vector whose size does not match its parameter set is one the
    extractor mis-assembled — and it looks entirely usable."""
    corpus = _corpus_copy(tmp_path)
    path = corpus / "rfc8554_hss_lms.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    for record in data["records"]:
        if record["kind"] == "signature":
            record["hex"] = record["hex"][:200]
            record["bytes"] = 100
            break
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(corpus)
    assert any("expected one of" in p for p in problems), problems


def test_a_declared_length_that_disagrees_with_the_value_is_caught(
    tool: ModuleType, tmp_path: Path
) -> None:
    corpus = _corpus_copy(tmp_path)
    path = corpus / "rfc8554_hss_lms.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"][0]["bytes"] = 1
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(corpus)
    assert any("declares 1 bytes" in p for p in problems), problems


def test_a_jose_record_stripped_of_its_members_is_caught(tool: ModuleType, tmp_path: Path) -> None:
    corpus = _corpus_copy(tmp_path)
    path = corpus / "jose_cose.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    for record in data["records"]:
        record.pop("jwk", None)
        record.pop("cose_labels", None)
    path.write_text(json.dumps(data), encoding="utf-8")
    problems = tool.verify_offline(corpus)
    assert len(problems) >= 2, problems


# ---------------------------------------------------------------------------
# The fetch transport: HTTPS on every hop, through the shared policy
# ---------------------------------------------------------------------------
class TestFetchTransportPolicy:
    """``fetch`` must ride ``tools/http_fetch.py``, not its own ``urlopen``.

    ``fetch`` validated the URL it was handed and then called
    ``urllib.request.urlopen``, whose default ``HTTPRedirectHandler`` follows a
    ``Location:`` whose scheme is in ``("http", "https", "ftp", "")`` — so the
    first hop was HTTPS and every hop after it could be plaintext, under a
    ``# nosec B310 -- https enforced directly above`` that was true of one hop.
    The hardened transport (HTTPS re-checked on every redirect target by
    ``_HTTPSOnlyRedirectHandler``, bounded retry) lives once, in
    ``tools/http_fetch.py``; these tests pin the delegation and drive the
    previously-bypassing input — a 302 off HTTPS — through ``fetch`` itself.
    """

    def test_the_fetch_goes_through_the_shared_policy(self) -> None:
        """Source-level pin, exactly as ``tests/test_acvp_fetch_fails_closed.py``
        pins the ACVP fetcher: this defect class has now appeared three times
        against the same helper, and a private transport is how it returns."""
        body = TOOL_PATH.read_text(encoding="utf-8")
        assert "http_fetch.fetch_bytes" in body, "corpus fetch bypasses the shared policy"
        assert "urlopen" not in body, "corpus fetch has grown its own unhardened transport"

    def test_fetch_delegates_at_runtime(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Non-vacuity for the source pin: the delegation must actually run."""
        seen: list[str] = []

        def fake(url: str, *, user_agent: str, timeout: int = 0, **_: Any) -> bytes:
            assert user_agent, "the shared policy requires an identifying User-Agent"
            seen.append(url)
            return "answer key é".encode()

        monkeypatch.setattr(http_fetch, "fetch_bytes", fake)
        text = tool.fetch("https://www.rfc-editor.org/rfc/rfc9881.txt")
        assert text == "answer key é"
        assert seen == ["https://www.rfc-editor.org/rfc/rfc9881.txt"]

    def test_a_non_https_source_url_is_refused(self, tool: ModuleType) -> None:
        """The first-hop guard that always existed must survive the delegation."""
        with pytest.raises(ValueError, match="non-HTTPS corpus source URL"):
            tool.fetch("file:///etc/passwd")

    def test_a_redirect_off_https_is_refused_end_to_end(
        self, tool: ModuleType, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The bypassing input: first hop HTTPS, ``Location: http://``.

        The fakes stand in for the network one layer below the redirect logic,
        so the real opener chain — including whatever redirect handler the
        transport actually installs — is what processes the 302. Before the
        delegation, this request was followed onto the recorded plaintext hop;
        now it must be refused with the reason, and the plaintext handler must
        never run.
        """
        followed: list[str] = []
        bodies: list[io.BytesIO] = []
        # The responses are kept ALIVE here on purpose: CPython's refcounting
        # otherwise collects the abandoned 302 the instant the refusal
        # propagates, and addinfourl.__del__ closes the body silently — which
        # made a naive closed-check pass against a leaking implementation.
        # With the response pinned, only an explicit close on the refusal
        # path can mark the body closed.
        responses: list[Any] = []

        def _response(req: urllib.request.Request, code: int, msg: str, headers: str) -> Any:
            body = io.BytesIO(b"")
            bodies.append(body)
            resp: Any = urllib.response.addinfourl(
                body, message_from_string(headers), req.full_url, code
            )
            resp.msg = msg
            responses.append(resp)
            return resp

        class RedirectingHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req: urllib.request.Request) -> Any:
                return _response(req, 302, "Found", "Location: http://mirror.invalid/rfc9881.txt\n")

        class RecordingHTTPHandler(urllib.request.HTTPHandler):
            def http_open(self, req: urllib.request.Request) -> Any:
                followed.append(req.full_url)
                return _response(req, 200, "OK", "")

        monkeypatch.setattr(urllib.request, "HTTPSHandler", RedirectingHTTPSHandler)
        monkeypatch.setattr(urllib.request, "HTTPHandler", RecordingHTTPHandler)
        with pytest.raises(ValueError, match="non-HTTPS redirect target"):
            tool.fetch("https://www.rfc-editor.org/rfc/rfc9881.txt")
        assert followed == [], f"the plaintext hop was followed: {followed}"
        # The refusal must also RELEASE the abandoned 302 transfer: an fp left
        # to the garbage collector is the ResourceWarning that Python 3.14's
        # finalizer handling escalated into a deallocator-unraisable failure
        # on the arm64 3.14 lane the first time this test ran there.  Pinned
        # deterministically so every interpreter enforces it, not just the
        # one whose GC happens to notice.
        assert bodies, "the fake transport was never driven"
        unclosed = [i for i, body in enumerate(bodies) if not body.closed]
        assert not unclosed, (
            f"the refusal path abandoned open response(s) {unclosed} to the "
            f"garbage collector instead of closing them"
        )
