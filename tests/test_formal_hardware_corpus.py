from __future__ import annotations

import json
from pathlib import Path
import sys

import scripts.evaluate_formal_hardware_corpus as evaluator
import pytest

from scripts.evaluate_formal_hardware_corpus import (
    CORPUS_ROOT,
    _assertion_inventory,
    _git_blob_sha1,
    _load_manifest,
    _parse_row,
    _safe_file,
    _width_query,
    stable_digest,
)


def test_pinned_corpus_covers_requested_design_categories_and_licenses() -> None:
    manifest = _load_manifest()

    assert {case["category"] for case in manifest["cases"]} == {
        "small-verilog-design",
        "risc-v-core",
        "crypto-block",
        "fpga-peripheral",
        "security-controller",
    }
    for case in manifest["cases"]:
        assert len(case["revision"]) == 40
        assert len(case["git_blob_sha1"]) == 40
        assert (CORPUS_ROOT / case["license_path"]).is_file()
        source = (CORPUS_ROOT / case["snapshot"]).read_bytes()
        assert _git_blob_sha1(source) == case["git_blob_sha1"]


def test_assertion_inventory_ignores_comments_and_strings() -> None:
    source = """
    // assert, assume, cover, `ASSERT_COMMENT
    /* `ASSUME_BLOCK */
    localparam string note = "assert assume cover";
    assert property (ready);
    `ASSERT_KNOWN(data, clk_i)
    `ASSUME_FOO(req)
    `COVER_BAR(done)
    """

    inventory = _assertion_inventory(source)

    assert inventory["assert_keywords"] == 1
    assert inventory["assume_keywords"] == 0
    assert inventory["cover_keywords"] == 0
    assert inventory["assert_macros"] == 1
    assert inventory["assume_macros"] == 1
    assert inventory["cover_macros"] == 1


def test_completed_parse_is_not_mislabeled_as_formal_validation() -> None:
    manifest = _load_manifest()
    small_design = next(case for case in manifest["cases"] if case["id"] == "fusesoc-blinky")

    row = _parse_row(small_design)

    assert row["parse"]["status"] == "full"
    assert row["formal_validation"]["status"] == "NOT_RUN"


def test_stable_digest_ignores_only_runtime_fields() -> None:
    first = {
        "stable_digest": "old",
        "rows": [
            {
                "status": "UNSAT",
                "elapsed_seconds": 0.1,
                "rtl_parse_seconds": 0.01,
                "version_probe_seconds": 0.01,
                "model_fingerprint": "abc",
            }
        ],
    }
    second = {
        "stable_digest": "other",
        "rows": [
            {
                "status": "UNSAT",
                "elapsed_seconds": 9.9,
                "rtl_parse_seconds": 0.08,
                "version_probe_seconds": 3.4,
                "model_fingerprint": "abc",
            }
        ],
    }
    changed = {"rows": [{"status": "SAT", "elapsed_seconds": 9.9, "model_fingerprint": "abc"}]}

    assert stable_digest(first) == stable_digest(second)
    assert stable_digest(second) != stable_digest(changed)


def test_width_microbenchmarks_generate_distinct_bounded_bitvector_problems() -> None:
    problems = [_width_query(width) for width in (8, 32, 64)]

    assert len({problem.fingerprint for problem in problems}) == 3
    assert all("bvadd x" in problem.smt2 for problem in problems)
    assert all(
        f"(_ BitVec {width})" in problem.smt2 for width, problem in zip((8, 32, 64), problems)
    )


def test_local_formal_fixture_paths_remain_inside_repository() -> None:
    manifest = _load_manifest()

    for case in manifest["formal_fixtures"]:
        path = Path(case["path"])
        assert not path.is_absolute()
        assert ".." not in path.parts


def test_missing_formal_report_makes_corpus_evaluation_fail(tmp_path, monkeypatch, capsys) -> None:
    fixture = {
        "id": "missing-report",
        "path": "tests/fixtures/formal_hardware/debug_control.sv",
        "expected_custom_status": "UNSAT",
        "expected_comparison": "AGREEMENT_BOUNDED_NO_COUNTEREXAMPLE",
    }
    monkeypatch.setattr(
        evaluator, "_load_manifest", lambda: {"cases": [], "formal_fixtures": [fixture]}
    )
    monkeypatch.setattr(evaluator, "fuse_main", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(evaluator, "_differential_rows", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(evaluator, "_benchmark", lambda *_args, **_kwargs: {})
    monkeypatch.setattr(
        sys, "argv", ["evaluate_formal_hardware_corpus", "--toolchain-root", str(tmp_path)]
    )

    exit_code = evaluator.main()
    report = json.loads(capsys.readouterr().out)

    assert exit_code == 1
    assert report["formal_fixtures"][0]["expectation_match"] is False
    assert report["summary"]["expectation_failures"] == ["missing-report"]


def test_safe_file_reads_at_most_one_byte_over_limit(tmp_path, monkeypatch) -> None:
    large_file = tmp_path / "large.rtl"
    large_file.write_bytes(b"x" * 128)
    read_sizes: list[int] = []
    resolved_file = large_file.resolve()
    original_open = Path.open

    class ReadProbe:
        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            return None

        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return b"x" * (size if size >= 0 else 128)

    def tracked_open(path: Path, mode: str = "r", *args, **kwargs):
        if path == resolved_file:
            return ReadProbe()
        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", tracked_open)

    with pytest.raises(ValueError, match="exceeds the 8-byte limit"):
        _safe_file(tmp_path, "large.rtl", maximum_bytes=8)

    assert read_sizes == [9]
