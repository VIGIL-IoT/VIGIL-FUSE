from __future__ import annotations

from pathlib import Path

from scripts.evaluate_formal_hardware_corpus import (
    CORPUS_ROOT,
    _assertion_inventory,
    _git_blob_sha1,
    _load_manifest,
    _parse_row,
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
