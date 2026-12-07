import json
import copy
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from vigil_fuse.attribution import scan_provenance_json
from vigil_fuse.applicability import _read_report as read_applicability_report
from vigil_fuse.baseline import _validate_report
from vigil_fuse.finding_query import sort_findings
from vigil_fuse.gui.backend import load_report as load_gui_report
from vigil_fuse.reasoning.context import load_report
from vigil_fuse.reporting import to_json
from vigil_fuse.scanner import scan


def test_historical_schemas_and_current_report(tmp_path):
    root = Path(__file__).parent
    schemas = root.parent / "src/vigil_fuse/schemas"
    for version in ("1.13", "1.14"):
        report = json.loads((root / f"fixtures/report_schema/canonical-{version}.json").read_text())
        schema = json.loads((schemas / f"fuse-report-{version}.schema.json").read_text())
        Draft202012Validator(schema).validate(report)
        _validate_report(report)
        load_report(json.dumps(report).encode())
        report_path = tmp_path / f"canonical-{version}.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        assert load_gui_report(report_path)["schema_version"] == version
        assert read_applicability_report(report_path)[0]["schema_version"] == version
        assert len(sort_findings(report["findings"])) == len(report["findings"])

    (tmp_path / "app.py").write_text("pass\n", encoding="utf-8")
    (tmp_path / "broken.py").write_text(
        "import subprocess\nsubprocess.run('cmd', shell=True)\nthis is ((\n", encoding="utf-8"
    )
    result = scan(tmp_path)
    report = json.loads(to_json(result, include_evidence_graph=True))
    schema = json.loads((schemas / "fuse-report-1.19.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    validator.validate(report)
    assert isinstance(report["project_identity"]["domains"], dict)
    assert report["project_inventory"]["languages"] == {"Python": 2}
    assert report["evidence_graph"]
    provenance = json.loads(scan_provenance_json(result, {}))
    assert provenance["report_schema_version"] == "1.19"
    assert provenance["scan"]["parse_coverage"]
    assert "parse_coverage" not in provenance["scan"]["configuration"]
    report_path = tmp_path / "canonical-1.19.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    assert load_gui_report(report_path)["schema_version"] == "1.19"
    assert read_applicability_report(report_path)[0]["schema_version"] == "1.19"
    assert len(sort_findings(report["findings"])) == len(report["findings"])

    legacy_1_17 = copy.deepcopy(report)
    legacy_1_17["schema_version"] = "1.17"
    legacy_1_17.pop("producer_federation")
    legacy_1_17["evidence_graph"]["schema_version"] = "1.0"
    legacy_1_17["build_context"]["platformio"].pop("selection_source")
    for key in (
        "context_id",
        "selection_source",
        "path_case_sensitive",
        "sources",
        "omitted_source_count",
        "source_membership_complete",
    ):
        legacy_1_17["build_context"]["compilation_database"].pop(key)
    schema_1_17 = json.loads((schemas / "fuse-report-1.17.schema.json").read_text())
    Draft202012Validator(schema_1_17).validate(legacy_1_17)
    _validate_report(legacy_1_17)
    assert load_report(json.dumps(legacy_1_17).encode())["schema_version"] == "1.17"

    legacy_1_16 = copy.deepcopy(report)
    legacy_1_16["schema_version"] = "1.16"
    legacy_1_16.pop("producer_federation")
    legacy_1_16["evidence_graph"]["schema_version"] = "1.0"
    legacy_1_16.pop("facts")
    legacy_1_16["scan"].pop("rule_packs")
    legacy_1_16["build_context"]["platformio"].pop("selection_source")
    for key in (
        "context_id",
        "selection_source",
        "path_case_sensitive",
        "sources",
        "omitted_source_count",
        "source_membership_complete",
    ):
        legacy_1_16["build_context"]["compilation_database"].pop(key)
    schema_1_16 = json.loads((schemas / "fuse-report-1.16.schema.json").read_text())
    Draft202012Validator(schema_1_16).validate(legacy_1_16)
    _validate_report(legacy_1_16)
    assert load_report(json.dumps(legacy_1_16).encode())["schema_version"] == "1.16"

    legacy = copy.deepcopy(report)
    legacy["schema_version"] = "1.15"
    legacy.pop("producer_federation")
    legacy["evidence_graph"]["schema_version"] = "1.0"
    legacy.pop("facts")
    legacy["scan"].pop("rule_packs")
    legacy["build_context"]["platformio"].pop("selection_source")
    for key in (
        "context_id",
        "selection_source",
        "path_case_sensitive",
        "sources",
        "omitted_source_count",
        "source_membership_complete",
    ):
        legacy["build_context"]["compilation_database"].pop(key)
    for analyzer in legacy["coverage"]["analyzers"]:
        analyzer.pop("parse_coverage", None)
    schema_1_15 = json.loads((schemas / "fuse-report-1.15.schema.json").read_text())
    Draft202012Validator(schema_1_15).validate(legacy)
    _validate_report(legacy)
    load_report(json.dumps(legacy).encode())
    legacy_path = tmp_path / "canonical-1.15.json"
    legacy_path.write_text(json.dumps(legacy), encoding="utf-8")
    assert load_gui_report(legacy_path)["schema_version"] == "1.15"
    assert read_applicability_report(legacy_path)[0]["schema_version"] == "1.15"
    for mutate in (
        lambda r: r.pop("project_inventory"),
        lambda r: r["project_inventory"].update(complete="yes"),
        lambda r: r["project_identity"].update(classifications=["invalid"]),
        lambda r: r.update(unexpected=True),
    ):
        bad = copy.deepcopy(report)
        mutate(bad)
        assert list(validator.iter_errors(bad))


def test_canonical_graph_report_is_accepted_and_branch_lineage_is_rejected(tmp_path):
    (tmp_path / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    report = json.loads(
        (Path(__file__).parent / "fixtures/report_schema/canonical-1.14.json").read_text(
            encoding="utf-8"
        )
    )
    assert report["schema_version"] == "1.14"
    _validate_report(report)
    assert load_report(json.dumps(report).encode())["schema_version"] == "1.14"

    report["project_identity"]["domains"] = ["software"]
    report_path = tmp_path / "ambiguous-1.14.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    readers = (
        _validate_report,
        lambda value: load_report(json.dumps(value).encode()),
        lambda value: load_gui_report(report_path),
        lambda value: read_applicability_report(report_path),
    )
    for reader in readers:
        with pytest.raises(ValueError, match="ambiguous"):
            reader(report)
