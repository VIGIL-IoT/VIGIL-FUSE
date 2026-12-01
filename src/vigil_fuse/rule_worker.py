from __future__ import annotations

import json
import sys

from .model import SourceFile
from .rules.base import RuleInputError, RuleScanOutput
from .rules.registry import RULES


def _write(message: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main() -> int:
    rules = {rule.id: rule for rule in RULES}
    _write({"event": "ready"})

    for line in sys.stdin:
        try:
            request = json.loads(line)
            source_data = request["source"]
            source = SourceFile(
                path=str(source_data["path"]),
                text=str(source_data["text"]),
                sha256=str(source_data["sha256"]),
                byte_size=int(source_data["byte_size"]),
                generated_config=bool(source_data["generated_config"]),
            )
            rule_ids = request["rule_ids"]
            if not isinstance(rule_ids, list) or any(
                not isinstance(rule_id, str) for rule_id in rule_ids
            ):
                raise ValueError("invalid rule list")
        except Exception as error:
            _write({"event": "request-error", "error": type(error).__name__})
            continue

        for rule_id in rule_ids:
            rule = rules.get(rule_id)
            if rule is None:
                _write({"event": "rule-error", "rule_id": rule_id, "error": "UnknownRule"})
                continue
            _write({"event": "rule-start", "rule_id": rule_id})
            try:
                output = rule.scan(source)
                if isinstance(output, RuleScanOutput):
                    findings = [finding.to_dict() for finding in output.findings]
                    parse_result = output.parse_result.to_report_dict()
                    if output.parse_result.status == "failed":
                        _write(
                            {
                                "event": "rule-error",
                                "rule_id": rule_id,
                                "error": "ParserAdapterFailure",
                                "parse_result": parse_result,
                            }
                        )
                        continue
                else:
                    findings = [finding.to_dict() for finding in output]
                    parse_result = None
            except RuleInputError as error:
                message: dict[str, object] = {
                    "event": "rule-input-error",
                    "rule_id": rule_id,
                }
                if error.parse_result is not None:
                    message["parse_result"] = error.parse_result.to_report_dict()
                _write(message)
            except Exception as error:
                _write({"event": "rule-error", "rule_id": rule_id, "error": type(error).__name__})
            else:
                message = {"event": "rule-result", "rule_id": rule_id, "findings": findings}
                if parse_result is not None:
                    message["parse_result"] = parse_result
                _write(message)
        _write({"event": "done"})

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
