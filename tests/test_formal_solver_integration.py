from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import time

import pytest

from vigil_fuse.formal_validation import (
    derive_formal_status,
    run_formal_solver,
    serialize_bounded_query,
)
from vigil_fuse.parsers.antlr.systemverilog import adapter
from vigil_fuse.rtl_formal import lower_rtl_transition


SOLVERS_AVAILABLE = shutil.which("z3") is not None and shutil.which("cvc5") is not None
FIXTURES = Path(__file__).parent / "fixtures" / "formal"


@pytest.mark.skipif(
    not SOLVERS_AVAILABLE, reason="local Z3 and cvc5 executables are not both available"
)
@pytest.mark.parametrize(
    ("fixture_name", "expected_status"),
    [
        ("guard_clearing.sv", "UNSAT"),
        ("guard_latched.sv", "SAT"),
    ],
)
def test_real_z3_and_cvc5_agree_on_tiny_rtl_fixtures(
    fixture_name: str, expected_status: str
) -> None:
    fixture = FIXTURES / fixture_name
    source = fixture.read_text(encoding="utf-8")
    parsed = adapter.parse_systemverilog(
        source,
        f"tests/fixtures/formal/{fixture_name}",
        deadline=time.monotonic() + 10,
    )
    assert parsed.status == "full" and parsed.value is not None
    unit = parsed.value.units[0]
    model = lower_rtl_transition(
        unit,
        target_signal="debug_enable",
        guard_signal="auth_ok",
    )
    problem = serialize_bounded_query(model, bound=4)

    executions = tuple(
        run_formal_solver(problem, backend=backend, timeout_seconds=5, target=fixture)
        for backend in ("z3", "cvc5")
    )

    assert [execution.status for execution in executions] == [expected_status, expected_status]
    assert derive_formal_status(executions) == expected_status
    assert all(execution.problem_fingerprint == problem.fingerprint for execution in executions)
    assert hashlib.sha256(problem.smt2.encode("utf-8")).hexdigest() == problem.fingerprint
