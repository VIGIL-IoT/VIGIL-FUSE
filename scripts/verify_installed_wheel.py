"""Install one built wheel in a disposable environment and exercise it outside the checkout."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv


def run(command: list[str], *, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=env,
            capture_output=True,
            check=True,
            text=True,
            timeout=600,
        )
    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            f"Command failed ({error.returncode}): {command[0]}\n{error.stdout}\n{error.stderr}"
        ) from error


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--wheel", type=Path, help="wheel to install; defaults to the only dist/*.whl"
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    wheels = [args.wheel.resolve()] if args.wheel else list((root / "dist").glob("*.whl"))
    if len(wheels) != 1 or not wheels[0].is_file():
        raise SystemExit("Expected exactly one built wheel. Pass --wheel to select it.")
    temp_directory = Path(tempfile.gettempdir())
    if sys.platform == "darwin":
        temp_directory = temp_directory.resolve()
    with tempfile.TemporaryDirectory(
        prefix="vigil fuse wheel smoke ", dir=temp_directory
    ) as temporary:
        outside = Path(temporary) / "outside source tree"
        outside.mkdir()
        environment_path = Path(temporary) / "fresh install environment"
        venv.EnvBuilder(with_pip=True).create(environment_path)
        scripts = environment_path / ("Scripts" if os.name == "nt" else "bin")
        python = scripts / ("python.exe" if os.name == "nt" else "python")
        cli = scripts / ("vigil-fuse.exe" if os.name == "nt" else "vigil-fuse")
        environment = dict(os.environ)
        environment.pop("PYTHONPATH", None)
        environment["PYTHONNOUSERSITE"] = "1"
        run([str(python), "-m", "pip", "install", str(wheels[0])], cwd=outside, env=environment)
        run([str(python), "-m", "pip", "check"], cwd=outside, env=environment)
        run([str(cli), "--version"], cwd=outside, env=environment)
        run([str(cli), "--help"], cwd=outside, env=environment)
        run([str(cli), "scan", "--help"], cwd=outside, env=environment)
        rules_validation = run(
            [str(cli), "rules", "validate", "builtin:esp-idf-core", "--format", "json"],
            cwd=outside,
            env=environment,
        )
        assert json.loads(rules_validation.stdout)["valid_rules"] == 8
        rules_fixture = run(
            [str(cli), "rules", "test", "builtin:esp-idf-core", "--format", "json"],
            cwd=outside,
            env=environment,
        )
        assert json.loads(rules_fixture.stdout)["coverage"] == 100.0
        doctor = run([str(cli), "doctor", "--format", "json"], cwd=outside, env=environment)
        report = json.loads(doctor.stdout)
        assert report["fuse"]["status"] == "AVAILABLE"
        dry_run = run(
            [str(cli), "setup", "--recommended", "--dry-run"], cwd=outside, env=environment
        )
        assert "Dry run complete" in dry_run.stdout
        package_info = run(
            [
                str(python),
                "-c",
                "from importlib.metadata import metadata; "
                "from importlib.resources import files; "
                "import json; "
                "m=metadata('vigil-fuse'); "
                "assert not [r for r in m.get_all('Requires-Dist', []) if '; extra' not in r]; "
                "tools=json.loads(files('vigil_fuse').joinpath('setup', 'tools.json').read_text()); "
                "latex=next(x for x in tools['tools'] if x['id']=='pdflatex'); "
                "assert 'xelatex' in latex['executable_names']; "
                "assert files('vigil_fuse').joinpath('resources/powershell/FuseBootstrap.psm1').is_file(); "
                "assert files('vigil_fuse').joinpath('resources/powershell/fuse-setup.ps1').is_file(); "
                "assert files('vigil_fuse').joinpath('resources/ghidra/FuseExport.java').is_file(); "
                "assert files('vigil_fuse').joinpath('policies/production_iot.rego').is_file(); "
                "assert files('vigil_fuse').joinpath('schemas/fuse-report-1.12.schema.json').is_file(); "
                "assert files('vigil_fuse').joinpath('schemas/fuse-report-1.15.schema.json').is_file(); "
                "assert files('vigil_fuse').joinpath('schemas/fuse-report-1.16.schema.json').is_file(); "
                "assert files('vigil_fuse').joinpath('schemas/fuse-report-1.19.schema.json').is_file(); "
                "assert files('vigil_fuse').joinpath('schemas/rule-pack-1.0.schema.json').is_file(); "
                "assert files('vigil_fuse').joinpath('rule_packs/packs/esp_idf_core.toml').is_file(); "
                "assert files('vigil_fuse').joinpath('rule_packs/fixtures/esp-idf-core/manifest.toml').is_file(); "
                "assert files('vigil_fuse').joinpath('hardware_advisories.json').is_file(); "
                "assert files('vigil_fuse').joinpath('resources/citation.cff').is_file(); "
                "print('package metadata and resources OK')",
            ],
            cwd=outside,
            env=environment,
        )
        assert "resources OK" in package_info.stdout
        target = outside / "sample project"
        target.mkdir()
        (target / "main.c").write_text(
            'const char *url = "http://device.local";\n', encoding="utf-8"
        )
        output = outside / "findings.json"
        run(
            [str(cli), "scan", str(target), "--format", "json", "--output", str(output)],
            cwd=outside,
            env=environment,
        )
        scan = json.loads(output.read_text(encoding="utf-8"))
        assert scan["tool"]["name"] == "FUSE"
        assert scan["schema_version"] == "1.19"
        assert scan["project_identity"]["schema_version"] == "1.0"
        assert scan["generated_by"]["repository"] == "https://github.com/VIGIL-IoT/VIGIL-FUSE"
        installed_module = Path(
            run(
                [str(python), "-c", "import vigil_fuse; print(vigil_fuse.__file__)"],
                cwd=outside,
                env=environment,
            ).stdout.strip()
        ).resolve()
        assert installed_module.is_relative_to(environment_path.resolve())
        run(
            [str(python), "-m", "pip", "install", f"{wheels[0]}[test,matlab,antlr]"],
            cwd=outside,
            env=environment,
        )
        run([str(python), "-m", "pip", "check"], cwd=outside, env=environment)
        test_environment = dict(environment)
        for name in tuple(test_environment):
            if name.startswith("GIT_CONFIG_"):
                test_environment.pop(name)
        test_environment["PATH"] = os.pathsep.join((str(scripts), test_environment.get("PATH", "")))
        test_environment["PYTHONPATH"] = str(root)
        test_result = run(
            [str(python), "-m", "pytest", "-q", str(root / "tests")],
            cwd=outside,
            env=test_environment,
        )
        print(test_result.stdout.strip())
    print(f"Installed and exercised {wheels[0].name} outside the source checkout.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
