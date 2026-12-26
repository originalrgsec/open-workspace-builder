"""A tool that started and failed is never reported as "OK" (OWB-S162).

The outputs below are shortened copies of what the real tools print.
"""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner, Result

from open_workspace_builder.cli import owb
from open_workspace_builder.security import dep_audit, sast, secrets_scanner, trivy
from open_workspace_builder.security.dep_audit import AuditReport, GuardDogReport
from open_workspace_builder.security.dep_discovery import discover_pins

SEC = "open_workspace_builder.security"
OFFLINE = "ProxyError: HTTPSConnectionPool(host='semgrep.dev', port=443)"
TRACEBACK = f"Traceback (most recent call last):\n  File x\n{OFFLINE}\n"
CLEAN_VULNS = AuditReport(findings=(), skipped=(), fix_suggestions=())
CLEAN_SEMGREP = {"results": [], "errors": [], "paths": {"scanned": ["a.py"]}}
FINDING = {
    "check_id": "r1",
    "path": "a.py",
    "start": {"line": 1},
    "extra": {"severity": "ERROR", "message": "m", "lines": "x"},
}
RULE_DOWNLOAD_FAILED = {
    "results": [],
    "errors": [{"level": "error", "type": "SemgrepError", "message": "Failed to download p/x"}],
    "paths": {"scanned": []},
}


def proc(stdout: object = "", returncode: int = 0, stderr: str = "") -> SimpleNamespace:
    text = stdout if isinstance(stdout, str) else json.dumps(stdout)
    return SimpleNamespace(stdout=text, returncode=returncode, stderr=stderr)


@pytest.fixture()
def folder(tmp_path: Path) -> Path:
    target = tmp_path / "project"
    target.mkdir()
    (target / "notes.md").write_text("hello\n", encoding="utf-8")
    return target


@pytest.fixture()
def scan(folder: Path, tmp_path: Path) -> Callable[..., tuple[Result, dict]]:
    def run(*checks: str) -> tuple[Result, dict]:
        out = tmp_path / "report.json"
        config = tmp_path / "config.yaml"
        config.write_text(
            "security:\n"
            + "".join(
                f"  {name}_enabled: {str(name in checks).lower()}\n"
                for name in ("sca", "sast", "secrets", "trivy")
            ),
            encoding="utf-8",
        )
        args = [
            "security",
            "scan",
            str(folder),
            "--layers",
            "1,2",
            "-c",
            str(config),
            "-o",
            str(out),
        ]
        result = CliRunner().invoke(owb, args)
        return result, json.loads(out.read_text(encoding="utf-8"))

    return run


@pytest.fixture()
def osv() -> MagicMock:
    """The query method of pip-audit's OSV service."""
    pytest.importorskip("pip_audit")
    with patch("pip_audit._service.osv.OsvService.query") as query:
        query.side_effect = lambda dep: (dep, [])
        yield query


# ── Semgrep ──────────────────────────────────────────────────────────────


class TestSemgrep:
    @pytest.mark.parametrize("sarif", [False, True])
    @pytest.mark.parametrize(
        "result",
        [
            proc(""),
            proc("", 1, TRACEBACK),
            proc("", 2, TRACEBACK),
            proc("not json"),
            proc("[]"),
            proc("{}"),
        ],
    )
    def test_no_report_is_a_failure(self, result: SimpleNamespace, sarif: bool) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=result):
            with pytest.raises(RuntimeError, match="semgrep"):
                sast.run_semgrep(Path("x"), sarif=sarif)

    def test_exit_1_without_findings_is_a_failure(self) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=proc(CLEAN_SEMGREP, 1)):
            assert sast.run_semgrep(Path("x")).failed

    def test_reason_is_the_last_line_of_the_traceback(self) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=proc("", 2, TRACEBACK)):
            with pytest.raises(RuntimeError, match="ProxyError"):
                sast.run_semgrep(Path("x"))

    def test_failed_rule_download_is_a_failure(self) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=proc(RULE_DOWNLOAD_FAILED, 7)):
            report = sast.run_semgrep(Path("x"))
        assert "Failed to download" in report.failed

    def test_findings_are_kept_when_the_run_failed(self) -> None:
        raw = {**RULE_DOWNLOAD_FAILED, "results": [FINDING]}
        with patch(f"{SEC}.sast.subprocess.run", return_value=proc(raw, 7)):
            report = sast.run_semgrep(Path("x"))
        assert report.failed and len(report.findings) == 1

    def test_error_in_one_file_is_listed_only(self) -> None:
        error = {"level": "warn", "path": "t.py", "message": "Syntax error at line t.py:1"}
        with patch(
            f"{SEC}.sast.subprocess.run", return_value=proc({**CLEAN_SEMGREP, "errors": [error]})
        ):
            report = sast.run_semgrep(Path("x"))
        assert report.failed is None
        assert report.errors == ("Syntax error at line t.py:1",)
        assert report.files_scanned == 1

    @pytest.mark.parametrize(
        "result",
        [
            proc({"runs": [{"invocations": [{"executionSuccessful": False}]}]}),
            proc({"runs": [{"invocations": [{"executionSuccessful": True}]}]}, 7),
        ],
    )
    def test_failed_sarif_run(self, result: SimpleNamespace) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=result):
            with pytest.raises(RuntimeError, match="semgrep"):
                sast.run_semgrep(Path("x"), sarif=True)

    @pytest.mark.parametrize("result", [proc("", 2, TRACEBACK), proc(RULE_DOWNLOAD_FAILED, 7)])
    def test_scan_is_incomplete(self, scan: Callable, result: SimpleNamespace) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=result):
            run, data = scan("sast")
        assert run.exit_code == 1, run.output
        assert "SAST-OK" not in run.output
        assert "NOT CHECKED" in run.output
        assert data["incomplete"] is True
        assert data["sast"]["failed"]

    def test_scan_finds_and_fails(self, scan: Callable) -> None:
        raw = {**RULE_DOWNLOAD_FAILED, "results": [FINDING]}
        with patch(f"{SEC}.sast.subprocess.run", return_value=proc(raw, 7)):
            run, data = scan("sast")
        assert run.exit_code == 2
        assert data["incomplete"] is True

    def test_scan_lists_file_errors_and_exits_0(self, scan: Callable) -> None:
        error = {"level": "warn", "path": "t.py", "message": "Syntax error at line t.py:1"}
        with patch(
            f"{SEC}.sast.subprocess.run", return_value=proc({**CLEAN_SEMGREP, "errors": [error]})
        ):
            run, data = scan("sast")
        assert run.exit_code == 0, run.output
        assert "Syntax error at line t.py:1" in run.output
        assert "SAST-OK" not in run.output
        assert data["incomplete"] is False

    def test_not_installed_leaves_exit_code(self, scan: Callable) -> None:
        with patch(f"{SEC}.sast.subprocess.run", side_effect=FileNotFoundError):
            run, data = scan("sast")
        assert run.exit_code == 0, run.output
        assert "not run: semgrep is not installed" in run.output
        assert "SAST-OK" not in run.output
        assert data["sast"]["not_run"] == ["semgrep is not installed"]

    @pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
    def test_sast_command_fails(self, folder: Path, fmt: str) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=proc(RULE_DOWNLOAD_FAILED, 7)):
            run = CliRunner().invoke(owb, ["security", "sast", str(folder), "--format", fmt])
        assert run.exit_code == 1

    def test_sast_command_says_files_not_rules(self, folder: Path) -> None:
        with patch(f"{SEC}.sast.subprocess.run", return_value=proc(CLEAN_SEMGREP)):
            run = CliRunner().invoke(owb, ["security", "sast", str(folder)])
        assert run.exit_code == 0
        assert "Files scanned: 1" in run.output
        assert "Rules run" not in run.output


# ── pip-audit ────────────────────────────────────────────────────────────


class TestPipAudit:
    def test_failed_lookup_has_a_reason(self, osv: MagicMock) -> None:
        osv.side_effect = ConnectionError("offline")
        report = dep_audit.audit_known_vulns(only=("click", "8.1.7"))
        assert report.failed == ("click: ConnectionError: offline",)
        assert report.skipped == ("click",)

    def test_given_version_is_queried_without_install(self, osv: MagicMock) -> None:
        report = dep_audit.audit_known_vulns(only=("not-installed-here", "1.2.3"))
        dep = osv.call_args.args[0]
        assert (dep.name, str(dep.version)) == ("not-installed-here", "1.2.3")
        assert report.not_looked_up == ()

    def test_installed_version_is_the_fallback(self, osv: MagicMock) -> None:
        from importlib.metadata import version

        dep_audit.audit_known_vulns(only=("click", None))
        assert str(osv.call_args.args[0].version) == version("click")
        assert osv.call_count == 1

    def test_only_named_is_not_looked_up(self, osv: MagicMock) -> None:
        report = dep_audit.audit_known_vulns(only=("not-installed-here", None))
        osv.assert_not_called()
        assert report.failed == ()
        assert report.not_looked_up[0].startswith("not-installed-here: ")

    def test_bad_version_is_a_failure(self, osv: MagicMock) -> None:
        report = dep_audit.audit_known_vulns(only=("click", "nonsense"))
        assert "click" in report.failed[0]

    def test_environment_that_cannot_be_read(self, osv: MagicMock) -> None:
        from pip_audit._dependency_source import DependencySourceError

        with patch(
            "pip_audit._dependency_source.pip.PipSource.collect",
            side_effect=DependencySourceError("pip broke"),
        ):
            with pytest.raises(RuntimeError, match="pip broke"):
                dep_audit.audit_known_vulns()

    def test_audit_deps_fails(self) -> None:
        report = AuditReport((), ("click",), (), failed=("click: offline",))
        with patch(f"{SEC}.dep_audit.audit_known_vulns", return_value=report):
            text = CliRunner().invoke(owb, ["audit", "deps"])
            data = CliRunner().invoke(owb, ["audit", "deps", "--format", "json"])
        assert text.exit_code == data.exit_code == 1
        assert "click: offline" in text.output
        assert "[OK]" not in text.output and "All checks passed" not in text.output
        assert json.loads(data.stdout)["failed"] == ["pip-audit: click: offline"]

    def test_audit_deps_fails_when_license_check_fails(self) -> None:
        with (
            patch(f"{SEC}.dep_audit.audit_known_vulns", return_value=CLEAN_VULNS),
            patch(f"{SEC}.license_audit.audit_licenses", side_effect=RuntimeError("no policy")),
        ):
            run = CliRunner().invoke(owb, ["audit", "deps", "--licenses"])
        assert run.exit_code == 1


# ── GuardDog ─────────────────────────────────────────────────────────────


def guarddog(errors: dict | None = None, risks: list | None = None) -> SimpleNamespace:
    label = "high_risk" if risks else "no_risks_detected"
    return proc(
        {
            "package": "p",
            "issues": 1,
            "errors": errors or {},
            "results": {"capability-process-spawn": [{"location": "a.py:1", "code": "x"}]},
            "risk_score": {"score": 8.8 if risks else 0.0, "label": label},
            "risks": risks or [],
        }
    )


BLOCKED = {"download-package": "Sandboxed extraction failed: denied"}
UNKNOWN = {"download-package": "Received status code: 404 from PyPI"}
RISK = [{"severity": "high", "threat_rule": "threat-runtime-dynamic-loader"}]


class TestGuardDog:
    def test_errors_are_not_clean(self) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog(BLOCKED)):
            report = dep_audit.audit_malicious_code(["p"])
        assert report.clean == ()
        assert "Sandboxed extraction failed" in report.failed[0]

    def test_unknown_on_pypi_is_not_looked_up(self) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog(UNKNOWN)):
            report = dep_audit.audit_malicious_code(["p"])
        assert (report.clean, report.failed) == ((), ())
        assert report.not_looked_up[0].startswith("p: ")

    def test_harmless_capability_is_clean(self) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog()):
            assert dep_audit.audit_malicious_code(["p"]).clean == ("p",)

    def test_rated_package_is_not_called_clean(self) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog(risks=RISK)):
            report = dep_audit.audit_malicious_code(["p"])
        assert report.clean == ()
        assert report.flagged == ()
        assert "high_risk" in report.ratings[0]
        assert "threat-runtime-dynamic-loader" in report.ratings[0]

    @pytest.mark.parametrize("result", [proc(""), proc("[]"), proc("{}"), proc("{}", 2, "boom")])
    def test_no_report_is_a_failure(self, result: SimpleNamespace) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=result):
            with pytest.raises(RuntimeError, match="guarddog"):
                dep_audit.audit_malicious_code(["p"])

    def test_one_failure_keeps_the_other_results(self) -> None:
        results = [proc("", 2, "boom"), guarddog()]
        with patch(f"{SEC}.dep_audit.subprocess.run", side_effect=results):
            report = dep_audit.audit_malicious_code(["a", "b"], collect_errors=True)
        assert report.clean == ("b",)
        assert report.failed[0].startswith("a: ")

    def test_missing_uvx_is_not_run(self) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", side_effect=FileNotFoundError):
            report = dep_audit.audit_malicious_code(["a", "b"], collect_errors=True)
        assert "uvx is not installed" in (report.not_run or "")
        assert report.failed == ()


# ── SCA in `owb security scan`, and `owb audit package` ──────────────────


class TestSca:
    def test_versions_come_from_the_files(self, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text(
            "Foo_Bar==1.2.3 ; python_version > '3'\nx[y]==2.0  # why\nz>=1\nw==1.*\n",
            encoding="utf-8",
        )
        (tmp_path / "pyproject.toml").write_text(
            '[project]\ndependencies = [\n    "foo-bar==1.3",\n]\n', encoding="utf-8"
        )
        assert discover_pins(tmp_path) == {"foo-bar": ["1.2.3", "1.3"], "x": ["2.0"]}

    @pytest.mark.parametrize(
        ("line", "pin"),
        [
            ("a [x] === 1.0 ; python_version > '3'", "1.0"),
            ("a==1.0 --hash=sha256:00", "1.0"),
            ("a==1.0 \\", "1.0"),
            ("a==1.0,<2", None),
            ("a==1.*", None),
            ("a!=1.0", None),
            ("a>=1 # b==2", None),
        ],
    )
    def test_exact_pins(self, tmp_path: Path, line: str, pin: str | None) -> None:
        (tmp_path / "requirements.txt").write_text(line + "\n", encoding="utf-8")
        assert discover_pins(tmp_path) == ({"a": [pin]} if pin else {})

    def test_exact_pin_of_a_name_with_two_hyphens(self, tmp_path: Path) -> None:
        (tmp_path / "requirements.txt").write_text("a--b==1.0 --hash=sha256:00\n", encoding="utf-8")
        assert discover_pins(tmp_path) == {"a--b": ["1.0"]}

    @pytest.mark.parametrize(
        "line",
        [
            "a" + " " * 200_000 + "x",
            "a" * 200_000 + "!",
            "a[" * 100_000,
            "a==1" + " " * 200_000 + "x",
        ],
    )
    def test_pins_of_a_hostile_file_take_linear_time(self, tmp_path: Path, line: str) -> None:
        (tmp_path / "requirements.txt").write_text(line, encoding="utf-8")
        (tmp_path / "pyproject.toml").write_text(f'x = "{line}"', encoding="utf-8")
        start = time.process_time()
        assert discover_pins(tmp_path) == {}
        assert time.process_time() - start < 2

    def test_everything_blocked(self, scan: Callable, folder: Path, osv: MagicMock) -> None:
        (folder / "requirements.txt").write_text("click==8.1.7\n", encoding="utf-8")
        osv.side_effect = ConnectionError("offline")
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog(BLOCKED)):
            run, data = scan("sca")
        assert run.exit_code == 1, run.output
        assert "SCA-OK" not in run.output
        assert "offline" in run.output and "Sandboxed extraction failed" in run.output
        assert len(data["sca"]["failed"]) == 2
        assert data["incomplete"] is True
        assert data["sca"]["packages_scanned"] == []

    def test_only_named(self, scan: Callable, folder: Path, osv: MagicMock) -> None:
        (folder / "requirements.txt").write_text("not-installed-here>=1\n", encoding="utf-8")
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog()):
            run, data = scan("sca")
        assert run.exit_code == 0, run.output
        assert "No known vulnerabilities" not in run.output
        assert "not looked up" in run.output
        assert len(data["sca"]["not_looked_up"]) == 1
        assert "GuardDog" in run.output

    def test_every_pinned_version_is_queried(
        self, scan: Callable, folder: Path, osv: MagicMock
    ) -> None:
        (folder / "requirements.txt").write_text("foo==1.0\n", encoding="utf-8")
        (folder / "requirements-dev.txt").write_text("foo==2.0\n", encoding="utf-8")
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog()) as gd:
            run, _ = scan("sca")
        assert run.exit_code == 0, run.output
        assert {str(c.args[0].version) for c in osv.call_args_list} == {"1.0", "2.0"}
        assert gd.call_count == 1

    def test_no_tools_installed(self, scan: Callable, folder: Path) -> None:
        (folder / "requirements.txt").write_text("click==8.1.7\n", encoding="utf-8")
        with (
            patch.dict("sys.modules", {"pip_audit._service.osv": None}),
            patch(f"{SEC}.dep_audit.subprocess.run", side_effect=FileNotFoundError),
            patch(f"{SEC}.sast.subprocess.run", side_effect=FileNotFoundError),
        ):
            run, data = scan("sca", "sast")
        assert run.exit_code == 0, run.output
        assert "not run: pip-audit is not installed" in run.output
        assert "-OK]" not in run.output
        assert len(data["sca"]["not_run"]) == 2

    def test_audit_package_failure(self, osv: MagicMock) -> None:
        osv.side_effect = ConnectionError("offline")
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog()):
            run = CliRunner().invoke(owb, ["audit", "package", "click"])
        assert run.exit_code == 1
        assert "offline" in run.output
        assert "All checks passed" not in run.output

    def test_audit_package_uses_the_given_version(self, osv: MagicMock) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog()):
            run = CliRunner().invoke(owb, ["audit", "package", "nope-x", "--version", "1.0"])
        assert run.exit_code == 0, run.output
        assert str(osv.call_args.args[0].version) == "1.0"
        assert "All checks passed" in run.output

    def test_audit_package_not_installed(self, osv: MagicMock) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog()):
            run = CliRunner().invoke(owb, ["audit", "package", "nope-x"])
        assert run.exit_code == 0, run.output
        assert "--version" in run.output
        assert "All checks passed" not in run.output

    def test_audit_package_unknown_on_pypi(self, osv: MagicMock) -> None:
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog(UNKNOWN)):
            run = CliRunner().invoke(owb, ["audit", "package", "nope-x", "--version", "1.0"])
        assert run.exit_code == 1


# ── Secrets and Trivy ────────────────────────────────────────────────────

LEAK = [{"File": "a", "StartLine": 1, "RuleID": "r", "Description": "d", "Match": "REDACTED"}]
SKIPPED = (
    "\x1b[90m1:44PM\x1b[0m \x1b[33mWRN\x1b[0m \x1b[1mskipping file: permission denied\x1b[0m "
    "\x1b[36mpath=\x1b[0m/x/b.txt"
)


class TestSecrets:
    def test_gitleaks_writes_to_a_pipe(self) -> None:
        with patch(f"{SEC}.secrets_scanner.subprocess.run", return_value=proc([])) as run:
            secrets_scanner.GitleaksBackend().scan_path(Path("x"))
        cmd = run.call_args.args[0]
        assert cmd[cmd.index("--report-path") + 1] == "-"

    @pytest.mark.parametrize("backend", ["gitleaks", "ggshield"])
    @pytest.mark.parametrize(
        "result",
        [proc(""), proc("", 1, "FTL not writable"), proc("x"), proc("{}", 1), proc([], 1)],
    )
    def test_no_report_is_a_failure(self, backend: str, result: SimpleNamespace) -> None:
        with patch(f"{SEC}.secrets_scanner.subprocess.run", return_value=result):
            with pytest.raises(RuntimeError, match=backend):
                secrets_scanner.get_secrets_backend(backend).scan_path(Path("x"))

    @pytest.mark.parametrize("backend", ["gitleaks", "ggshield"])
    def test_report_of_the_wrong_kind(self, backend: str) -> None:
        wrong = proc({} if backend == "gitleaks" else [])
        with patch(f"{SEC}.secrets_scanner.subprocess.run", return_value=wrong):
            with pytest.raises(RuntimeError, match="no usable report"):
                secrets_scanner.get_secrets_backend(backend).scan_path(Path("x"))

    @pytest.mark.parametrize("version", ["8.21.2", "v8.18.4", "7.6.1"])
    def test_old_gitleaks_is_refused(self, version: str) -> None:
        """It would write the secrets it finds to a file named "-"."""
        with (
            patch(f"{SEC}.secrets_scanner.shutil.which", return_value="/x/gitleaks"),
            patch(f"{SEC}.secrets_scanner.subprocess.run", return_value=proc(version)) as run,
        ):
            with pytest.raises(RuntimeError, match="too old"):
                secrets_scanner.GitleaksBackend().scan_path(Path("x"))
        assert run.call_count == 1

    @pytest.mark.parametrize("report", [[], LEAK])
    def test_skipped_file_is_reported(self, scan: Callable, folder: Path, report: list) -> None:
        stderr = f"{SKIPPED}\n1:44PM INF scanned ~2 bytes\n1:44PM WRN leaks found: 1\n"
        with (
            patch(f"{SEC}.secrets_scanner.shutil.which", return_value="/x/gitleaks"),
            patch(
                f"{SEC}.secrets_scanner.subprocess.run",
                return_value=proc(report, 1 if report else 0, stderr),
            ),
        ):
            run, data = scan("secrets")
            command = CliRunner().invoke(owb, ["security", "secrets", str(folder)])
        code = 2 if report else 1
        assert (run.exit_code, command.exit_code) == (code, code)
        assert "SECRETS-OK" not in run.output + command.output
        assert "permission denied" in data["secrets"]["failed"][0]
        assert "permission denied" in command.output
        assert "\x1b" not in data["secrets"]["failed"][0]
        assert len(data["secrets"]["findings"]) == len(report)

    def test_leaks_found_warning_is_not_a_gap(self) -> None:
        done = proc(LEAK, 1, "1:44PM WRN leaks found: 1\n")
        with patch(f"{SEC}.secrets_scanner.subprocess.run", return_value=done):
            assert len(secrets_scanner.GitleaksBackend().scan_path(Path("x"))[0]) == 1

    def test_timeout_is_a_failure(self) -> None:
        error = subprocess.TimeoutExpired("gitleaks", 300)
        with patch(f"{SEC}.secrets_scanner.subprocess.run", side_effect=error):
            with pytest.raises(RuntimeError, match="timed out"):
                secrets_scanner.GitleaksBackend().scan_path(Path("x"))
        with (
            patch(f"{SEC}.secrets_scanner.shutil.which", return_value="/x/gitleaks"),
            patch(f"{SEC}.secrets_scanner.subprocess.run", side_effect=[proc("8.30.1"), error]),
        ):
            with pytest.raises(RuntimeError, match="after 300s"):
                secrets_scanner.GitleaksBackend().scan_path(Path("x"))

    def test_scan_and_command_fail(self, scan: Callable, folder: Path) -> None:
        with (
            patch(f"{SEC}.secrets_scanner.shutil.which", return_value="/x/gitleaks"),
            patch(f"{SEC}.secrets_scanner.subprocess.run", return_value=proc("", 1, "FTL no")),
        ):
            run, data = scan("secrets")
            command = CliRunner().invoke(owb, ["security", "secrets", str(folder)])
        assert (run.exit_code, command.exit_code) == (1, 1)
        assert "SECRETS-OK" not in run.output + command.output
        assert "FTL no" in data["secrets"]["failed"][0]

    def test_not_installed(self, scan: Callable) -> None:
        with patch(f"{SEC}.secrets_scanner.shutil.which", return_value=None):
            run, data = scan("secrets")
        assert run.exit_code == 0
        assert "not run: gitleaks is not installed" in run.output
        assert "SECRETS-OK" not in run.output


class TestTrivy:
    @pytest.mark.parametrize(
        "result", [proc(""), proc("", 1, "FATAL no DB"), proc("{}", 1), proc("{}")]
    )
    def test_failed_run(self, scan: Callable, folder: Path, result: SimpleNamespace) -> None:
        with (
            patch(f"{SEC}.trivy.is_available", return_value=True),
            patch(f"{SEC}.trivy.get_version", return_value="0.70.0"),
            patch(f"{SEC}.trivy.subprocess.run", return_value=result),
        ):
            with pytest.raises(RuntimeError, match="[Tt]rivy"):
                trivy.scan_filesystem(folder)
            run, data = scan("trivy")
        assert run.exit_code == 1, run.output
        assert "TRIVY-OK" not in run.output
        assert data["trivy"]["failed"]

    def test_not_installed(self, scan: Callable) -> None:
        with patch(f"{SEC}.trivy.is_available", return_value=False):
            run, _ = scan("trivy")
        assert run.exit_code == 0
        assert "not run: trivy is not installed" in run.output
        assert "TRIVY-OK" not in run.output


# ── Dependency gate commands ─────────────────────────────────────────────


class TestGate:
    @pytest.mark.parametrize("fail_closed", [True, False])
    def test_failures_are_errored(self, osv: MagicMock, fail_closed: bool) -> None:
        from open_workspace_builder.security.gate import _check_guarddog, _check_pip_audit

        osv.side_effect = ConnectionError("offline")
        for result in (guarddog(BLOCKED), guarddog(UNKNOWN), proc("", 2, "boom")):
            with patch(f"{SEC}.dep_audit.subprocess.run", return_value=result):
                check = _check_guarddog("click", fail_closed=fail_closed)
            assert check.passed is not fail_closed
            assert check.details.startswith("errored")
        check = _check_pip_audit("click", "8.1.7", fail_closed=fail_closed)
        assert check.passed is not fail_closed
        assert "offline" in check.details

    def test_missing_tools_are_skipped(self) -> None:
        from open_workspace_builder.security.gate import _check_guarddog, _check_pip_audit

        with patch(f"{SEC}.dep_audit.subprocess.run", side_effect=FileNotFoundError):
            check = _check_guarddog("click")
        assert check.passed and check.details.startswith("skipped")
        with patch.dict("sys.modules", {"pip_audit._service.osv": None}):
            check = _check_pip_audit("click", "8.1.7")
        assert check.passed and check.details.startswith("skipped")

    def test_not_looked_up_and_rated_are_said(self, osv: MagicMock) -> None:
        from open_workspace_builder.security.gate import _check_guarddog, _check_pip_audit

        check = _check_pip_audit("not-installed-here", None)
        assert check.passed and "not looked up" in check.details
        with patch(f"{SEC}.dep_audit.subprocess.run", return_value=guarddog(risks=RISK)):
            check = _check_guarddog("p")
        assert check.passed and "high_risk" in check.details


# ── MCP ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("tool", ["owb_audit_deps", "owb_audit_package"])
def test_mcp_result_is_an_error(tool: str) -> None:
    pytest.importorskip("mcp")
    from open_workspace_builder.mcp_server import _audit_result

    full = dep_audit.FullAuditReport(
        AuditReport((), ("click",), (), failed=("click: offline",)),
        GuardDogReport(flagged=(), clean=()),
    )
    result = _audit_result(full, {"type": tool})
    assert result.isError is True
    assert result.structuredContent["failed"] == ["pip-audit: click: offline"]
    assert result.structuredContent["type"] == tool
