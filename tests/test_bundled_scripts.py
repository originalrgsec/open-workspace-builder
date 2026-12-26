"""Bundled Python scripts never report a clean result for work they could not do."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from urllib.error import HTTPError, URLError

import pytest

SKILLS = Path(__file__).resolve().parent.parent / "src/open_workspace_builder/content/skills"
SCAN = SKILLS / "vault-pii-audit/scripts/scan.py"
HEALTH = SKILLS / "oss-health-check/scripts/health_check.py"


def scan(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCAN), *map(str, args)], capture_output=True, text=True, timeout=60
    )


@pytest.fixture
def full(tmp_path: Path) -> tuple[object, ...]:
    (tmp_path / "vault").mkdir()
    (tmp_path / "memory").mkdir()
    return ("--mode", "full", "--vault-root", tmp_path / "vault", "--memory-root")


class TestPiiScan:
    def test_clean(self, tmp_path: Path, full: tuple[object, ...]) -> None:
        (tmp_path / "vault/a.md").write_text("nothing\n")
        result = scan(*full, tmp_path / "memory")
        assert (result.returncode, result.stdout) == (0, "No PII or secrets found.\n")

    def test_missing_or_empty_vault(self, tmp_path: Path, full: tuple[object, ...]) -> None:
        for args in (
            (*full, tmp_path / "memory"),
            ("--mode", "full", "--vault-root", tmp_path / "gone"),
        ):
            result = scan(*args)
            assert result.returncode == 2
            assert "No PII" not in result.stdout

    def test_missing_memory_root(self, tmp_path: Path, full: tuple[object, ...]) -> None:
        (tmp_path / "vault/a.md").write_text("nothing\n")
        assert scan(*full, tmp_path / "gone").returncode == 2

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
    @pytest.mark.parametrize("name", ["sub", "sub/b.md"])
    def test_unreadable(self, tmp_path: Path, full: tuple[object, ...], name: str) -> None:
        (tmp_path / "vault/a.md").write_text("password: hunter2\n")
        (tmp_path / "vault/sub").mkdir()
        (tmp_path / "vault/sub/b.md").write_text("x\n")
        path = tmp_path / "vault" / name
        mode = path.stat().st_mode
        path.chmod(0)
        try:
            result = scan(*full, tmp_path / "memory", "--json")
        finally:
            path.chmod(mode)
        assert result.returncode == 2
        assert len(json.loads(result.stdout)) == 1  # what could be read is still reported
        assert name in result.stderr

    def test_session_file_missing_or_none(self, tmp_path: Path) -> None:
        for files in ([], [tmp_path / "gone.md"]):
            result = scan("--mode", "session", "--vault-root", tmp_path, "--files", *files)
            assert result.returncode == 2
            assert "No PII" not in result.stdout

    def test_excluded_folders_are_skipped(self, tmp_path: Path, full: tuple[object, ...]) -> None:
        (tmp_path / "vault/a.md").write_text("nothing\n")
        (tmp_path / "vault/.git").mkdir()
        (tmp_path / "vault/.git/config").write_text("password: hunter2\n")
        assert "No PII" in scan(*full, tmp_path / "memory").stdout


def test_scan_output_holds_no_secret(tmp_path: Path) -> None:
    secret = "Xk9vQ2mLw8"
    note = tmp_path / "a.md"
    note.write_text(f"see postgres://u:{secret}@db.example-corp.io/x and password={secret}\n")
    result = scan("--mode", "session", "--vault-root", tmp_path, "--json", "--files", note)
    findings = json.loads(result.stdout)
    assert {"url_with_credentials", "connection_string_password"} <= {
        f["pattern"] for f in findings
    }
    assert secret not in result.stdout and "see postgres" in findings[0]["context"]


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        (
            "-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEA -----END RSA PRIVATE KEY-----",
            "MIIEow",
        ),
        ('password: "correct horse battery"', "horse"),
        ("pwd = ab12cd34ef", "4ef"),
        ("sk-" + "a1B2" * 6 + "_tailOfTheKey", "tailOf"),
        ("Bearer " + "a1B2" * 6 + "+tail/OfTheKey==", "tail"),
        ("sk-ant-api03-" + "a1B2" * 6 + "_tailOfTheKey", "tailOf"),
        ("sk-proj-" + "a1B2" * 3 + "_-" + "a1B2" * 3, "a1B2"),
        ('{"password": "correcthorse"}', "correct"),
        ("redis://:" + "hunter2x@localhost:6379", "hunter2x"),
        ("https://" + "tokenPart" * 100 + "@git.example.com", "tokenPart"),
    ],
)
def test_scan_output_holds_nothing_after_a_secret(tmp_path: Path, line: str, secret: str) -> None:
    note = tmp_path / "a.md"
    note.write_text(f"mail jo@corp-mail.io, then {line} end\n")
    for flags in (["--json"], []):
        done = scan("--mode", "session", "--vault-root", tmp_path, *flags, "--files", note)
        assert secret not in done.stdout + done.stderr
        assert "jo@corp-mail.io" not in done.stdout
    # The text before the secret is still shown, to find the place.
    assert "then" in done.stdout or "a.md" in done.stdout


@pytest.fixture
def health() -> ModuleType:
    spec = importlib.util.spec_from_file_location("health_check", HEALTH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPO = {"stargazers_count": 5000, "owner": {"type": "Organization"}}


@pytest.mark.parametrize(
    "error",
    [HTTPError("u", 403, "rate", {}, None), HTTPError("u", 500, "x", {}, None), URLError("down")],  # type: ignore[arg-type]
)
def test_health_check_does_not_rate_missing_data(
    health: ModuleType,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
) -> None:
    class Reply:
        headers: dict[str, str] = {}

        def __enter__(self) -> Reply:
            return self

        def __exit__(self, *_: object) -> None: ...

        def read(self) -> bytes:
            return json.dumps(REPO).encode()

    def urlopen(request: object, timeout: int) -> Reply:
        if request.full_url.endswith("/repos/o/r"):  # type: ignore[attr-defined]
            return Reply()
        raise error

    monkeypatch.setattr(health, "urlopen", urlopen)
    monkeypatch.setattr(sys, "argv", ["health_check.py", "--repo", "o/r"])
    with pytest.raises(SystemExit) as stop:
        health.main()
    report = json.loads(capsys.readouterr().out)
    assert stop.value.code == 2
    assert report["overall_rating"] == "INCOMPLETE"
    assert report["failed_lookups"]


def test_health_check_repo_not_found(
    health: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def urlopen(request: object, timeout: int) -> None:
        raise HTTPError("u", 404, "no", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr(health, "urlopen", urlopen)
    monkeypatch.setattr(sys, "argv", ["health_check.py", "--repo", "o/r"])
    with pytest.raises(SystemExit) as stop:
        health.main()
    assert stop.value.code == 1
    assert "error" in json.loads(capsys.readouterr().out)
