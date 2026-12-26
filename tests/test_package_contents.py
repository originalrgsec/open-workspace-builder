"""Issue #19: the wheel and sdist contain every bundled content file."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = Path("src/open_workspace_builder")
SHIPPED = ("content", "vendor", "sbom/_data")
# Left behind by tools and tests. The build must not ship them.
DROPPINGS = (
    "content/skills/vault-audit/scripts/__pycache__/x.cpython-312.pyc",
    "content/skills/vault-audit/scripts/y.pyc",
    "content/skills/.DS_Store",
    "content/skills/.pytest_cache/CACHEDIR.TAG",
    "vendor/ecc/.ruff_cache/0/z",
)
# A file type nobody has bundled yet.
NEW_TYPE = "content/skills/vault-audit/assets/new.type"


def is_dropping(path: Path) -> bool:
    return (
        path.name == ".DS_Store"
        or path.suffix == ".pyc"
        or any(p == "__pycache__" or (p[0] == "." and p.endswith("_cache")) for p in path.parts)
    )


def source_files(package: Path) -> set[str]:
    return {
        str(rel)
        for top in SHIPPED
        for path in (package / top).rglob("*")
        if path.is_file() and not is_dropping(rel := path.relative_to(package))
    }


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build a copy of the source tree, so nothing is written to the real one."""
    tree = tmp_path_factory.mktemp("tree")
    for name in ("pyproject.toml", "uv.lock", "MANIFEST.in", "LICENSE", "README.md"):
        shutil.copy2(ROOT / name, tree / name)
    shutil.copytree(
        ROOT / "src", tree / "src", ignore=shutil.ignore_patterns("*.egg-info", "__pycache__")
    )
    for name in (*DROPPINGS, NEW_TYPE):
        planted = tree / PACKAGE / name
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("x")
    # uv takes the pinned setuptools and the quarantine date from pyproject.toml.
    result = subprocess.run(
        ["uv", "build", "--python", sys.executable, "--out-dir", "dist"],
        cwd=tree,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    return tree


def shipped(names: list[str], prefix: str) -> set[str]:
    """Names below the shipped folders, relative to the package."""
    inside = [n.removeprefix(prefix) for n in names if n.startswith(prefix) and n[-1] != "/"]
    return {n for n in inside if n.startswith(tuple(f"{top}/" for top in SHIPPED))}


def test_wheel_matches_source(built: Path) -> None:
    (wheel,) = (built / "dist").glob("*.whl")
    with zipfile.ZipFile(wheel) as archive:
        names = shipped(archive.namelist(), "open_workspace_builder/")
    assert names == source_files(built / PACKAGE)


def test_sdist_matches_source(built: Path) -> None:
    (sdist,) = (built / "dist").glob("*.tar.gz")
    with tarfile.open(sdist) as archive:
        files = [m.name.split("/", 1)[1] for m in archive.getmembers() if m.isfile()]
    assert shipped(files, f"{PACKAGE}/") == source_files(built / PACKAGE)


def test_source_has_the_files_that_went_missing() -> None:
    """The comparison above would pass on an empty tree."""
    assert {
        "content/skills/vault-audit/scripts/audit.sh",
        "content/skills/oss-health-check/scripts/health_check.py",
        "content/skills/vault-pii-audit/scripts/scan.py",
        "vendor/ecc/LICENSE",
        "vendor/ecc/.upstream-meta.json",
        "sbom/_data/fixture/.claude/skills/hello/SKILL.md",
    } <= source_files(ROOT / PACKAGE)


@pytest.fixture(scope="module")
def installed(built: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    target = tmp_path_factory.mktemp("installed")
    (wheel,) = (built / "dist").glob("*.whl")
    subprocess.run(
        ["uv", "pip", "install", "--quiet", "--no-deps", "--offline", "--python", sys.executable]
        + ["--target", str(target), str(wheel)],
        check=True,
        timeout=120,
    )
    return target


def run(*command: object, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(c) for c in command],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, **env},
    )


def test_scripts_run_from_the_installed_wheel(installed: Path, tmp_path: Path) -> None:
    """Build a workspace with the installed package, then run its scripts there."""
    workspace = tmp_path / "ws"
    code = (
        "import sys, open_workspace_builder as p; from open_workspace_builder.cli import owb;"
        "assert p.__file__.startswith(sys.argv.pop(1)), p.__file__; owb()"
    )
    build = run(
        *(sys.executable, "-c", code, installed, "init", "--no-wizard", "-t", workspace),
        PYTHONPATH=str(installed),
        HOME=str(tmp_path),
    )
    assert build.returncode == 0, build.stdout + build.stderr
    assert not (workspace / "uv.toml").exists()

    vault = workspace / "Obsidian"
    audit = run("bash", workspace / ".skills/skills/vault-audit/scripts/audit.sh", vault)
    assert audit.returncode == 0, audit.stdout + audit.stderr

    skills = installed / "open_workspace_builder" / "content" / "skills"
    note = tmp_path / "note.md"
    note.write_text("password: hunter2\n")
    scan = run(
        *(sys.executable, skills / "vault-pii-audit/scripts/scan.py", "--mode", "session"),
        *("--vault-root", vault, "--json", "--files", note),
    )
    assert scan.returncode == 0, scan.stderr
    assert [f["pattern"] for f in json.loads(scan.stdout)] == ["connection_string_password"]

    health = run(
        sys.executable,
        workspace / ".skills/skills/oss-health-check/scripts/health_check.py",
        *("--repo", "not-a-repo"),
    )
    assert health.returncode == 1
    assert "Invalid repo format" in health.stdout
