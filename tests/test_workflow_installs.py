"""OWB-S161: CI installs tools from the lock, never by name."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
INSTALLER = re.compile(
    r"\b(?:pip3?[\"']?\s+install|uvx|uv\s+pip\s+install|uv\s+tool\s+(?:run|install)|"
    r"pipx\s+(?:run|install)|uv\s+run\b[^\n]*\s--with|npx|npm\s+(?:install|i|exec))\b"
)
# Smoke tests install the wheel exactly as a user would.
SMOKE_INSTALL = re.compile(r"install \"(?:\$\{WHEEL\}|\$\(ls dist/\*\.whl\))\[sbom\]\"")


def unlocked_installs(text: str) -> list[str]:
    joined = re.sub(r"\\\n\s*", " ", text)
    return [
        line.strip()
        for line in joined.splitlines()
        if not line.lstrip().startswith("#")
        and INSTALLER.search(line)
        and not SMOKE_INSTALL.search(line)
    ]


def unlocked_uv(text: str) -> list[str]:
    """`uv sync` without --locked, or `uv run` that could sync without it."""
    return [
        line.strip()
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
        and re.search(r"\buv sync\b", line)
        and "--locked" not in line
    ]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_uses_only_locked_tools(path: Path) -> None:
    text = path.read_text()
    assert unlocked_installs(text) == []
    assert unlocked_uv(text) == []
    assert text.count("astral-sh/setup-uv@") == text.count('version: "0.13.6"')


def test_release_scripts_install_only_the_wheel() -> None:
    for script in (ROOT / "scripts").glob("*.py"):
        lines = [ln for ln in script.read_text().splitlines() if '"install"' in ln]
        assert all("wheel_path" in ln for ln in lines), script.name


@pytest.mark.parametrize(
    "line",
    [
        "run: pip install build",
        'run: pip install "cyclonedx-python-lib>=9.0,<11"',
        "run: uvx guarddog pypi verify requirements.txt",
        "run: uv tool run ruff",
        "run: uv run --with mkdocs mkdocs build",
        "run: pip \\\n  install semgrep",
    ],
)
def test_planted_unlocked_install_is_caught(line: str) -> None:
    assert unlocked_installs(line)
