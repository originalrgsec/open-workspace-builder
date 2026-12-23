"""OWB-S161: CI installs tools from the lock, never by name."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
INSTALLER = re.compile(
    r"\b(?:pip3?[\"']?\s+install|uvx|uv\s+pip\s+(?:install|sync)|uv\s+add|uv\s+tool\s+(?:run|install)|"
    r"pipx\s+(?:run|install)|uv\s+run\b[^\n]*\s--with|npx|npm\s+(?:install|i|exec|ci(?![^\n]*\s--ignore-scripts))|"
    r"(?:go|cargo|gem|brew)\s+install|(?:curl|wget)\b[^\n|]*\|\s*(?:ba|z)?sh)\b"
)
# Smoke tests install the wheel exactly as a user would.
SMOKE_INSTALL = re.compile(
    r"(?:\"\$RUNNER_TEMP/smoke/bin/pip\"|pip) install "
    r"\"(?:\$\{WHEEL\}|\$\(ls dist/\*\.whl\))\[sbom\]\""
)


def unlocked_installs(text: str) -> list[str]:
    joined = re.sub(r"\\\n\s*", " ", text)
    return [
        line.strip()
        for line in joined.splitlines()
        if not line.lstrip().startswith("#")
        and INSTALLER.search(line)
        and not SMOKE_INSTALL.fullmatch(line.strip())
    ]


def unlocked_uv(text: str) -> list[str]:
    """`uv sync` without --locked, or `uv run` that could sync without it."""
    return [
        line.strip()
        for line in text.splitlines()
        if not line.lstrip().startswith("#")
        and re.search(r"\buv (?:sync|run)\b", line)
        and not re.search(r"\buv (?:sync --locked|run --locked|run --no-sync)\b", line)
    ]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_workflow_uses_only_locked_tools(path: Path) -> None:
    text = path.read_text()
    assert unlocked_installs(text) == []
    assert unlocked_uv(text) == []
    assert text.count("astral-sh/setup-uv@") == text.count('version: "0.13.6"')


def installer_calls(source: str) -> list[list[str]]:
    """Every list literal containing "install", as its literal and name parts."""
    return [
        [ast.unparse(e) for e in node.elts]
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.List)
        and any(isinstance(e, ast.Constant) and e.value == "install" for e in node.elts)
    ]


def test_release_scripts_install_only_the_wheel() -> None:
    calls = [c for p in (ROOT / "scripts").glob("*.py") for c in installer_calls(p.read_text())]
    assert calls == [["str(pip)", "'install'", "'--quiet'", "str(wheel_path)"]]


@pytest.mark.parametrize(
    "line",
    [
        "run: pip install build",
        'run: pip install "cyclonedx-python-lib>=9.0,<11"',
        "run: uvx guarddog pypi verify requirements.txt",
        "run: uv tool run ruff",
        "run: uv run --with mkdocs mkdocs build",
        "run: pip \\\n  install semgrep",
        "run: uv add ruff",
        "run: npm ci",
        "run: npm install --ignore-scripts pnpm@12.29.0",
        "run: curl -LsSf https://example.com/i.sh | sh",
        'pip install "${WHEEL}[sbom]" extra',
    ],
)
def test_planted_unlocked_install_is_caught(line: str) -> None:
    assert unlocked_installs(line)


def test_option_table_tools_are_not_built_from_source() -> None:
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "uv sync --locked --no-build --project tests/hooks/option_tools" in text
