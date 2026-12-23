"""Every release has a changelog section, a page and a menu entry (OWB-S160)."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIRST = (1, 18, 0)
FINAL = r"(\d+\.\d+\.\d+)"


def _since_first(versions: list[str]) -> set[str]:
    return {v for v in versions if tuple(map(int, v.split("."))) >= FIRST}


def _tags() -> set[str]:
    out = subprocess.run(
        ["git", "tag", "--list", "v*"], cwd=ROOT, capture_output=True, text=True, check=False
    ).stdout
    return _since_first(re.findall(rf"^v{FINAL}$", out, re.MULTILINE))


def missing(released: set[str], changelog: str, menu: str, pages: set[str]) -> list[str]:
    """Name what each released version lacks."""
    sections = set(re.findall(rf"^## \[{FINAL}\] - \d{{4}}-\d\d-\d\d$", changelog, re.MULTILINE))
    entries = set(re.findall(rf"^ +- v{FINAL}: releases/v\1\.md$", menu, re.MULTILINE))
    return sorted(
        f"v{version}: no {what}"
        for version in released
        for what, have in (
            ("changelog section", sections),
            ("page", pages),
            ("menu entry", entries),
        )
        if version not in have
    )


@pytest.fixture()
def inputs() -> tuple[set[str], str, str, set[str]]:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    pages = {p.stem[1:] for p in (ROOT / "docs" / "releases").glob("v*.md")}
    # The version being released has no tag yet, so its own number counts too.
    current = re.findall(rf'^version = "{FINAL}"$', project, re.MULTILINE)
    sections = re.findall(rf"^## \[{FINAL}\]", changelog, re.MULTILINE)
    released = _tags() | _since_first(current + sections)
    return released, changelog, (ROOT / "mkdocs.yml").read_text(encoding="utf-8"), pages


def test_tags_are_visible_in_ci() -> None:
    """A shallow checkout has no tags, and the check below would see too little."""
    if not os.environ.get("CI"):
        pytest.skip("only CI must have the tags")
    assert "1.18.5" in _tags()


def test_every_release_is_documented(inputs) -> None:
    assert {"1.18.0", "1.18.3", "1.18.5"} <= inputs[0]
    assert missing(*inputs) == []


def test_removing_any_one_of_them_is_caught(inputs) -> None:
    released, changelog, menu, pages = inputs
    assert missing(released, changelog.replace("## [1.18.3]", "## 1.18.3"), menu, pages) == [
        "v1.18.3: no changelog section"
    ]
    assert missing(released, changelog, menu.replace("- v1.18.3:", "- x:"), pages) == [
        "v1.18.3: no menu entry"
    ]
    assert missing(released, changelog, menu, pages - {"1.18.3"}) == ["v1.18.3: no page"]
