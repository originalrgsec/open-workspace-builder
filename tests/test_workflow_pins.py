"""OWB-S165: every workflow job is bounded and every action is pinned."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
USES = re.compile(r"^\s*(?:- )?uses:\s*(\S+)(.*)$", re.MULTILINE)
PINNED = re.compile(r"([\w./-]+)@([0-9a-f]{40})")
COMMENT = re.compile(r"  # v\d+\.\d+\.\d+ as of \d{4}-\d{2}-\d{2}")


def jobs(path: Path) -> dict[str, dict]:
    return yaml.safe_load(path.read_text())["jobs"]


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_job_has_a_timeout(path: Path) -> None:
    assert [n for n, job in jobs(path).items() if not job.get("timeout-minutes")] == []


def test_actions_are_pinned_with_one_version_each() -> None:
    pins: dict[str, set[str]] = {}
    for path in WORKFLOWS:
        for target, comment in USES.findall(path.read_text()):
            match = PINNED.fullmatch(target)
            assert match, f"{path.name}: {target} is not pinned to a full SHA"
            assert COMMENT.fullmatch(comment), f"{path.name}: {target} has no exact version"
            pins.setdefault(match[1], set()).add(match[2] + comment)
    assert pins
    assert {name: found for name, found in pins.items() if len(found) > 1} == {}


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_uv_cache_is_off(path: Path) -> None:
    """setup-uv shares a cache between runs unless told not to."""
    steps = [s for job in jobs(path).values() for s in job["steps"]]
    uv = [s for s in steps if s.get("uses", "").startswith("astral-sh/setup-uv@")]
    assert all(s["with"].get("enable-cache") is False for s in uv)


def test_dry_run_uses_the_artifact_actions_of_the_release() -> None:
    def used(path: str, *names: str) -> set[str]:
        found = jobs(ROOT / ".github/workflows" / path)
        return {
            step["uses"]
            for name, body in found.items()
            if not names or name in names
            for step in body["steps"]
            if re.match(r"actions/(?:up|down)load-artifact@", step.get("uses", ""))
        }

    release = used("release.yml")
    assert len(release) == 2
    assert used("ci.yml", "release-dry-run", "artifact-round-trip") == release
