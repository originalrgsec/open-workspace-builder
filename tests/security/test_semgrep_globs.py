"""OWB-SEC-007 AC-2: the locked semgrep still works with the locked bracex."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path

import pytest

# The launcher finds its helper through PATH, so the locked environment must come
# first or another installed semgrep answers instead.
BIN = Path(sys.executable).parent

RULE = """rules:
  - id: planted
    languages: [python]
    severity: ERROR
    message: planted
    pattern: eval(...)
"""


@pytest.mark.skipif(not (BIN / "semgrep").exists(), reason="sast extra not installed")
def test_finding_and_globs(tmp_path: Path) -> None:
    (tmp_path / "rule.yaml").write_text(RULE)
    for name in ("src/a.py", "src/deep/b.py", "skip/c.py", "src/d_gen.py"):
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("eval(input())\n")
    result = subprocess.run(
        [
            str(BIN / "semgrep"),
            "scan",
            "--config",
            "rule.yaml",
            "--metrics=off",
            "--disable-version-check",
            "--json",
            "--no-git-ignore",
            "--include",
            "src/**/*.py",
            "--exclude",
            "*_gen.py",
            ".",
        ],  # fmt: skip
        cwd=tmp_path,
        env={
            **os.environ,
            "PATH": f"{BIN}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(tmp_path / "home"),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.stdout, result.stderr
    report = json.loads(result.stdout)
    assert report["version"] == version("semgrep")
    assert {r["path"] for r in report["results"]} == {"src/a.py", "src/deep/b.py"}, result.stderr
