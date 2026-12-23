#!/usr/bin/env python3
"""Decide whether a semgrep JSON report passes (OWB-S161).

Fails on any ERROR finding, on a semgrep error or warning (a file that could not
be parsed was not checked), and when no files were scanned.

Usage:
    semgrep --json --output results.json ... src/
    python scripts/sast_gate.py results.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def evaluate(report: Any) -> list[str]:
    """Return the reasons to fail; an empty list means the report passes."""
    if not isinstance(report, dict) or not report.get("paths", {}).get("scanned"):
        return ["semgrep scanned no files"]
    problems = [
        f"semgrep error: {e.get('type', 'unknown')}: {str(e.get('message', ''))[:300]}"
        for e in report.get("errors", [])
        if e.get("level") != "info"
    ]
    problems.extend(
        f"{r['check_id']} in {r['path']}:{r['start']['line']}"
        for r in report.get("results", [])
        if r.get("extra", {}).get("severity") == "ERROR"
    )
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: sast_gate.py <semgrep.json>", file=sys.stderr)
        return 1
    try:
        report = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"FAIL cannot read the semgrep report: {exc}")
        return 1
    problems = evaluate(report)
    for problem in problems:
        print(f"FAIL {problem}")
    if not problems:
        print(
            f"sast: {len(report['paths']['scanned'])} files, "
            f"{len(report.get('results', []))} non-blocking finding(s)"
        )
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
