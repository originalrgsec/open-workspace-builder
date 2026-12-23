#!/usr/bin/env python3
"""Decide whether a pip-audit result passes (OWB-S161).

Fails on every advisory that is not listed in the suppression registry,
including those with a fix available. A fix is a reason to upgrade, not a
reason to ignore the advisory.

Also fails when the check itself is not trustworthy: no packages examined, a
suppression without an expiry date, an expired one, or one that matches
nothing.

Usage:
    pip-audit --format=json --skip-editable --output audit.json
    python scripts/dep_scan_gate.py audit.json [--suppressions FILE]

Exit codes:
    0: every advisory is covered by a current suppression
    1: otherwise
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from open_workspace_builder.security.suppressions_schema import Suppression, load_suppressions

MAX_SUPPRESSION = timedelta(days=180)


def evaluate(audit: Any, suppressions: list[Suppression], today: date) -> list[str]:
    """Return the reasons to fail; an empty list means the audit passes."""
    dependencies = audit.get("dependencies") if isinstance(audit, dict) else None
    examined = [d for d in dependencies or [] if "vulns" in d]
    if not examined:
        return ["pip-audit examined no packages"]

    problems: list[str] = []
    active: list[Suppression] = []
    for entry in suppressions:
        label = f"suppression {entry.cve} ({entry.package})"
        try:
            expires = date.fromisoformat(entry.expires or "")
        except ValueError:
            problems.append(f"{label} has no valid expiry date")
            continue
        if expires < today:
            problems.append(f"{label} expired on {expires}")
            continue
        if expires - today > MAX_SUPPRESSION:
            problems.append(f"{label} expires more than {MAX_SUPPRESSION.days} days from now")
            continue
        active.append(entry)

    used: set[int] = set()
    for dep in examined:
        for vuln in dep["vulns"]:
            ids = {vuln["id"], *vuln.get("aliases", [])}
            matches = [i for i, s in enumerate(active) if s.package == dep["name"] and s.cve in ids]
            if matches:
                used.update(matches)
                continue
            fixes = ", ".join(vuln.get("fix_versions") or []) or "none published"
            problems.append(f"{dep['name']} {dep.get('version', '?')}: {vuln['id']} (fix: {fixes})")

    problems.extend(
        f"suppression {s.cve} ({s.package}) matches nothing; remove it"
        for i, s in enumerate(active)
        if i not in used
    )
    return problems


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Gate on a pip-audit JSON report.")
    parser.add_argument("audit", type=Path, help="pip-audit --format=json output")
    parser.add_argument("--suppressions", type=Path, default=None)
    args = parser.parse_args(argv[1:])

    try:
        audit = json.loads(args.audit.read_text(encoding="utf-8"))
        suppressions = load_suppressions(args.suppressions)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read the audit inputs: {exc}", file=sys.stderr)
        return 1

    problems = evaluate(audit, suppressions, date.today())
    for problem in problems:
        print(f"FAIL {problem}")
    print(f"dep-scan: {len(audit.get('dependencies', []))} packages, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
