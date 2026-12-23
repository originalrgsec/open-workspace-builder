"""OWB-S161: the CI security gates must be able to fail."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from open_workspace_builder.security.suppression_monitor import SuppressionStatus, needs_action
from open_workspace_builder.security.suppressions_schema import Suppression, load_suppressions
from tests.conftest import load_script

dep_gate = load_script("dep_scan_gate")
sast_gate = load_script("sast_gate")

FIXTURES = Path(__file__).parent / "fixtures" / "dep_scan"
TODAY = date(2026, 12, 23)


def _audit(name: str) -> dict[str, Any]:
    return json.loads((FIXTURES / name).read_text())


def _entry(**kw: Any) -> Suppression:
    base = {
        "cve": "CVE-1",
        "package": "pkg",
        "suppressed_date": "2026-12-01",
        "reason": "r",
        "expires": "2027-01-01",
    }
    return Suppression(**{**base, **kw})


def _one_vuln(**kw: Any) -> dict[str, Any]:
    vuln = {"id": "GHSA-x", "aliases": ["CVE-1"], "fix_versions": ["2.0"], **kw}
    return {"dependencies": [{"name": "pkg", "version": "1.0", "vulns": [vuln]}]}


class TestDepScanGate:
    def test_v1_18_5_lock_fails_on_every_fixable_advisory(self) -> None:
        problems = dep_gate.evaluate(_audit("v1.18.5.json"), [], TODAY)
        assert len(problems) == 35

    def test_patched_lock_passes_with_bundled_suppressions(self) -> None:
        assert dep_gate.evaluate(_audit("patched.json"), load_suppressions(), TODAY) == []

    def test_patched_lock_fails_without_suppressions(self) -> None:
        problems = dep_gate.evaluate(_audit("patched.json"), [], TODAY)
        assert len(problems) == 2 and all("wcmatch" in p for p in problems)

    def test_suppression_matches_by_alias_and_package(self) -> None:
        assert dep_gate.evaluate(_one_vuln(), [_entry()], TODAY) == []
        assert dep_gate.evaluate(_one_vuln(), [_entry(package="other")], TODAY)

    @pytest.mark.parametrize(
        ("expires", "message"),
        [
            ("2026-12-22", "expired"),
            ("2999-01-01", "more than 180"),
            (None, "no valid expiry"),
            ("soon", "no valid expiry"),
        ],
    )
    def test_bad_expiry_fails(self, expires: str | None, message: str) -> None:
        problems = dep_gate.evaluate(_one_vuln(), [_entry(expires=expires)], TODAY)
        assert any(message in p for p in problems)
        assert any("GHSA-x" in p for p in problems)

    def test_unmatched_suppression_fails(self) -> None:
        problems = dep_gate.evaluate(_one_vuln(), [_entry(), _entry(cve="CVE-9")], TODAY)
        assert problems == ["suppression CVE-9 (pkg) matches nothing; remove it"]

    @pytest.mark.parametrize(
        "audit",
        [{}, [], {"dependencies": []}, {"dependencies": [{"name": "x", "skip_reason": ""}]}],
    )
    def test_empty_audit_fails(self, audit: Any) -> None:
        assert dep_gate.evaluate(audit, [], TODAY) == ["pip-audit examined no packages"]

    def test_main_exit_codes(self, tmp_path: Path) -> None:
        assert dep_gate.main(["x", str(tmp_path / "missing.json")]) == 1
        assert dep_gate.main(["x", str(FIXTURES / "v1.18.5.json")]) == 1


class TestSastGate:
    OK = {"paths": {"scanned": ["a.py"]}, "results": [], "errors": []}

    def _finding(self, severity: str) -> dict[str, Any]:
        return {
            "check_id": "r",
            "path": "a.py",
            "start": {"line": 3},
            "extra": {"severity": severity},
        }

    def test_clean_passes(self) -> None:
        assert sast_gate.evaluate({**self.OK, "results": [self._finding("WARNING")]}) == []

    def test_error_finding_fails(self) -> None:
        assert sast_gate.evaluate({**self.OK, "results": [self._finding("ERROR")]}) == [
            "r in a.py:3"
        ]

    def test_semgrep_error_fails(self) -> None:
        errors = [{"level": "error", "type": "X", "message": "boom"}]
        assert sast_gate.evaluate({**self.OK, "errors": errors})

    def test_unparsed_file_fails(self) -> None:
        errors = [{"level": "warn", "type": "Syntax error", "message": "a.py"}]
        assert sast_gate.evaluate({**self.OK, "errors": errors})

    @pytest.mark.parametrize("report", [{}, [], {"paths": {"scanned": []}, "results": []}])
    def test_nothing_scanned_fails(self, report: Any) -> None:
        assert sast_gate.evaluate(report) == ["semgrep scanned no files"]

    def test_main_missing_report_fails(self, tmp_path: Path) -> None:
        assert sast_gate.main(["x", str(tmp_path / "none.json")]) == 1


class TestBlockedSuppressions:
    def _status(self, **kw: Any) -> SuppressionStatus:
        return SuppressionStatus(
            suppression=_entry(**kw),
            fix_available=True,
            fixed_version="2.0",
            current_version="1.0",
            days_suppressed=1,
        )

    def test_quiet_until_expiry_only_when_blocked(self) -> None:
        assert needs_action(self._status(), TODAY)
        assert not needs_action(self._status(blocked_by="x"), TODAY)
        assert needs_action(self._status(blocked_by="x", expires="2026-12-22"), TODAY)
        assert needs_action(self._status(blocked_by="x", expires=None), TODAY)
