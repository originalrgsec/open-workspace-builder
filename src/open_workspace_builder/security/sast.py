"""SAST scanning via Semgrep CLI (OWB-S056).

Shells out to the ``semgrep`` CLI — never imports it as a library.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path

from open_workspace_builder.security.tool_errors import failure_reason, one_line


@dataclass(frozen=True)
class SastFinding:
    """A single SAST finding from Semgrep."""

    rule_id: str
    severity: str  # ERROR, WARNING, INFO
    message: str
    file: str
    line: int
    code: str


@dataclass(frozen=True)
class SastReport:
    """Aggregated Semgrep results.

    ``errors`` lists files that Semgrep could not fully read. ``failed`` says why
    the run as a whole is not complete, for example a failed rule download.
    ``rules_run`` has always held the number of scanned files; use ``files_scanned``.
    """

    findings: tuple[SastFinding, ...]
    errors: tuple[str, ...]
    rules_run: int
    failed: str | None = None

    @property
    def files_scanned(self) -> int:
        """Number of files that Semgrep scanned."""
        return self.rules_run


def run_semgrep(
    target: Path,
    config: str = "auto",
    sarif: bool = False,
    timeout: int = 300,
) -> SastReport | str:
    """Run Semgrep against *target* path.

    Parameters
    ----------
    target:
        File or directory to scan.
    config:
        Semgrep config string.  ``"auto"`` for recommended rules,
        ``"p/python"`` for Python-specific, ``"p/owasp-top-ten"``, or a
        local file path.
    sarif:
        When *True*, return raw SARIF JSON string instead of
        :class:`SastReport`.
    timeout:
        Maximum seconds for the semgrep process.

    Returns
    -------
    SastReport | str
        Parsed report, or raw SARIF string when *sarif* is True.

    Raises
    ------
    ImportError
        If the ``semgrep`` CLI is not installed.
    RuntimeError
        If the semgrep process times out or gives no usable report. Semgrep's exit
        code is not enough to tell: a crash can exit 1, like a run with findings.
    """
    fmt_flag = "--sarif" if sarif else "--json"

    # Semgrep's "auto" config requires metrics=on (phones home).
    # Expand to concrete registry rulesets so scans work offline and
    # without a Semgrep account.
    if config == "auto":
        config_args = ["--config", "p/python", "--config", "p/owasp-top-ten"]
    else:
        config_args = ["--config", config]

    cmd = [
        "semgrep",
        *config_args,
        "--metrics=off",
        fmt_flag,
        str(target),
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError:
        raise ImportError(
            "semgrep is not installed. Install it with: pip install semgrep"
        ) from None
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"semgrep timed out after {timeout}s") from exc

    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError:
        raw = None
    reason = failure_reason(result.returncode, result.stderr)
    if not isinstance(raw, dict) or not isinstance(raw.get("runs" if sarif else "results"), list):
        raise RuntimeError(f"semgrep gave no report ({reason})")

    if sarif:
        if result.returncode not in (0, 1) or not _sarif_successful(raw):
            raise RuntimeError(f"semgrep did not complete ({reason})")
        return result.stdout

    report = _parse_semgrep_json(raw)
    completed = result.returncode == 0 or (result.returncode == 1 and report.findings)
    if report.failed is None and not completed:
        detail = one_line("; ".join(report.errors)) or reason
        return replace(report, failed=f"semgrep did not complete: {detail}")
    return report


def _sarif_successful(raw: dict) -> bool:
    """Return False if any SARIF run says that it did not succeed."""
    return all(
        invocation.get("executionSuccessful", True)
        for run in raw.get("runs", [])
        for invocation in run.get("invocations", [])
    )


def _parse_semgrep_json(raw: dict) -> SastReport:
    """Parse ``semgrep --json`` output into :class:`SastReport`."""
    findings: list[SastFinding] = []
    for r in raw.get("results", []):
        extra = r.get("extra", {})
        severity = extra.get("severity", "INFO").upper()
        lines = extra.get("lines", "").strip()
        findings.append(
            SastFinding(
                rule_id=r.get("check_id", "unknown"),
                severity=severity,
                message=extra.get("message", ""),
                file=r.get("path", ""),
                line=r.get("start", {}).get("line", 0),
                code=lines,
            )
        )

    errors: list[str] = []
    fatal: list[str] = []
    for e in raw.get("errors", []):
        msg = e.get("message", "") or e.get("long_msg", "") or str(e)
        errors.append(msg)
        # An error that names no file concerns the whole run.
        if e.get("level") == "error" and not e.get("path"):
            fatal.append(msg)

    rules_run = len(raw.get("paths", {}).get("scanned", []))

    return SastReport(
        findings=tuple(findings),
        errors=tuple(errors),
        rules_run=rules_run,
        failed=f"semgrep did not complete: {one_line('; '.join(fatal))}" if fatal else None,
    )
