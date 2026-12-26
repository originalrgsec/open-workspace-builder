"""Secrets scanning via external tools (OWB-S086).

Shells out to ``gitleaks`` or ``ggshield`` — never imports them as libraries.
Both tools are optional external binaries; this module degrades gracefully
when they are not installed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from open_workspace_builder.security.tool_errors import failure_reason, one_line


@dataclass(frozen=True)
class SecretFinding:
    """A single secrets finding from a scanner."""

    file: str
    line: int
    rule_id: str
    description: str
    match: str  # redacted snippet


class IncompleteSecretsScan(RuntimeError):
    """The scanner finished but did not read every file. ``findings`` holds what it found."""

    def __init__(self, message: str, findings: list[SecretFinding]) -> None:
        super().__init__(message)
        self.findings = findings


class SecretsBackend(Protocol):
    """Protocol that all secrets scanner backends must satisfy."""

    def scan_path(
        self, path: Path, *, json_output: bool = False
    ) -> tuple[list[SecretFinding], int]: ...

    def is_available(self) -> bool: ...

    def version(self) -> str | None: ...


class GitleaksBackend:
    """Default secrets scanner — shells out to gitleaks."""

    EXPECTED_BINARY = "gitleaks"
    # Older versions write the report, with the secrets, to a file named "-".
    MINIMUM_VERSION = (8, 21, 3)

    def is_available(self) -> bool:
        """Return True if the gitleaks binary is on PATH."""
        return shutil.which(self.EXPECTED_BINARY) is not None

    def version(self) -> str | None:
        """Return gitleaks version string, or None if unavailable."""
        if not self.is_available():
            return None
        result = subprocess.run(
            [self.EXPECTED_BINARY, "version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.stdout.strip() if result.returncode == 0 else None

    def scan_path(
        self, path: Path, *, json_output: bool = False
    ) -> tuple[list[SecretFinding], int]:
        """Run gitleaks detect on the given path.

        Returns (findings, exit_code) where exit_code 0 means clean
        and 1 means leaks were found. Raises RuntimeError if gitleaks failed or is
        too old, and IncompleteSecretsScan if it skipped a file.
        """
        try:
            version = self.version() or ""
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("gitleaks version timed out") from exc
        number = re.match(r"v?(\d+)\.(\d+)\.(\d+)", version)
        if number and tuple(map(int, number.groups())) < self.MINIMUM_VERSION:
            minimum = ".".join(map(str, self.MINIMUM_VERSION))
            raise RuntimeError(f"gitleaks {number.group()} is too old; use {minimum} or later")
        cmd = [
            self.EXPECTED_BINARY,
            "detect",
            "--source",
            str(path),
            "--no-git",
            "--report-format",
            "json",
            "--report-path",
            "-",
        ]
        return _run_scanner(cmd, _parse_gitleaks_json, list)


class GgshieldBackend:
    """Opt-in alternative — requires ggshield binary and GITGUARDIAN_API_KEY."""

    EXPECTED_BINARY = "ggshield"

    def is_available(self) -> bool:
        """Return True if ggshield binary exists and API key is set."""
        has_binary = shutil.which(self.EXPECTED_BINARY) is not None
        has_key = bool(os.environ.get("GITGUARDIAN_API_KEY"))
        return has_binary and has_key

    def version(self) -> str | None:
        """Return ggshield version string, or None if unavailable."""
        if not self.is_available():
            return None
        result = subprocess.run(
            [self.EXPECTED_BINARY, "version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.stdout.strip() if result.returncode == 0 else None

    def scan_path(
        self, path: Path, *, json_output: bool = False
    ) -> tuple[list[SecretFinding], int]:
        """Run ggshield secret scan on the given path.

        Returns (findings, exit_code) where exit_code 0 means clean
        and 1 means policy breaks were found. Raises RuntimeError if ggshield failed.
        """
        cmd = [
            self.EXPECTED_BINARY,
            "secret",
            "scan",
            "path",
            str(path),
            "--json",
        ]
        return _run_scanner(cmd, _parse_ggshield_json, dict)


def get_secrets_backend(scanner: str = "gitleaks") -> SecretsBackend:
    """Factory for secrets backends.

    Parameters
    ----------
    scanner:
        Backend name: ``"gitleaks"`` or ``"ggshield"``.

    Raises
    ------
    ValueError
        If the scanner name is not recognized.
    """
    backends: dict[str, type[SecretsBackend]] = {
        "gitleaks": GitleaksBackend,
        "ggshield": GgshieldBackend,
    }
    cls = backends.get(scanner)
    if cls is None:
        raise ValueError(
            f"Unknown secrets scanner: {scanner!r}. Supported: {', '.join(sorted(backends))}"
        )
    return cls()


# ── Private parsers ─────────────────────────────────────────────────────


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# How gitleaks says that it left something out. "WRN leaks found" is not a gap.
_GAP = re.compile(r"\bERR\b|\bWRN (?:skipping|issue reading)\b")


def _run_scanner(
    cmd: list[str], parse: Callable[[str], list[SecretFinding]], report_type: type
) -> tuple[list[SecretFinding], int]:
    """Run a scanner. Raise RuntimeError unless its report fits its exit code.

    Both tools exit 0 when clean and 1 when they found something, and gitleaks
    also exits 1 when it could not run.
    """
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{cmd[0]} timed out after 300s") from exc

    findings = parse(result.stdout)
    try:
        has_report = isinstance(json.loads(result.stdout), report_type)
    except json.JSONDecodeError:
        has_report = False
    clean = result.returncode == 0 and has_report
    if not clean and not (result.returncode == 1 and findings):
        reason = failure_reason(result.returncode, result.stderr)
        raise RuntimeError(f"{cmd[0]} gave no usable report ({reason})")
    if cmd[0] == GitleaksBackend.EXPECTED_BINARY:
        gaps = [x for x in _ANSI.sub("", str(result.stderr or "")).splitlines() if _GAP.search(x)]
        if gaps:
            more = f" (and {len(gaps) - 1} more)" if len(gaps) > 1 else ""
            message = f"gitleaks did not read everything: {one_line(gaps[0])}{more}"
            raise IncompleteSecretsScan(message, findings)
    return findings, result.returncode


def _parse_gitleaks_json(raw: str) -> list[SecretFinding]:
    """Parse gitleaks JSON report into SecretFinding list."""
    if not raw or not raw.strip():
        return []
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(entries, list):
        return []
    return [
        SecretFinding(
            file=entry.get("File", ""),
            line=entry.get("StartLine", 0),
            rule_id=entry.get("RuleID", ""),
            description=entry.get("Description", ""),
            match=entry.get("Match", ""),
        )
        for entry in entries
    ]


def _parse_ggshield_json(raw: str) -> list[SecretFinding]:
    """Parse ggshield JSON report into SecretFinding list."""
    if not raw or not raw.strip():
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    findings: list[SecretFinding] = []
    for scan in data.get("scans", []):
        file_id = scan.get("id", "")
        for policy_break in scan.get("policy_breaks", []):
            break_type = policy_break.get("break_type", "")
            for match_entry in policy_break.get("matches", []):
                findings.append(
                    SecretFinding(
                        file=file_id,
                        line=match_entry.get("line_start", 0),
                        rule_id=break_type,
                        description=f"{break_type}: {match_entry.get('type', '')}",
                        match=match_entry.get("match", ""),
                    )
                )
    return findings
