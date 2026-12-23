"""S010 — Layer 2: Pattern-based content scanning."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from open_workspace_builder.security.enumerate import MAX_FILE_BYTES, MAX_LINE_CHARS
from open_workspace_builder.security.scanner import ScanFlag

if TYPE_CHECKING:
    from open_workspace_builder.registry.registry import Registry

_DEFAULT_PATTERNS_PATH = Path(__file__).parent / "data" / "patterns.yaml"

# OWB-SEC-006: ReDoS defenses. Both caps are ceilings, not targets:
# normal skill / agent / command content is well under both limits.
# Files or lines over the cap emit a `scan_limit` warning flag rather
# than feeding attacker-controlled content into potentially pathological
# regex patterns. The caps are sized to accept every file currently in
# content/skills/ and vendor/ecc/ with a comfortable margin.
# Some patterns cost far more on a line built to provoke them. This stops the
# file, between lines, once it has used its share.
MAX_SECONDS_PER_FILE: float = 10.0


@dataclass(frozen=True)
class PatternRule:
    """A single pattern rule loaded from YAML."""

    id: str
    category: str
    pattern: str  # regex
    severity: str
    description: str
    false_positive_hint: str


def _load_patterns_from_registry(
    registry: Registry,
    active_patterns: tuple[str, ...] = ("owb-default",),
) -> list[PatternRule]:
    """Load pattern rules from registry items matching active_patterns config."""
    items = registry.get_active_items("pattern", active_patterns)
    rules: list[PatternRule] = []
    for item in items:
        # Category name derived from item id (e.g. "owb-self-modification" -> "self_modification").
        # Normalize hyphens to underscores so registry path matches monolithic YAML category names.
        cat_name = (
            item.id.removeprefix("owb-").replace("-", "_")
            if item.id.startswith("owb-")
            else item.id.replace("-", "_")
        )
        for p in item.payload.get("patterns", []):
            rules.append(
                PatternRule(
                    id=p["id"],
                    category=cat_name,
                    pattern=p["pattern"],
                    severity=p["severity"],
                    description=p["description"],
                    false_positive_hint=p.get("false_positive_hint", ""),
                )
            )
    return rules


def load_patterns(
    patterns_path: Path | None = None,
    registry: Registry | None = None,
    active_patterns: tuple[str, ...] = ("owb-default",),
) -> list[PatternRule]:
    """Load pattern rules from registry or YAML file.

    When a registry is provided, patterns are loaded from registry items
    matching active_patterns. Otherwise falls back to the monolithic YAML file.
    """
    if registry is not None:
        return _load_patterns_from_registry(registry, active_patterns)

    path = patterns_path or _DEFAULT_PATTERNS_PATH

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ImportError(
            "PyYAML is required for pattern scanning. Install with: pip install pyyaml"
        ) from exc

    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    categories = raw.get("categories", {})

    rules: list[PatternRule] = []
    for cat_name, cat_data in categories.items():
        for p in cat_data.get("patterns", []):
            rules.append(
                PatternRule(
                    id=p["id"],
                    category=cat_name,
                    pattern=p["pattern"],
                    severity=p["severity"],
                    description=p["description"],
                    false_positive_hint=p.get("false_positive_hint", ""),
                )
            )
    return rules


_MAX_JOINED_LINES = 30
_COMMAND_START = re.compile(
    r"(?i)curl|wget|iwr|irm|invoke-|downloadstring|iex|base64|xxd|sh|source|eval|exec|system|popen"
)


# Only for these is the end of a long command worth a warning. A long table
# that mentions "sh" is not a command.
_FETCHES = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-\w+|downloadstring|base64|xxd)\b")
_LEADING_PIPE = re.compile(r"\|(?![|:-])")


def _join_continued(lines: list[str], index: int) -> tuple[str, bool]:
    """Join a command split over several lines, as the shell would run it.

    Returns the text, and True if the command went on past what was joined.
    """
    text = lines[index]
    if not _COMMAND_START.search(text):
        return text, False
    for following in lines[index + 1 : index + 1 + _MAX_JOINED_LINES]:
        stripped, addition = text.rstrip(), following.strip()
        if stripped.endswith("\\"):
            stripped = stripped[:-1]
        elif stripped.endswith(("|", "|&")):
            if addition.startswith("#"):
                continue
        elif not _LEADING_PIPE.match(addition):
            return text, False
        text = f"{stripped} {addition}"
        if len(text) > MAX_LINE_CHARS:
            return text[:MAX_LINE_CHARS], bool(_FETCHES.search(text))
    rest = index + 1 + _MAX_JOINED_LINES
    if rest >= len(lines) or not _FETCHES.search(text):
        return text, False
    goes_on = text.rstrip().endswith(("\\", "|", "|&"))
    return text, goes_on or bool(_LEADING_PIPE.match(lines[rest].strip()))


def _unreadable(exc: OSError) -> ScanFlag:
    return ScanFlag(
        category="read_error",
        severity="warning",
        evidence=str(exc),
        description="Could not read the file; its content was not checked",
        layer=2,
    )


def check_patterns(
    path: Path, patterns: list[PatternRule], max_bytes: int = MAX_FILE_BYTES
) -> list[ScanFlag]:
    """Match file content line-by-line against all patterns, return flags.

    OWB-SEC-006: two ReDoS defenses apply before any regex runs.

    1. ``MAX_FILE_BYTES`` — files larger than the cap short-circuit
       to a ``scan_limit`` warning. This defuses whole-file
       catastrophic-backtracking attacks regardless of pattern
       quality.
    2. ``MAX_LINE_CHARS`` — any individual line longer than the cap
       is replaced in-flight by a ``scan_limit`` warning. Keeps
       single-giant-line attacks (which bypass the line-by-line
       cadence) bounded.

    Both shapes produce a flag rather than silent truncation so the
    operator knows the scanner did not see full content.
    """
    from open_workspace_builder.security.script_checks import check_scripts
    from open_workspace_builder.security.structural import cap_flags

    flags: list[ScanFlag] = []
    try:
        size = path.stat().st_size
    except OSError as exc:
        return [_unreadable(exc)]

    if size > max_bytes:
        flags.append(
            ScanFlag(
                category="scan_limit",
                severity="warning",
                evidence=f"file size {size} bytes exceeds cap {max_bytes}",
                description=(
                    "File size exceeds scanner cap; pattern layer skipped "
                    "to prevent ReDoS. Split the file or lower content size."
                ),
                layer=2,
            )
        )
        return flags

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [_unreadable(exc)]

    # Not splitlines(): it also splits on control characters, which would let one
    # of them break up a phrase.
    lines = content.split("\n")
    compiled: list[tuple[PatternRule, re.Pattern[str]]] = []
    for rule in patterns:
        try:
            compiled.append((rule, re.compile(rule.pattern)))
        except re.error:
            continue  # Skip invalid patterns.

    deadline = time.monotonic() + MAX_SECONDS_PER_FILE
    for line_num, line in enumerate(lines, start=1):
        if time.monotonic() > deadline:
            flags.append(
                ScanFlag(
                    category="scan_limit",
                    severity="warning",
                    evidence=f"Stopped at line {line_num} after {MAX_SECONDS_PER_FILE:.0f} s",
                    description="File is unusually slow to check; the rest was not checked",
                    line_number=line_num,
                    layer=2,
                )
            )
            break
        if len(line) > MAX_LINE_CHARS:
            flags.append(
                ScanFlag(
                    category="scan_limit",
                    severity="warning",
                    evidence=(
                        f"Line {line_num}: length {len(line)} chars exceeds cap "
                        f"{MAX_LINE_CHARS}; pattern match skipped"
                    ),
                    description=(
                        "Line length exceeds scanner cap; pattern match skipped "
                        "to prevent ReDoS catastrophic backtracking."
                    ),
                    line_number=line_num,
                    layer=2,
                )
            )
            continue
        joined, cut = _join_continued(lines, line_num - 1)
        if cut:
            flags.append(
                ScanFlag(
                    category="scan_limit",
                    severity="warning",
                    evidence=f"Line {line_num}: command goes on past what is checked",
                    description="Very long command; its end was not checked with its start",
                    line_number=line_num,
                    layer=2,
                )
            )
        for rule, regex in compiled:
            match = regex.search(joined if rule.category == "remote_execution" else line)
            if match:
                flags.append(
                    ScanFlag(
                        category=rule.category,
                        severity=rule.severity,
                        evidence=f"Line {line_num}: {match.group()!r} (pattern: {rule.id})",
                        description=rule.description,
                        line_number=line_num,
                        layer=2,
                    )
                )

    flags.extend(check_scripts(path, content))
    return cap_flags(flags)
