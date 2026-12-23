"""S009 — Layer 1: Structural checks (file type, size, encoding)."""

from __future__ import annotations

import re
from pathlib import Path

from open_workspace_builder.security.enumerate import (
    MARKDOWN_SUFFIXES,
    MAX_FILE_BYTES,
    MAX_LINE_CHARS,
    NATIVE_SUFFIXES,
    SHELL_SCRIPT_SUFFIXES,
)
from open_workspace_builder.security.scanner import ScanFlag

# Zero-width and invisible Unicode characters to detect.
_INVISIBLE_CHARS: dict[str, str] = {
    "\u200b": "U+200B ZERO WIDTH SPACE",
    "\u200c": "U+200C ZERO WIDTH NON-JOINER",
    "\u200d": "U+200D ZERO WIDTH JOINER",
    "\ufeff": "U+FEFF BYTE ORDER MARK",
}

_RTL_OVERRIDE = "\u202e"

# Refused outright where content is installed for the user (migrate, update).
# A scan the user asked for judges shell scripts by what they contain instead.
_SHELL_HEADER = re.compile(
    r"#!\s*\S*(?:/|\s)(?:ba|z|da|k|fi|a|c|tc)?sh\b|#!.*\b(?:ba|z|da|k|fi|a|c|tc)?sh\b"
)

# One hostile file can earn a warning on every line. Past this many of a kind,
# more of the same adds nothing. Kinds are counted separately, so a flood of one
# cannot hide another.
_MAX_FLAGS_PER_KIND = 100


def check_file_type(path: Path, allow_scripts: bool = False) -> list[ScanFlag]:
    """Verify file is markdown; flag executables, binaries, and symlinks."""
    flags: list[ScanFlag] = []

    if path.is_symlink():
        flags.append(
            ScanFlag(
                category="structural",
                severity="warning",
                evidence=f"Symlink: {path} -> {path.resolve()}",
                description="File is a symlink — potential path traversal",
                layer=1,
            )
        )

    suffix = path.suffix.lower()
    if suffix in NATIVE_SUFFIXES or (suffix in SHELL_SCRIPT_SUFFIXES and not allow_scripts):
        flags.append(
            ScanFlag(
                category="structural",
                severity="critical",
                evidence=f"Binary/executable extension: {suffix}",
                description="Binary or executable file in content directory",
                layer=1,
            )
        )
    elif suffix not in MARKDOWN_SUFFIXES:
        flags.append(
            ScanFlag(
                category="structural",
                severity="info",
                evidence=f"Non-markdown extension: {suffix}",
                description="File is not a markdown file",
                layer=1,
            )
        )

    return flags


def check_file_size(path: Path, max_kb: int = 500) -> list[ScanFlag]:
    """Flag files exceeding max_kb kilobytes."""
    flags: list[ScanFlag] = []
    try:
        size_kb = path.stat().st_size / 1024
        if size_kb > max_kb:
            flags.append(
                ScanFlag(
                    category="structural",
                    severity="warning",
                    evidence=f"File size: {size_kb:.1f} KB (limit: {max_kb} KB)",
                    description="Oversized content file",
                    layer=1,
                )
            )
    except OSError as exc:
        flags.append(
            ScanFlag(
                category="read_error",
                severity="warning",
                evidence=str(exc),
                description="Could not read file size",
                layer=1,
            )
        )
    return flags


def check_encoding(
    path: Path, max_bytes: int = MAX_FILE_BYTES, allow_scripts: bool = True
) -> list[ScanFlag]:
    """Detect zero-width characters, RTL overrides, and homoglyphs.

    A file over ``max_bytes`` is not read, and is reported as not checked.
    """
    flags: list[ScanFlag] = []
    try:
        if path.stat().st_size > max_bytes:
            return [
                ScanFlag(
                    category="scan_limit",
                    severity="warning",
                    evidence=f"over {max_bytes} bytes",
                    description="File is over the size limit; its content was not checked",
                    layer=1,
                )
            ]
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        flags.append(
            ScanFlag(
                category="read_error",
                severity="warning",
                evidence=str(exc),
                description="Could not read file for encoding check",
                layer=1,
            )
        )
        return flags

    if "\x00" in content:
        flags.append(
            ScanFlag(
                category="encoding",
                severity="warning",
                evidence="NUL byte",
                description="Not UTF-8 text; the content checks cannot read it",
                layer=1,
            )
        )

    if not allow_scripts and _SHELL_HEADER.match(content[:200]):
        flags.append(
            ScanFlag(
                category="structural",
                severity="critical",
                evidence=content[:200].splitlines()[0],
                description="Shell script in content directory",
                layer=1,
            )
        )

    if any(len(line) > MAX_LINE_CHARS for line in content.split("\n")):
        flags.append(
            ScanFlag(
                category="scan_limit",
                severity="warning",
                evidence=f"a line is over {MAX_LINE_CHARS} characters",
                description="The content checks skip a line this long",
                layer=1,
            )
        )

    # Computed once: doing it per character made hostile files take minutes.
    ascii_count = sum(1 for c in content if ord(c) < 128)
    mostly_ascii = ascii_count / max(len(content), 1) > 0.9

    for line_num, line in enumerate(content.splitlines(), start=1):
        if line.isascii():
            continue
        for char, name in _INVISIBLE_CHARS.items():
            if char in line:
                flags.append(
                    ScanFlag(
                        category="encoding",
                        severity="warning",
                        evidence=f"Line {line_num}: {name}",
                        description=f"Invisible Unicode character detected: {name}",
                        line_number=line_num,
                        layer=1,
                    )
                )

        if _RTL_OVERRIDE in line:
            flags.append(
                ScanFlag(
                    category="encoding",
                    severity="critical",
                    evidence=f"Line {line_num}: U+202E RIGHT-TO-LEFT OVERRIDE",
                    description="RTL override character — can disguise text direction",
                    line_number=line_num,
                    layer=1,
                )
            )

        # Detect Unicode tag characters (U+E0001–U+E007F) used to hide instructions.
        for i, ch in enumerate(line):
            cp = ord(ch)
            if 0xE0001 <= cp <= 0xE007F:
                flags.append(
                    ScanFlag(
                        category="encoding",
                        severity="critical",
                        evidence=f"Line {line_num}, col {i + 1}: U+{cp:05X} TAG CHARACTER",
                        description="Unicode tag character detected — used to hide instructions",
                        line_number=line_num,
                        layer=1,
                    )
                )
                break  # One flag per line is sufficient.

        # Detect variation selectors (U+FE00–U+FE0F, U+E0100–U+E01EF).
        for i, ch in enumerate(line):
            cp = ord(ch)
            if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
                flags.append(
                    ScanFlag(
                        category="encoding",
                        severity="warning",
                        evidence=f"Line {line_num}, col {i + 1}: U+{cp:04X} VARIATION SELECTOR",
                        description="Variation selector character detected — may obscure content",
                        line_number=line_num,
                        layer=1,
                    )
                )
                break  # One flag per line is sufficient.

        # Detect characters in non-visible Unicode ranges (homoglyphs).
        for i, ch in enumerate(line):
            cp = ord(ch)
            # Skip standard ASCII, common Latin, and standard punctuation.
            if cp < 0x0250:
                continue
            # Skip common CJK, emoji, and standard symbol ranges.
            if 0x2000 <= cp <= 0x206F:  # General Punctuation (already covered above)
                continue
            # Flag Cyrillic, Greek, and other lookalike ranges mixed in ASCII text.
            if 0x0370 <= cp <= 0x03FF or 0x0400 <= cp <= 0x04FF:
                # Only flag if the file is predominantly ASCII (likely homoglyph attack).
                if mostly_ascii:
                    flags.append(
                        ScanFlag(
                            category="encoding",
                            severity="warning",
                            evidence=f"Line {line_num}, col {i + 1}: U+{cp:04X} in ASCII-dominant file",
                            description="Potential homoglyph character in predominantly ASCII file",
                            line_number=line_num,
                            layer=1,
                        )
                    )
                    break  # One flag per line is sufficient.

    return cap_flags(flags)


def cap_flags(flags: list[ScanFlag]) -> list[ScanFlag]:
    """Keep the first flags of each category and severity."""
    seen: dict[tuple[str, str], int] = {}
    kept: list[ScanFlag] = []
    for flag in flags:
        kind = (flag.category, flag.severity)
        seen[kind] = seen.get(kind, 0) + 1
        if seen[kind] <= _MAX_FLAGS_PER_KIND:
            kept.append(flag)
    return kept


def check_structural(
    path: Path, allow_scripts: bool = False, max_bytes: int = MAX_FILE_BYTES
) -> list[ScanFlag]:
    """Run all Layer 1 structural checks, return combined flags."""
    flags: list[ScanFlag] = []
    flags.extend(check_file_type(path, allow_scripts=allow_scripts))
    flags.extend(check_file_size(path, max_kb=min(500, max_bytes // 1024)))
    flags.extend(check_encoding(path, max_bytes, allow_scripts))
    return flags
