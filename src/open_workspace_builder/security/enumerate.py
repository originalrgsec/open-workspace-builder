"""Decide which files a directory scan opens, and account for the rest (OWB-S156).

One enumerator serves the CLI, the MCP server and its confirmation count, so
they cannot disagree about what a scan covers. Everything not opened is
reported with a reason. A scan that skipped something it should have opened is
``incomplete`` and must never be read as clean.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES: int = 1024 * 1024
MAX_FILES: int = 5_000
MAX_TOTAL_BYTES: int = 100 * 1024 * 1024
MAX_SEMANTIC_FILES: int = 100
MAX_SEMANTIC_BYTES: int = 1024 * 1024

SHELL_SCRIPT_SUFFIXES: frozenset[str] = frozenset({".sh", ".zsh", ".ps1", ".bat", ".cmd"})
SCRIPT_SUFFIXES: frozenset[str] = SHELL_SCRIPT_SUFFIXES | {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
    ".rb",
    ".pl",
}
MARKDOWN_SUFFIXES: frozenset[str] = frozenset({".md", ".markdown", ".mdown", ".mkd"})
SCANNED_NAMES: frozenset[str] = frozenset({"package.json"})
NATIVE_SUFFIXES: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".com",
        ".msi",
        ".app",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".war",
    }  # fmt: skip
)
ARCHIVE_SUFFIXES: frozenset[str] = frozenset(
    {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".asar"}
)
_NATIVE_MAGIC: tuple[bytes, ...] = (
    b"MZ",  # Windows
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit
    b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",  # Mach-O universal, Java class
)


@dataclass(frozen=True)
class ScanLimits:
    """Ceilings for one directory scan. Reaching one makes it incomplete."""

    max_file_bytes: int = MAX_FILE_BYTES
    max_files: int = MAX_FILES
    max_total_bytes: int = MAX_TOTAL_BYTES
    max_semantic_files: int = MAX_SEMANTIC_FILES
    max_semantic_bytes: int = MAX_SEMANTIC_BYTES


@dataclass(frozen=True)
class SkippedFile:
    """Something in the folder that the scan did not open."""

    path: str
    reason: str


@dataclass
class Enumeration:
    """What a scan of one directory will and will not open."""

    files: list[Path] = field(default_factory=list)
    natives: list[Path] = field(default_factory=list)
    archives: list[Path] = field(default_factory=list)
    bundled_modules: list[Path] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)  # should have been opened
    linked: list[SkippedFile] = field(default_factory=list)  # target is scanned in place
    out_of_scope: int = 0

    @property
    def incomplete(self) -> bool:
        return bool(self.skipped)


def _entries(root: Path, result: Enumeration) -> Iterator[Path]:
    """Yield every file below root, in a stable order, following no links."""

    def unreadable(exc: OSError) -> None:
        result.skipped.append(SkippedFile(str(exc.filename), "folder cannot be read"))

    for folder, dirnames, filenames in os.walk(root, onerror=unreadable, followlinks=False):
        here = Path(folder)
        dirnames.sort()
        for name in list(dirnames):
            if (here / name).is_symlink():
                dirnames.remove(name)
                _record_link(here / name, root, result)
            elif name == "node_modules" and "node_modules" not in here.relative_to(root).parts:
                result.bundled_modules.append(here / name)
        for name in sorted(filenames):
            path = here / name
            if path.is_symlink():
                _record_link(path, root, result)
            elif path.is_file():
                yield path


def _record_link(path: Path, root: Path, result: Enumeration) -> None:
    try:
        target = path.resolve(strict=True)
    except (OSError, RuntimeError):
        result.skipped.append(SkippedFile(str(path), "broken symbolic link"))
        return
    if target.is_relative_to(root):
        result.linked.append(SkippedFile(str(path), "symbolic link inside the folder"))
    else:
        result.skipped.append(SkippedFile(str(path), "symbolic link leaves the folder"))


def _is_script_or_native(path: Path) -> tuple[bool, bool]:
    """Classify a file with no known suffix by its first bytes."""
    try:
        with path.open("rb") as handle:
            head = handle.read(4)
    except OSError:
        return True, False  # let the scan open it and report the failure
    return head.startswith(b"#!"), head.startswith(_NATIVE_MAGIC)


def enumerate_files(root: Path, limits: ScanLimits | None = None) -> Enumeration:
    """List the files a scan of ``root`` opens. ``root`` itself may be a link."""
    limits = limits or ScanLimits()
    result = Enumeration()
    total = 0
    for path in _entries(root.resolve(), result):
        suffix = path.suffix.lower()
        in_scope = (
            suffix in MARKDOWN_SUFFIXES
            or suffix in SCRIPT_SUFFIXES
            or path.name.lower() in SCANNED_NAMES
        )
        if not in_scope:
            script, native = _is_script_or_native(path)
            if native or suffix in NATIVE_SUFFIXES:
                result.natives.append(path)
                continue
            if suffix in ARCHIVE_SUFFIXES:
                result.archives.append(path)
                continue
            if not script:
                result.out_of_scope += 1
                continue
        if len(result.files) >= limits.max_files:
            result.skipped.append(SkippedFile(str(path), f"file limit ({limits.max_files})"))
            break
        try:
            total += path.stat().st_size
        except OSError:
            pass  # the scan itself reports a file that cannot be read
        if total > limits.max_total_bytes:
            result.skipped.append(
                SkippedFile(str(path), f"total size limit ({limits.max_total_bytes} bytes)")
            )
            break
        result.files.append(path)
    return result
