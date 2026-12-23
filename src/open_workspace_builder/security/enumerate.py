"""Decide which files a directory scan opens, and account for the rest (OWB-S156).

One enumerator serves the CLI, the MCP server and its confirmation count, so
they cannot disagree about what a scan covers. Everything not opened is
reported by name. A scan that skipped something it should have opened is
``incomplete`` and must never be read as clean.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES: int = 1024 * 1024
MAX_LINE_CHARS: int = 16 * 1024
MAX_FILES: int = 5_000
MAX_TOTAL_BYTES: int = 100 * 1024 * 1024
MAX_SEMANTIC_FILES: int = 100
MAX_SEMANTIC_BYTES: int = 1024 * 1024
MAX_SECONDS: int = 300

SHELL_SCRIPT_SUFFIXES: frozenset[str] = frozenset(
    {
        ".sh",
        ".bash",
        ".zsh",
        ".ksh",
        ".fish",
        ".command",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".vbs",
    }  # fmt: skip
)
SCRIPT_SUFFIXES: frozenset[str] = SHELL_SCRIPT_SUFFIXES | {
    ".py",
    ".pyw",
    ".php",
    ".mts",
    ".cts",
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
# A file with no extension in one of these folders is taken for a script.
SCRIPT_FOLDERS: frozenset[str] = frozenset({"scripts", "hooks", "bin"})
_FINDER_MAGIC = b"\x00\x00\x00\x01Bud1"  # .DS_Store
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
    max_seconds: int = MAX_SECONDS

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if type(value) is not int or value < 1:
                raise ValueError(
                    f"security.{name.replace('max_', 'scan_max_', 1)} must be a whole number "
                    f"above 0, not {value!r}"
                )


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
    linked: list[SkippedFile] = field(default_factory=list)
    links: list[tuple[Path, Path]] = field(default_factory=list)  # file link, target
    out_of_scope_files: list[Path] = field(default_factory=list)

    @property
    def out_of_scope(self) -> int:
        return len(self.out_of_scope_files)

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
            if os.path.islink(here / name):
                dirnames.remove(name)
                _record_link(here / name, root, result)
            elif name == "node_modules" and "node_modules" not in here.relative_to(root).parts:
                result.bundled_modules.append(here / name)
        for name in sorted(filenames):
            path = here / name
            try:
                mode = path.lstat().st_mode
            except OSError:
                result.skipped.append(SkippedFile(str(path), "cannot be examined"))
                continue
            if stat.S_ISLNK(mode):
                _record_link(path, root, result)
            elif stat.S_ISREG(mode):
                yield path
            else:
                result.skipped.append(SkippedFile(str(path), "not a regular file"))


def _record_link(path: Path, root: Path, result: Enumeration) -> None:
    try:
        target = path.resolve(strict=True)
    except (OSError, RuntimeError):
        result.skipped.append(SkippedFile(str(path), "broken symbolic link"))
        return
    if target.is_relative_to(root) and not (target.is_file() or target.is_dir()):
        result.skipped.append(SkippedFile(str(path), "symbolic link to a special file"))
    elif target.is_relative_to(root):
        result.linked.append(SkippedFile(str(path), "symbolic link inside the folder"))
        if target.is_file():
            result.links.append((path, target))
    else:
        result.skipped.append(SkippedFile(str(path), "symbolic link leaves the folder"))


def _named_in_scope(path: Path) -> bool:
    suffix = path.suffix.lower()
    return (
        suffix in MARKDOWN_SUFFIXES
        or suffix in SCRIPT_SUFFIXES
        or path.name.lower() in SCANNED_NAMES
    )


def display_name(path: str) -> str:
    """A file name that cannot forge a line of output or fail to print."""
    text = path.encode("utf-8", "backslashreplace").decode("utf-8")
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)


def _placed_as_script(path: Path, root: Path) -> bool:
    """True for a file with no extension that is executable or in a script folder."""
    if path.suffix not in ("", "."):
        return False
    folders = {part.lower() for part in (root.name, *path.relative_to(root).parts[:-1])}
    if folders & SCRIPT_FOLDERS:
        return True
    try:
        return bool(path.stat().st_mode & 0o111)
    except OSError:
        return True  # let the scan open it and report the failure


def _is_finder_file(path: Path) -> bool:
    if path.name != ".DS_Store":
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(len(_FINDER_MAGIC)) == _FINDER_MAGIC
    except OSError:
        return False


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
    root = root.resolve()
    for path in _entries(root, result):
        suffix = path.suffix.lower()
        if not _named_in_scope(path):
            script, native = _is_script_or_native(path)
            if native or suffix in NATIVE_SUFFIXES:
                result.natives.append(path)
                continue
            if suffix in ARCHIVE_SUFFIXES:
                result.archives.append(path)
                continue
            if not script and (_is_finder_file(path) or not _placed_as_script(path, root)):
                result.out_of_scope_files.append(path)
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

    # A tool that opens the link sees the target's content under the link's name.
    # Scan it under that name too, unless the target was scanned as the same kind.
    scanned = {(path, path.name.lower()) for path in result.files}
    reported = {*result.natives, *result.archives}
    for link, target in result.links:
        named = _named_in_scope(link) or (
            target not in reported and _placed_as_script(link, root) and not _is_finder_file(target)
        )
        if named and (target, link.name.lower()) not in scanned:
            if len(result.files) >= limits.max_files:
                result.skipped.append(SkippedFile(str(link), f"file limit ({limits.max_files})"))
                break
            result.files.append(link)
    return result
