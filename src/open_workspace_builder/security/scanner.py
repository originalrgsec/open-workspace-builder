"""S012 — Scanner orchestrator: dataclasses, verdict logic, file/directory scanning."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from open_workspace_builder.security.enumerate import (
    Enumeration,
    ScanLimits,
    SkippedFile,
    enumerate_files,
)

if TYPE_CHECKING:
    from open_workspace_builder.config import SecurityConfig
    from open_workspace_builder.llm.backend import ModelBackend
    from open_workspace_builder.registry.registry import Registry
    from open_workspace_builder.security.reputation import ReputationLedger


@dataclass(frozen=True)
class ScanFlag:
    """A single finding from any scan layer."""

    category: str
    severity: str  # "info", "warning", "critical"
    evidence: str
    description: str
    line_number: int | None = None
    layer: int = 1


@dataclass(frozen=True)
class ScanVerdict:
    """Verdict for a single file."""

    file_path: str
    verdict: str  # "clean", "flagged", "malicious", "error"
    flags: tuple[ScanFlag, ...] = ()


@dataclass(frozen=True)
class ScanReport:
    """Aggregated report for a directory scan."""

    directory: str
    verdicts: tuple[ScanVerdict, ...] = ()
    summary: dict[str, int] = field(default_factory=dict)
    files_checked: int = 0
    out_of_scope: int = 0
    out_of_scope_files: tuple[str, ...] = ()
    skipped: tuple[SkippedFile, ...] = ()
    linked: tuple[SkippedFile, ...] = ()
    semantic_missing: bool = False  # Layer 3 was selected, but there is no model

    @property
    def incomplete(self) -> bool:
        """True if anything that should have been checked was not."""
        return (
            bool(self.skipped)
            or self.semantic_missing
            or self.files_checked == 0
            or any(is_incomplete(v) for v in self.verdicts)
        )


# Flags that mean part of a file was not checked.
INCOMPLETE_CATEGORIES = frozenset(
    {"scan_limit", "read_error", "semantic_error", "correlation_error"}
)


def has_finding(verdict: ScanVerdict) -> bool:
    """True if something was found, beyond a note that a check could not run."""
    return any(
        f.severity in ("warning", "critical") and f.category not in INCOMPLETE_CATEGORIES
        for f in verdict.flags
    )


def is_incomplete(verdict: ScanVerdict) -> bool:
    """True if this file was not fully checked."""
    return verdict.verdict == "error" or any(
        f.category in INCOMPLETE_CATEGORIES for f in verdict.flags
    )


def _compute_verdict(flags: tuple[ScanFlag, ...]) -> str:
    """Derive verdict from flags: critical→malicious, warning→flagged, else clean."""
    severities = {f.severity for f in flags}
    if "critical" in severities:
        return "malicious"
    if "warning" in severities:
        return "flagged"
    return "clean"


def scan_limits(config: SecurityConfig) -> ScanLimits:
    """The configured limits. Raises ValueError for one that is not above 0."""
    return ScanLimits(
        max_file_bytes=config.scan_max_file_bytes,
        max_files=config.scan_max_files,
        max_total_bytes=config.scan_max_total_bytes,
        max_semantic_files=config.scan_max_semantic_files,
        max_semantic_bytes=config.scan_max_semantic_bytes,
        max_seconds=config.scan_max_seconds,
    )


def _presence_verdicts(found: Enumeration) -> list[ScanVerdict]:
    """Verdicts for things that are findings because they are there at all."""
    kinds = (
        (found.natives, "critical", "Native executable in a content folder"),
        (found.archives, "warning", "Archive; its contents were not checked"),
        (found.bundled_modules, "warning", "Bundled node_modules folder"),
    )
    return [
        ScanVerdict(
            file_path=str(path),
            verdict="malicious" if severity == "critical" else "flagged",
            flags=(
                ScanFlag(
                    category="bundled_content",
                    severity=severity,
                    evidence=path.name,
                    description=description,
                    layer=1,
                ),
            ),
        )
        for paths, severity, description in kinds
        for path in paths
    ]


class Scanner:
    """Three-layer content security scanner."""

    def __init__(
        self,
        layers: tuple[int, ...] | None = None,
        backend: ModelBackend | None = None,
        patterns_path: Path | None = None,
        security_config: SecurityConfig | None = None,
        registry: Registry | None = None,
        ledger: ReputationLedger | None = None,
    ) -> None:
        from open_workspace_builder.config import SecurityConfig as _SC

        self._security_config = security_config or _SC()
        # Explicit layers arg overrides config default.
        if layers is None:
            layers = self._security_config.scanner_layers
        if layers is None:  # Nobody chose: a model is what turns Layer 3 on.
            layers = (1, 2) if backend is None else (1, 2, 3)
        self._layers = layers
        self._backend = backend
        self._patterns_path = patterns_path
        self._registry = registry
        self._ledger = ledger
        self._loaded_patterns: list | None = None
        self._limits = scan_limits(self._security_config)

    @property
    def semantic_missing(self) -> bool:
        """True if Layer 3 is selected but there is no model to run it."""
        return 3 in self._layers and self._backend is None

    def _get_patterns(self) -> list:
        """Lazy-load patterns for Layer 2."""
        if self._loaded_patterns is None:
            from open_workspace_builder.security.patterns import load_patterns

            self._loaded_patterns = load_patterns(
                patterns_path=self._patterns_path,
                registry=self._registry,
                active_patterns=self._security_config.active_patterns,
            )
        return self._loaded_patterns

    def scan_file(
        self, path: Path, *, allow_scripts: bool = False, semantic: bool = True
    ) -> ScanVerdict:
        """Scan a single file through configured layers, return verdict.

        Args:
            path: File to scan.
            allow_scripts: Judge a shell script by its contents. The default
                refuses it outright, which is what callers that install files
                for the user rely on.
            semantic: Set False to leave Layer 3 out for this file.
        """
        all_flags: list[ScanFlag] = []

        if 1 in self._layers:
            from open_workspace_builder.security.structural import check_structural

            all_flags.extend(
                check_structural(
                    path, allow_scripts=allow_scripts, max_bytes=self._limits.max_file_bytes
                )
            )

        if 2 in self._layers:
            from open_workspace_builder.security.patterns import check_patterns

            all_flags.extend(
                check_patterns(path, self._get_patterns(), self._limits.max_file_bytes)
            )

        if semantic and 3 in self._layers and self._backend is not None:
            from open_workspace_builder.security.semantic import analyze_content

            try:
                if path.stat().st_size > self._limits.max_file_bytes:
                    raise ValueError("file exceeds the size limit")
                content = path.read_text(encoding="utf-8", errors="replace")
                result = analyze_content(
                    content=content,
                    file_name=path.name,
                    backend=self._backend,
                )
                all_flags.extend(result)
            except Exception:
                all_flags.append(
                    ScanFlag(
                        category="semantic_error",
                        severity="warning",
                        evidence="Layer 3 analysis failed",
                        description="Semantic analysis encountered an error",
                        layer=3,
                    )
                )

        flags_tuple = tuple(all_flags)
        verdict = _compute_verdict(flags_tuple)
        return ScanVerdict(
            file_path=str(path),
            verdict=verdict,
            flags=flags_tuple,
        )

    def scan_package(self, dir_path: Path, glob_pattern: str | None = None) -> ScanReport:
        """Scan a directory with cross-file correlation analysis.

        Scans all files individually first, then runs a cross-file correlation
        pass using the LLM (Layer 3). The correlation pass looks for
        coordinated attacks that span multiple files.
        """
        found = self._enumerate(dir_path, glob_pattern)
        verdicts = self._scan_enumerated(found)

        if 3 in self._layers and self._backend is not None:
            contents = self._correlation_input(dir_path, found)
            if len(contents) >= 2:
                flags = self._correlate(contents)
                if flags:
                    verdicts.append(
                        ScanVerdict(
                            file_path=f"{dir_path} (cross-file correlation)",
                            verdict=_compute_verdict(flags),
                            flags=flags,
                        )
                    )
        return self._report(dir_path, found, verdicts)

    def scan_directory(
        self,
        dir_path: Path,
        glob_pattern: str | None = None,
        source: str | None = None,
    ) -> ScanReport:
        """Scan a directory and everything below it, return aggregated report.

        Args:
            dir_path: Directory to scan.
            glob_pattern: Scan only files matching this pattern, without the file
                count and total size limits. By default the enumerator decides;
                see ``enumerate.py``.
            source: Optional source name. When provided and a verdict is
                malicious, a FlagEvent is recorded in the reputation ledger.
        """
        found = self._enumerate(dir_path, glob_pattern)
        verdicts = self._scan_enumerated(found)
        for verdict in verdicts:
            self._maybe_record_event(verdict, source)
        return self._report(dir_path, found, verdicts)

    def _enumerate(self, dir_path: Path, glob_pattern: str | None) -> Enumeration:
        if glob_pattern is None:
            return enumerate_files(dir_path, self._limits)
        return Enumeration(files=[p for p in sorted(dir_path.glob(glob_pattern)) if p.is_file()])

    def _scan_enumerated(self, found: Enumeration) -> list[ScanVerdict]:
        """Scan every listed file; Layer 3 stops at its own, lower limits."""
        verdicts: list[ScanVerdict] = []
        use_semantic = 3 in self._layers and self._backend is not None
        semantic_bytes = 0
        deadline = time.monotonic() + self._limits.max_seconds
        for index, path in enumerate(found.files):
            if time.monotonic() > deadline:
                rest = len(found.files) - index
                found.skipped.append(
                    SkippedFile(
                        str(path),
                        f"time limit ({self._limits.max_seconds} s); {rest} file(s) not checked",
                    )
                )
                del found.files[index:]
                break
            if use_semantic:
                try:
                    semantic_bytes += path.stat().st_size
                except OSError:
                    pass
                if (
                    index >= self._limits.max_semantic_files
                    or semantic_bytes > self._limits.max_semantic_bytes
                ):
                    use_semantic = False
                    found.skipped.append(
                        SkippedFile(str(path), "Layer 3 limit; this and later files had Layers 1-2")
                    )
            verdicts.append(self.scan_file(path, allow_scripts=True, semantic=use_semantic))
        verdicts.extend(_presence_verdicts(found))
        return verdicts

    def _correlation_input(self, dir_path: Path, found: Enumeration) -> dict[str, str]:
        """File contents keyed by relative path, within the Layer 3 limits."""
        contents: dict[str, str] = {}
        total = 0
        root = dir_path.resolve()
        for path in found.files[: self._limits.max_semantic_files]:
            try:
                total += path.stat().st_size
                if total > self._limits.max_semantic_bytes:
                    break
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue  # already reported by the per-file scan
            resolved = path.resolve()
            inside = resolved.is_relative_to(root)
            contents[str(resolved.relative_to(root)) if inside else str(path)] = text
        return contents

    def _correlate(self, contents: dict[str, str]) -> tuple[ScanFlag, ...]:
        from open_workspace_builder.security.semantic import analyze_cross_file

        assert self._backend is not None
        try:
            return tuple(analyze_cross_file(contents, self._backend))
        except Exception:
            return (
                ScanFlag(
                    category="correlation_error",
                    severity="warning",
                    evidence="Cross-file correlation analysis failed",
                    description="Semantic cross-file analysis encountered an error",
                    layer=3,
                ),
            )

    def _report(
        self, dir_path: Path, found: Enumeration, verdicts: list[ScanVerdict]
    ) -> ScanReport:
        summary: dict[str, int] = {"clean": 0, "flagged": 0, "malicious": 0, "error": 0}
        for v in verdicts:
            summary[v.verdict] = summary.get(v.verdict, 0) + 1
        return ScanReport(
            directory=str(dir_path),
            verdicts=tuple(verdicts),
            summary=summary,
            files_checked=len(found.files),
            out_of_scope=found.out_of_scope,
            out_of_scope_files=tuple(str(p) for p in found.out_of_scope_files),
            skipped=tuple(found.skipped),
            linked=tuple(found.linked),
            semantic_missing=self.semantic_missing,
        )

    def _maybe_record_event(self, verdict: ScanVerdict, source: str | None) -> None:
        """Record a FlagEvent in the ledger for malicious verdicts."""
        if source is None or self._ledger is None:
            return
        if verdict.verdict != "malicious":
            return

        from open_workspace_builder.security.reputation import FlagEvent

        categories = {f.category for f in verdict.flags}
        category_str = ", ".join(sorted(categories)) if categories else "unknown"
        self._ledger.record_event(
            FlagEvent.now(
                source=source,
                file_path=verdict.file_path,
                flag_category=category_str,
                severity="critical",
                disposition="confirmed_malicious",
                details=f"Malicious verdict from scanner: {len(verdict.flags)} flag(s)",
            )
        )
