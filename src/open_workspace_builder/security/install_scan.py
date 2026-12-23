"""The scanner for commands that install files: migrate, update and ecc update.

It runs the layers the user configured, and always Layers 1 and 2. It keeps to the
Layer 3 limits and remembers whether a file that Layer 3 should have read was left
out, so that the command can say so.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from open_workspace_builder.security.scanner import Scanner, ScanVerdict

if TYPE_CHECKING:
    from open_workspace_builder.config import Config


class InstallScanner(Scanner):
    """A ``Scanner`` set up from the configuration."""

    def __init__(self, config: Config) -> None:
        from open_workspace_builder.config import layer3_unavailable_reason, selected_layers

        layers = selected_layers(config)
        self.unavailable = layer3_unavailable_reason(config) if 3 in layers else None
        backend = None
        if 3 in layers and self.unavailable is None:
            from open_workspace_builder.llm.backend import ModelBackend

            backend = ModelBackend(models_config=config.models)
        super().__init__(
            layers=tuple(sorted({1, 2, *layers})), backend=backend, security_config=config.security
        )
        self.layer3_not_run: str | None = None  # why Layer 3 missed a file it should have read
        self._files = self._bytes = 0

    def scan_file(
        self, path: Path, *, allow_scripts: bool = False, semantic: bool = True
    ) -> ScanVerdict:
        if semantic and self.unavailable is not None:
            self.layer3_not_run = self.unavailable
        elif semantic and self._backend is not None:
            semantic = self._within_limits(path)
            if not semantic:
                self.layer3_not_run = "Layer 3 limit; later files had Layers 1-2 only"
        verdict = super().scan_file(path, allow_scripts=allow_scripts, semantic=semantic)
        if any(f.category == "semantic_error" for f in verdict.flags):
            self.layer3_not_run = self.layer3_not_run or "the Layer 3 analysis failed"
        return verdict

    def _within_limits(self, path: Path) -> bool:
        self._files += 1
        try:
            self._bytes += path.stat().st_size
        except OSError:
            pass  # reported by the scan itself
        return (
            self._files <= self._limits.max_semantic_files
            and self._bytes <= self._limits.max_semantic_bytes
        )


def layer3_gap(scanner: object) -> str | None:
    """Why Layer 3 missed files, if this scanner keeps track of that."""
    return scanner.layer3_not_run if isinstance(scanner, InstallScanner) else None


def incomplete_line(reason: str) -> str:
    return f"INCOMPLETE: Layer 3 did not check every file ({reason}); this is not a clean result"
