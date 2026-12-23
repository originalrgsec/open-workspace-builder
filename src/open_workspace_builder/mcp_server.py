"""MCP server exposing OWB security scan, dep audit, and license audit tools.

Requires the ``mcp`` optional dependency: ``uv pip install open-workspace-builder[mcp]``
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    FastMCP = None  # type: ignore[assignment,misc]

# Token estimate per item for L3 semantic analysis (configurable)
L3_TOKENS_PER_ITEM = 2000

# Files of other types named in one answer; the rest are counted
MAX_NAMED_FILES = 200

# Batch confirmation threshold
BATCH_CONFIRM_THRESHOLD = 10


def _require_mcp() -> None:
    """Raise a clear error if the mcp extra is not installed."""
    if FastMCP is None:
        raise ImportError(
            "The MCP server requires the 'mcp' package. "
            "Install it with: uv pip install open-workspace-builder[mcp]"
        )


# ── Response helpers ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class ConfirmationRequired:
    """Structured response requesting user confirmation before proceeding."""

    requires_confirmation: bool
    message: str
    action: str
    parameters: dict[str, Any] = field(default_factory=dict)


def _confirmation_response(message: str, action: str, **params: Any) -> dict[str, Any]:
    """Build a confirmation-required response dict."""
    return asdict(
        ConfirmationRequired(
            requires_confirmation=True,
            message=message,
            action=action,
            parameters=params,
        )
    )


# ── Serializers ──────────────────────────────────────────────────────────


def _serialize_scan_verdict(verdict: Any) -> dict[str, Any]:
    """Serialize a ScanVerdict to a JSON-compatible dict."""
    return {
        "file_path": verdict.file_path,
        "verdict": verdict.verdict,
        "flags": [
            {
                "category": f.category,
                "severity": f.severity,
                "evidence": f.evidence,
                "description": f.description,
                "line_number": f.line_number,
                "layer": f.layer,
            }
            for f in verdict.flags
        ],
    }


def _serialize_scan_report(report: Any) -> dict[str, Any]:
    """Serialize a ScanReport to a JSON-compatible dict."""
    from open_workspace_builder.security.enumerate import display_name

    unopened = list(report.out_of_scope_files)
    return {
        "directory": report.directory,
        "verdicts": [_serialize_scan_verdict(v) for v in report.verdicts],
        "summary": dict(report.summary),
        "files_checked": report.files_checked,
        "out_of_scope": report.out_of_scope,
        "out_of_scope_files": [display_name(p) for p in unopened[:MAX_NAMED_FILES]],
        "out_of_scope_not_named": max(0, len(unopened) - MAX_NAMED_FILES),
        "skipped": [{"path": s.path, "reason": s.reason} for s in report.skipped],
    }


def _serialize_audit_report(report: Any) -> dict[str, Any]:
    """Serialize a FullAuditReport to a JSON-compatible dict."""
    vuln = report.vuln_report
    gd = report.guarddog_report
    return {
        "vulnerabilities": {
            "findings": [
                {
                    "package": f.package,
                    "installed_version": f.installed_version,
                    "vuln_id": f.vuln_id,
                    "fix_version": f.fix_version,
                    "description": f.description,
                }
                for f in vuln.findings
            ],
            "skipped": list(vuln.skipped),
            "fix_suggestions": list(vuln.fix_suggestions),
        },
        "guarddog": {
            "flagged": [
                {
                    "package": f.package,
                    "rule_name": f.rule_name,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "evidence": f.evidence,
                }
                for f in gd.flagged
            ],
            "clean": list(gd.clean),
            "ratings": list(gd.ratings),
        },
        "failed": list(report.failed),
        "not_run": list(report.not_run),
        "not_looked_up": list(report.not_looked_up),
    }


def _audit_result(report: Any, extra: dict[str, Any]) -> Any:
    """Serialize an audit. It is an error if a lookup failed or GuardDog is missing."""
    result = {**_serialize_audit_report(report), **extra}
    if report.failed or report.guarddog_report.not_run:
        return _error_result(result)
    return result


# ── Server factory ───────────────────────────────────────────────────────


def create_server() -> FastMCP:
    """Create and configure the OWB MCP server with all tools registered."""
    _require_mcp()

    mcp = FastMCP("owb", instructions="Open Workspace Builder security and audit tools")

    @mcp.tool()
    def owb_security_scan(
        path: str,
        layers: list[int] | None = None,
        include_sca: bool = False,
        include_sast: bool = False,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        """Scan files for security issues using OWB's multi-layer scanner.

        Layers: 1=structural checks, 2=pattern matching, 3=LLM semantic analysis.
        L1+L2 run by default, and L3 if it is configured. L3 costs tokens and needs confirmation.
        If L3 is selected and cannot run, the result is incomplete and not clean.
        """
        from open_workspace_builder.config import (
            layer3_unavailable_reason,
            load_config,
            selected_layers,
        )
        from open_workspace_builder.security.scanner import scan_limits

        config = load_config()
        security_config = config.security
        effective_layers = tuple(layers) if layers else selected_layers(config)
        unavailable = layer3_unavailable_reason(config) if 3 in effective_layers else None
        runs_layer3 = 3 in effective_layers and unavailable is None

        # L3 confirmation gate
        if runs_layer3 and not confirmed:
            target = Path(path)
            item_count = _count_scannable_items(target, scan_limits(security_config))
            token_estimate = item_count * L3_TOKENS_PER_ITEM
            return _confirmation_response(
                message=(
                    f"Layer 3 uses LLM API calls. Scanning {item_count} items "
                    f"will consume approximately {token_estimate} tokens. Proceed?"
                ),
                action="owb_security_scan",
                path=path,
                layers=list(effective_layers),
                include_sca=include_sca,
                include_sast=include_sast,
            )

        # Batch confirmation gate (not for L3, which has its own gate)
        if not runs_layer3:
            target = Path(path)
            item_count = _count_scannable_items(target, scan_limits(security_config))
            if item_count >= BATCH_CONFIRM_THRESHOLD and not confirmed:
                return _confirmation_response(
                    message=(f"Scanning {item_count} items. This may take a moment. Proceed?"),
                    action="owb_security_scan",
                    path=path,
                    layers=list(effective_layers),
                    include_sca=include_sca,
                    include_sast=include_sast,
                )

        from open_workspace_builder.security.scanner import Scanner, is_incomplete

        backend = None
        if runs_layer3:
            from open_workspace_builder.llm.backend import ModelBackend

            backend = ModelBackend(models_config=config.models)
        scanner = Scanner(layers=effective_layers, backend=backend, security_config=security_config)
        target = Path(path)

        if target.is_file():
            verdict = scanner.scan_file(target, allow_scripts=True)
            incomplete = is_incomplete(verdict)
            result: dict[str, Any] = {
                "type": "file_scan",
                **_serialize_scan_verdict(verdict),
            }
        else:
            report = scanner.scan_directory(target)
            result = {"type": "directory_scan", **_serialize_scan_report(report)}
            incomplete = report.incomplete

        incomplete = incomplete or unavailable is not None or not effective_layers
        result["incomplete"] = incomplete
        result["layer3_not_run"] = unavailable
        if incomplete:
            result["error"] = (
                "Some content was not checked, or there was nothing to check. "
                "This is not a clean result."
            )
            if unavailable is not None:
                result["error"] += f" Layer 3 was selected but did not run: {unavailable}."
            if not effective_layers:
                result["error"] += " No layers ran, because security.scanner_layers is empty."

        # Note L3 availability if not used
        if 3 not in effective_layers:
            chosen = layers or security_config.scanner_layers is not None
            result["note"] = (
                f"Layer 3 (LLM semantic analysis) is not {'selected' if chosen else 'configured'}"
                " and did not run. "
                "Pass layers=[1,2,3] and confirmed=true to enable it."
            )

        return _error_result(result) if incomplete else result

    @mcp.tool()
    def owb_audit_deps(
        project_path: str = ".",
        deep: bool = False,
        fix: bool = False,
    ) -> dict[str, Any]:
        """Audit installed Python dependencies for known vulnerabilities.

        Uses pip-audit (Layer A) and optionally guarddog (Layer B with deep=true).
        """
        from open_workspace_builder.security.dep_audit import run_full_audit

        report = run_full_audit(deep=deep, fix=fix)
        return _audit_result(report, {"type": "dep_audit", "project_path": project_path})

    @mcp.tool()
    def owb_audit_package(
        package_name: str,
        version: str | None = None,
        ecosystem: str = "pypi",
    ) -> dict[str, Any]:
        """Audit a single package for vulnerabilities and malicious code.

        Runs pip-audit + guarddog against the named package.
        """
        from open_workspace_builder.security.dep_audit import audit_single_package

        report = audit_single_package(package_name, version)
        return _audit_result(
            report,
            {
                "type": "package_audit",
                "package_name": package_name,
                "version": version,
                "ecosystem": ecosystem,
            },
        )

    @mcp.tool()
    def owb_audit_licenses(
        project_path: str = ".",
    ) -> dict[str, Any]:
        """Audit installed dependency licenses against the OWB allowed-licenses policy."""
        try:
            from open_workspace_builder.security.license_audit import (
                audit_licenses,
                format_license_report,
            )
        except ImportError:
            return {
                "type": "license_audit",
                "error": (
                    "License audit module not available. "
                    "Ensure the S068 license audit feature is installed."
                ),
            }

        policy_path = _find_policy_file(project_path)
        if policy_path is None:
            return {
                "type": "license_audit",
                "error": (
                    "License policy file (allowed-licenses.md) not found. "
                    "Searched content/policies/ and Obsidian/code/."
                ),
            }

        report = audit_licenses(policy_path)
        return format_license_report(report)

    return mcp


# ── Utility functions ────────────────────────────────────────────────────


def _error_result(result: dict[str, Any]) -> Any:
    """Mark a result as an error for the client, and keep everything in it."""
    import json

    from mcp.types import CallToolResult, TextContent

    return CallToolResult(
        isError=True,
        structuredContent=result,
        content=[TextContent(type="text", text=json.dumps(result, indent=2))],
    )


def _count_scannable_items(target: Path, limits: Any = None) -> int:
    """Count the number of files that would be scanned in a path."""
    if target.is_file():
        return 1
    from open_workspace_builder.security.enumerate import enumerate_files

    return len(enumerate_files(target, limits).files)


def _find_policy_file(project_path: str) -> Path | None:
    """Locate the allowed-licenses.md policy file relative to project path."""
    base = Path(project_path)
    candidates = [
        base / "content" / "policies" / "allowed-licenses.md",
        base / "Obsidian" / "code" / "allowed-licenses.md",
    ]
    # Also try walking up from the project path
    for parent in [base] + list(base.resolve().parents)[:3]:
        candidates.append(parent / "content" / "policies" / "allowed-licenses.md")

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


# ── Entry point ──────────────────────────────────────────────────────────


def run_server() -> None:
    """Start the MCP server (called by ``owb mcp serve``)."""
    _require_mcp()
    server = create_server()
    server.run()
