"""Click CLI: owb group with subcommands for init, diff, migrate, and security."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING, cast

import click

from open_workspace_builder.config import load_config, selected_layers

if TYPE_CHECKING:
    from collections.abc import Sequence

    from open_workspace_builder.config import Config
    from open_workspace_builder.security.sast import SastReport
from open_workspace_builder.engine.builder import WorkspaceBuilder


def _find_content_root() -> Path:
    """Find the package content root (where vendor/ and content/ live).

    Content and vendor directories are co-located with the Python package at
    src/open_workspace_builder/. This works for pip installs, editable installs,
    and git clones because the directories are inside the package itself.
    """
    # Primary: content/ and vendor/ live alongside this file in the package
    package_dir = Path(__file__).resolve().parent
    if (package_dir / "content").is_dir() and (package_dir / "vendor").is_dir():
        return package_dir
    # Fallback: check cwd for development setups with non-standard layouts
    cwd = Path.cwd()
    if (cwd / "content").is_dir() and (cwd / "vendor").is_dir():
        return cwd
    checked = f"{package_dir}, {cwd}"
    raise FileNotFoundError(
        f"Could not find content/ and vendor/ directories. "
        f"Checked: {checked}. "
        f"Run this command from the project root or install the package correctly."
    )


@click.group()
@click.version_option(package_name="open-workspace-builder")
@click.pass_context
def owb(ctx: click.Context) -> None:
    """Scaffold, maintain, and secure AI coding workspaces."""
    from open_workspace_builder.config import _detect_cli_name

    ctx.ensure_object(dict)
    ctx.obj["cli_name"] = _detect_cli_name()


@owb.command()
@click.option(
    "--target",
    "-t",
    default=None,
    type=click.Path(),
    help="Target directory for the built workspace (default: ./output/).",
)
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.option(
    "--dry-run",
    "-n",
    is_flag=True,
    default=False,
    help="Print what would be created without writing anything.",
)
@click.option(
    "--from-vault",
    "from_vault",
    default=None,
    type=click.Path(exists=True),
    help="Generate config from existing vault.",
)
@click.option(
    "--no-wizard",
    is_flag=True,
    default=False,
    help="Skip interactive wizard, use defaults.",
)
@click.pass_context
def init(
    ctx: click.Context,
    target: str | None,
    config_path: str | None,
    dry_run: bool,
    from_vault: str | None,
    no_wizard: bool,
) -> None:
    """Initialize a new AI workspace.

    On first run (no config exists), launches an interactive wizard. Use --no-wizard
    to skip it, --config to provide a pre-written config, or --from-vault to generate
    config from an existing Obsidian vault.
    """
    cli_name = ctx.obj["cli_name"]

    if from_vault is not None:
        from open_workspace_builder.wizard.vault_scan import scan_vault

        config = scan_vault(Path(from_vault), cli_name=cli_name)
    elif config_path is not None:
        config = load_config(config_path, cli_name=cli_name)
    elif no_wizard:
        config = load_config(cli_name=cli_name)
    else:
        # Check if user config already exists
        user_config = Path.home() / f".{cli_name}" / "config.yaml"
        if user_config.exists():
            config = load_config(cli_name=cli_name)
        else:
            from open_workspace_builder.wizard.setup import run_setup_wizard

            config = run_setup_wizard(cli_name=cli_name)

    target_path = Path(target) if target else Path(config.target)
    content_root = _find_content_root()

    builder = WorkspaceBuilder(config, content_root, dry_run=dry_run)
    builder.build(target_path)

    if not dry_run and not no_wizard:
        _prompt_hooks_for_existing_projects(target_path)


def _prompt_hooks_for_existing_projects(workspace_root: Path) -> None:
    """After init, offer to install pre-commit hooks on sibling projects.

    Scans for git repos in the parent directory that lack a
    .pre-commit-config.yaml and prompts the user to install hooks.
    """
    parent = workspace_root.resolve().parent
    candidates: list[Path] = []
    for child in sorted(parent.iterdir()):
        if child == workspace_root.resolve():
            continue
        if (child / ".git").is_dir() and not (child / ".pre-commit-config.yaml").is_file():
            candidates.append(child)

    if not candidates:
        return

    click.echo(f"\nFound {len(candidates)} project(s) without pre-commit hooks:")
    for c in candidates:
        click.echo(f"  {c.name}")

    if not click.confirm("\nInstall pre-commit hooks on these projects?", default=True):
        return

    from open_workspace_builder.security.hooks import generate_precommit_config

    for project in candidates:
        config_path = project / ".pre-commit-config.yaml"
        config_path.write_text(generate_precommit_config(), encoding="utf-8")
        click.echo(f"  Created {project.name}/.pre-commit-config.yaml")


@owb.command()
@click.argument("vault_path", type=click.Path(exists=True))
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write JSON report to file.",
)
@click.pass_context
def diff(
    ctx: click.Context, vault_path: str, config_path: str | None, output_file: str | None
) -> None:
    """Show differences between an existing workspace and the reference state.

    Compares VAULT_PATH against a freshly generated reference workspace and reports files
    that are missing, outdated, or modified. Returns exit code 1 if any gaps are found.
    """
    from open_workspace_builder.engine.differ import (
        diff_report_to_dict,
        diff_workspace,
        format_diff_report,
    )

    config = load_config(config_path, cli_name=ctx.obj["cli_name"])
    content_root = _find_content_root()

    report = diff_workspace(Path(vault_path), config=config, content_root=content_root)
    click.echo(format_diff_report(report))

    if output_file:
        Path(output_file).write_text(
            json.dumps(diff_report_to_dict(report), indent=2) + "\n",
            encoding="utf-8",
        )
        click.echo(f"\nReport written to {output_file}")

    has_gaps = any(report.summary.get(k, 0) > 0 for k in ("missing", "outdated", "modified"))
    sys.exit(1 if has_gaps else 0)


@owb.command()
@click.argument("vault_path", type=click.Path(exists=True))
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.option(
    "--accept-all",
    is_flag=True,
    default=False,
    help="Accept all clean files without prompting (batch mode).",
)
@click.option(
    "--dry-run",
    "-n",
    is_flag=True,
    default=False,
    help="Show what would happen without writing files.",
)
@click.pass_context
def migrate(
    ctx: click.Context,
    vault_path: str,
    config_path: str | None,
    accept_all: bool,
    dry_run: bool,
) -> None:
    """Migrate an existing workspace to the latest reference state.

    Reviews each changed file interactively. Use --accept-all for batch mode.
    Files that fail security scanning are blocked. Returns exit code 2 if any
    files are blocked by security, and 1 if Layer 3 is configured but did not
    check every file.
    """
    from open_workspace_builder.engine.migrator import (
        format_migrate_report,
        migrate_workspace,
    )

    config = load_config(config_path, cli_name=ctx.obj["cli_name"])
    content_root = _find_content_root()

    _announce_layer3(config)
    report = migrate_workspace(
        Path(vault_path),
        config=config,
        content_root=content_root,
        accept_all=accept_all,
        dry_run=dry_run,
    )
    click.echo(format_migrate_report(report))

    has_blocked = report.summary.get("blocked", 0) > 0
    if not has_blocked and report.layer3_not_run is not None:
        sys.exit(1)
    sys.exit(2 if has_blocked else 0)


@owb.command("update")
@click.argument("source")
@click.option(
    "--accept-all",
    is_flag=True,
    default=False,
    help="Auto-accept all non-flagged files (batch mode).",
)
@click.option(
    "--dry-run",
    "-n",
    is_flag=True,
    default=False,
    help="Fetch and scan but do not write any files.",
)
@click.pass_context
def update_source(
    ctx: click.Context,
    source: str,
    accept_all: bool,
    dry_run: bool,
) -> None:
    """Fetch latest content from SOURCE and selectively apply updates.

    Runs the multi-source update pipeline: clone/fetch, discover files,
    per-file security scan, repo-level audit, then accept/reject per file.
    Use --accept-all to auto-accept files that pass scanning. Returns exit
    code 1 if Layer 3 is configured but did not check every file.
    """
    from open_workspace_builder.security.install_scan import InstallScanner, incomplete_line
    from open_workspace_builder.sources.audit import RepoAuditor
    from open_workspace_builder.sources.discovery import SourceConfig, SourceDiscovery
    from open_workspace_builder.sources.updater import SourceUpdater

    config = load_config(cli_name=ctx.obj["cli_name"])

    if source not in config.sources.entries:
        click.echo(f"Error: source {source!r} not found in config.")
        click.echo(f"Available sources: {', '.join(config.sources.entries.keys()) or '(none)'}")
        sys.exit(1)

    entry = config.sources.entries[source]
    source_cfg = SourceConfig(
        name=source,
        repo_url=entry.repo_url,
        pin=entry.pin,
        discovery_method=entry.discovery_method,
        patterns=entry.patterns,
        exclude=entry.exclude,
    )

    _announce_layer3(config)
    scanner = InstallScanner(config)
    discovery = SourceDiscovery([source_cfg])
    auditor = RepoAuditor(scanner)

    content_root = _find_content_root()
    vendor_dir = content_root / "vendor" / source

    def _prompt(rel_path: str, verdict: object) -> str:
        click.echo(f"\n--- {rel_path} ---")
        if verdict is not None and hasattr(verdict, "verdict"):
            icon = {"clean": "OK", "flagged": "WARN", "malicious": "FAIL"}
            click.echo(f"Security: [{icon.get(verdict.verdict, '??')}] {verdict.verdict}")
        while True:
            choice = (
                click.prompt("[a]ccept / [r]eject / [q]uit", type=str, default="r").lower().strip()
            )
            if choice in ("a", "r", "q"):
                return choice

    prompt_fn = None if accept_all else _prompt
    updater = SourceUpdater(config, scanner, discovery, auditor)

    try:
        summary = updater.update(
            source,
            interactive=not accept_all,
            prompt_fn=prompt_fn,
            dry_run=dry_run,
            vendor_dir=vendor_dir,
        )
    except Exception as exc:
        click.echo(f"Error during update: {exc}")
        sys.exit(1)

    if summary.audit_verdict == "block":
        click.echo(f"\n[BLOCKED] Repo audit blocked source {source!r}.")
        for path in summary.files_blocked:
            click.echo(f"  - {path}")
        if scanner.layer3_not_run is not None:
            click.echo(incomplete_line(scanner.layer3_not_run))
        sys.exit(2)

    accepted = len(summary.files_accepted)
    rejected = len(summary.files_rejected)
    blocked = len(summary.files_blocked)
    warned = len(summary.files_warned)
    click.echo(
        f"\nUpdate complete: {accepted} accepted, {rejected} rejected, "
        f"{blocked} blocked, {warned} warned"
    )
    if scanner.layer3_not_run is not None:
        click.echo(incomplete_line(scanner.layer3_not_run))
        sys.exit(1)


@owb.group()
def ecc() -> None:
    """Manage ECC catalog installation."""


@ecc.command()
@click.option(
    "--accept-all",
    is_flag=True,
    default=False,
    help="Auto-accept all non-flagged files (batch mode).",
)
@click.option(
    "--dry-run",
    "-n",
    is_flag=True,
    default=False,
    help="Fetch and scan but do not write any files.",
)
@click.pass_context
def update(ctx: click.Context, accept_all: bool, dry_run: bool) -> None:
    """Fetch latest upstream ECC content and selectively apply updates.

    Diffs the upstream Everything Code Catalog against your vendored copy,
    runs the security scanner on changed files, and lets you accept or reject each
    update. Use --accept-all to auto-accept files that pass scanning. Returns
    exit code 1 if Layer 3 is configured but did not check every file. For the
    trusted ECC repository only Layer 1 runs.
    """
    from open_workspace_builder.config import SecurityConfig
    from open_workspace_builder.engine.ecc_update import (
        FileReview,
        is_trusted_upstream,
        run_update,
    )
    from open_workspace_builder.security.install_scan import InstallScanner, incomplete_line
    from open_workspace_builder.security.reputation import FlagEvent, ReputationLedger

    content_root = _find_content_root()
    vendor_dir = content_root / "vendor" / "ecc"

    if not vendor_dir.exists():
        click.echo("Error: vendor/ecc/ not found.")
        sys.exit(1)

    def _interactive_prompt(review: FileReview) -> str:
        d = review.diff
        click.echo(f"\n--- {d.relative_path} [{d.category}] ---")
        if d.unified_diff:
            click.echo(d.unified_diff)

        if review.verdict is not None and hasattr(review.verdict, "verdict"):
            v = review.verdict
            icon = {"clean": "OK", "flagged": "WARN", "malicious": "FAIL"}
            click.echo(f"Security: [{icon.get(v.verdict, '??')}] {v.verdict}")
            if hasattr(v, "flags"):
                for f in v.flags:
                    click.echo(f"  [{f.severity}] {f.category}: {f.description}")

        while True:
            choice = (
                click.prompt(
                    "[a]ccept / [r]eject / [d]etail / [q]uit",
                    type=str,
                    default="r",
                )
                .lower()
                .strip()
            )
            if choice == "d":
                click.echo(f"\n=== Full content of {d.relative_path} ===")
                continue
            if choice in ("a", "r", "q"):
                return choice

    prompt_fn = None if accept_all else _interactive_prompt

    config = load_config(cli_name=ctx.obj["cli_name"])
    # The config can take trust away. It cannot add a source that skips layers.
    configured = config.security.trusted_upstream_urls or ()  # an empty key gives None
    trusted_urls = tuple(u for u in SecurityConfig().trusted_upstream_urls if u in configured)
    scanner = None
    if is_trusted_upstream(vendor_dir, trusted_urls):
        click.echo("Trusted source: only Layer 1 runs. Layers 2 and 3 did not run on these files.")
    else:
        _announce_layer3(config)
        scanner = InstallScanner(config)

    try:
        results = run_update(
            vendor_dir,
            dry_run=dry_run,
            accept_all=accept_all,
            prompt_fn=prompt_fn,
            scanner=scanner,
            trusted_upstream_urls=trusted_urls,
        )
    except Exception as exc:
        click.echo(f"Error during update: {exc}")
        sys.exit(1)

    ledger = ReputationLedger()
    for r in results:
        if r.action == "blocked":
            event = FlagEvent.now(
                source="ecc",
                file_path=r.relative_path,
                flag_category="security_scan",
                severity="warning" if r.not_analyzed else "critical",
                disposition="unreviewed" if r.not_analyzed else "confirmed_malicious",
                details="; ".join(r.flag_details or []),
            )
            ledger.record_event(event)
        elif r.warnings:
            event = FlagEvent.now(
                source="ecc",
                file_path=r.relative_path,
                flag_category="security_scan",
                severity="warning",
                disposition="flagged",
                details="; ".join(r.warnings),
            )
            ledger.record_event(event)
            click.echo(f"  [WARN] {r.relative_path}: {'; '.join(r.warnings)}")

    if ledger.check_threshold("ecc"):
        click.echo(
            "\n[WARNING] ECC source has exceeded the malicious flag threshold.\n"
            "Recommendation: drop this upstream and freeze on current vendored copy."
        )

    accepted = sum(1 for r in results if r.action == "accepted")
    rejected = sum(1 for r in results if r.action == "rejected")
    blocked = sum(1 for r in results if r.action == "blocked")
    warned = sum(1 for r in results if r.warnings and r.action == "accepted")
    click.echo(
        f"\nUpdate complete: {accepted} accepted, {rejected} rejected, "
        f"{blocked} blocked, {warned} warned"
    )
    if scanner is not None and scanner.layer3_not_run is not None:
        click.echo(incomplete_line(scanner.layer3_not_run))
        sys.exit(1)


@ecc.command()
def status() -> None:
    """Display current ECC status: pinned commit, flag history, recent updates."""
    from open_workspace_builder.engine.ecc_update import get_status

    content_root = _find_content_root()
    vendor_dir = content_root / "vendor" / "ecc"

    if not vendor_dir.exists():
        click.echo("Error: vendor/ecc/ not found.")
        sys.exit(1)

    info = get_status(vendor_dir)

    click.echo("=== ECC Status ===")
    click.echo(f"  Repo URL:     {info['repo_url']}")
    click.echo(f"  Pinned commit: {info['commit_hash']}")
    click.echo(f"  Last fetch:    {info['fetch_date']}")

    if info["flag_history"]:
        click.echo(f"\n  Flag history ({len(info['flag_history'])} events):")
        for event in info["flag_history"]:
            click.echo(
                f"    [{event['severity']}] {event['file_path']} "
                f"— {event['disposition']} ({event['timestamp']})"
            )
    else:
        click.echo("\n  No flag history for ECC source.")

    if info["recent_updates"]:
        click.echo(f"\n  Recent updates ({len(info['recent_updates'])}):")
        for entry in info["recent_updates"]:
            accepted = len(entry.get("files_accepted", []))
            rejected = len(entry.get("files_rejected", []))
            blocked = len(entry.get("files_blocked", []))
            click.echo(
                f"    {entry.get('timestamp', '?')} — "
                f"{accepted} accepted, {rejected} rejected, {blocked} blocked"
            )
    else:
        click.echo("\n  No update history.")


@owb.group()
def security() -> None:
    """Security scanning and analysis commands."""


@security.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--layers",
    default=None,
    help="Comma-separated layer numbers to run (default: from config; otherwise 1,2, and 3 if a model is configured).",
)
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write JSON report to file.",
)
@click.option(
    "--sca",
    is_flag=True,
    default=False,
    help="Run SCA (pip-audit + GuardDog) on discovered dependencies.",
)
@click.option(
    "--sast",
    is_flag=True,
    default=False,
    help="Run SAST (Semgrep) on source code.",
)
@click.option(
    "--correlate",
    is_flag=True,
    default=False,
    help="Run cross-file correlation analysis on directories (requires Layer 3).",
)
@click.option(
    "--secrets",
    is_flag=True,
    default=False,
    help="Run secrets scanning (gitleaks/ggshield) on the target path.",
)
@click.option(
    "--trivy",
    is_flag=True,
    default=False,
    help="Run Trivy multi-ecosystem vulnerability scan.",
)
@click.option(
    "--all",
    "run_all",
    is_flag=True,
    default=False,
    help="Enable all scanners (three-layer + SCA + SAST + secrets + trivy).",
)
@click.option(
    "--emit-sbom",
    "emit_sbom",
    default=None,
    type=click.Path(),
    help="Write a CycloneDX 1.6 SBOM for the workspace extension surface to this path (S107a).",
)
@click.option(
    "--skill-quarantine",
    "skill_quarantine",
    is_flag=True,
    default=False,
    help="Enable AI extension quarantine gate (S107c). Flags skills/agents/MCP added inside the last 7 days. Opt-in until a future deprecation cycle flips the default.",
)
@click.pass_context
def scan(
    ctx: click.Context,
    path: str,
    layers: str | None,
    config_path: str | None,
    output_file: str | None,
    sca: bool,
    sast: bool,
    correlate: bool,
    secrets: bool,
    trivy: bool,
    run_all: bool,
    emit_sbom: str | None,
    skill_quarantine: bool,
) -> None:
    """Scan a file or directory for security issues.

    Runs a three-layer scanner: structural validation, pattern matching, and
    (optionally) semantic analysis via LLM. Use --layers to select which
    layers to run. Use --sca for dependency scanning, --sast for Semgrep
    static analysis, --correlate for cross-file correlation, and --all to
    enable all scanners at once.

    A directory is scanned with everything below it: markdown, scripts and
    package.json, including inside node_modules.

    Exit codes: 0 when everything was checked and is clean, 2 when any issue
    is found, 1 when nothing was found to check or something was not checked.
    That includes Layer 3 when the config enables it and it cannot run.
    """
    from open_workspace_builder.security.enumerate import display_name
    from open_workspace_builder.security.scanner import Scanner, has_finding, is_incomplete

    config = load_config(config_path, cli_name=ctx.obj.get("cli_name"))
    layer_nums = (
        tuple(int(x.strip()) for x in layers.split(",") if x.strip())
        if layers is not None
        else None
    )

    # Resolve SCA/SAST/Secrets from flags, --all, or config defaults
    run_sca = run_all or sca or config.security.sca_enabled
    run_sast = run_all or sast or config.security.sast_enabled
    run_secrets = secrets or run_all or config.security.secrets_enabled

    # Construct ModelBackend for Layer 3 if requested.
    backend = None
    unavailable: str | None = None
    effective_layers = layer_nums if layer_nums is not None else selected_layers(config)
    if 3 in effective_layers:
        from open_workspace_builder.config import layer3_unavailable_reason

        unavailable = layer3_unavailable_reason(config)
        if unavailable is None:
            from open_workspace_builder.llm.backend import ModelBackend

            backend = ModelBackend(models_config=config.models)
        elif layer_nums is not None:
            # Explicitly requested on the command line: refuse to report a
            # verdict that silently omits the requested layer.
            raise click.UsageError(f"Layer 3 requested but unavailable: {unavailable}")
        else:
            _warn_layer3_missing(unavailable)
    elif layer_nums is None and config.security.scanner_layers is None:
        click.echo(_LAYER3_NOT_CONFIGURED, err=True)

    try:
        scanner = Scanner(layers=effective_layers, backend=backend, security_config=config.security)
    except ValueError as exc:
        raise click.UsageError(str(exc)) from exc

    target = Path(path)
    if target.is_file():
        verdict = scanner.scan_file(target, allow_scripts=True)
        incomplete = is_incomplete(verdict) or scanner.semantic_missing
        report_data: dict = {
            "file": verdict.file_path,
            "incomplete": incomplete,
            "layer3_not_run": unavailable,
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
        _print_verdict(verdict.file_path, verdict.verdict, len(verdict.flags))
        has_issues = has_finding(verdict)
    else:
        report = scanner.scan_package(target) if correlate else scanner.scan_directory(target)
        report_data = {
            "directory": report.directory,
            "summary": report.summary,
            "files_checked": report.files_checked,
            "out_of_scope": report.out_of_scope,
            "out_of_scope_files": list(report.out_of_scope_files),
            "incomplete": report.incomplete,
            "layer3_not_run": unavailable,
            "skipped": [{"path": s.path, "reason": s.reason} for s in report.skipped],
            "linked": [{"path": s.path, "reason": s.reason} for s in report.linked],
            "verdicts": [
                {
                    "file": v.file_path,
                    "verdict": v.verdict,
                    "flags": [
                        {
                            "category": f.category,
                            "severity": f.severity,
                            "evidence": f.evidence,
                            "description": f.description,
                            "line_number": f.line_number,
                            "layer": f.layer,
                        }
                        for f in v.flags
                    ],
                }
                for v in report.verdicts
            ],
        }
        for v in report.verdicts:
            _print_verdict(v.file_path, v.verdict, len(v.flags))
        click.echo(f"\nSummary: {report.summary}")
        click.echo(
            f"Checked {report.files_checked} file(s); {report.out_of_scope} of other types "
            f"not checked; {len(report.linked)} link(s) inside the folder; "
            f"{len(report.skipped)} skipped"
        )
        for name in report.out_of_scope_files:
            click.echo(f"  NOT CHECKED {display_name(name)}")
        for skipped in report.skipped:
            click.echo(f"  SKIPPED {skipped.path}: {skipped.reason}")
        incomplete = report.incomplete
        if report.files_checked == 0:
            click.echo(
                "ERROR: nothing to check in this folder; this is not a clean result", err=True
            )
        has_issues = any(has_finding(v) for v in report.verdicts)

    if not effective_layers:
        incomplete = report_data["incomplete"] = True
        click.echo(
            "ERROR: no layers ran, because security.scanner_layers is empty; "
            "this is not a clean result",
            err=True,
        )

    # SCA scanning
    if run_sca:
        sca_data = _run_sca_scan(target)
        report_data["sca"] = sca_data
        if sca_data.get("vulnerabilities") or sca_data.get("guarddog_flagged"):
            has_issues = True

    # SAST scanning
    if run_sast:
        sast_data = _run_sast_scan(target)
        report_data["sast"] = sast_data
        if any(f.get("severity") == "ERROR" for f in sast_data.get("findings", [])):
            has_issues = True

    # Secrets scanning
    if run_secrets:
        secrets_data = _run_secrets_scan(target, config)
        report_data["secrets"] = secrets_data
        if secrets_data.get("findings"):
            has_issues = True

    # Trivy scanning
    run_trivy = trivy or run_all or config.security.trivy_enabled
    if run_trivy:
        trivy_data = _run_trivy_scan(target)
        report_data["trivy"] = trivy_data
        if trivy_data.get("findings"):
            has_issues = True

    if any(report_data.get(name, {}).get("failed") for name in ("sca", "sast", "secrets", "trivy")):
        incomplete = report_data["incomplete"] = True

    if output_file:
        Path(output_file).write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")
        click.echo(f"Report written to {output_file}")

    # S107c: optional skill quarantine gate (default off).
    if skill_quarantine and target.is_dir():
        from open_workspace_builder.security.gate import _check_skill_quarantine

        gate_check = _check_skill_quarantine(target, days=7)
        report_data["skill_quarantine"] = {
            "passed": gate_check.passed,
            "details": gate_check.details,
        }
        if not gate_check.passed:
            click.echo(f"skill-quarantine: {gate_check.details}", err=True)
            has_issues = True

    # S107a: optional SBOM emission alongside the scan report.
    if emit_sbom:
        from open_workspace_builder.sbom.builder import build_bom, serialize_bom
        from open_workspace_builder.sbom.discover import discover_components

        if target.is_dir():
            components = discover_components(target)
            wrapped = build_bom(components)
            Path(emit_sbom).write_text(serialize_bom(wrapped) + "\n", encoding="utf-8")
            click.echo(f"SBOM written to {emit_sbom}")
        else:
            click.echo(
                f"--emit-sbom requires a directory target; skipping (got file: {target})",
                err=True,
            )

    if has_issues:
        sys.exit(2)
    if incomplete:
        click.echo("INCOMPLETE: some content was not checked; this is not a clean result", err=True)
        sys.exit(1)
    sys.exit(0)


_MAX_LISTED = 20


def _print_unchecked(label: str, reasons: Sequence[str]) -> None:
    """Name what a tool did not check, and why."""
    from open_workspace_builder.security.tool_errors import one_line

    for reason in reasons[:_MAX_LISTED]:
        click.echo(f"  {label}: {one_line(reason, 500)}")
    if len(reasons) > _MAX_LISTED:
        click.echo(f"  {label}: {len(reasons) - _MAX_LISTED} more, all named in the JSON report")


def _unchecked(failed: Sequence[str] = (), not_run: Sequence[str] = ()) -> dict[str, list[str]]:
    """Print what an extra scanner did not check, and return its report keys."""
    _print_unchecked("NOT CHECKED", failed)
    _print_unchecked("not run", not_run)
    return {"failed": list(failed), "not_run": list(not_run)}


def _run_sca_scan(target: Path) -> dict:
    """Run SCA scanning on discovered dependencies and return JSON-compatible dict."""
    from open_workspace_builder.security.dep_audit import (
        FullAuditReport,
        GuardDogReport,
        _audit_single_vuln,
        audit_single_package,
    )
    from open_workspace_builder.security.dep_discovery import discover_dependencies, discover_pins

    packages = discover_dependencies(target)
    pins = discover_pins(target)
    if not packages:
        click.echo("\n--- SCA: No dependencies discovered ---")
        return {"vulnerabilities": [], "guarddog_flagged": [], "packages_scanned": []}

    click.echo(f"\n--- SCA: Scanning {len(packages)} discovered dependencies ---")

    all_vulns: list[dict] = []
    all_flagged: list[dict] = []
    scanned: list[str] = []
    looked_up = guarddog_clean = 0
    failed: list[str] = []
    not_run: list[str] = []
    not_looked_up: list[str] = []
    ratings: list[str] = []

    for pkg in packages:
        try:
            first, *others = pins.get(pkg) or [None]
            report = audit_single_package(pkg, first)
            guarddog = report.guarddog_report
            reports = [report]
            for version in others:
                extra = _audit_single_vuln(pkg, version)
                reports.append(FullAuditReport(extra, GuardDogReport(flagged=(), clean=())))
            for r in reports:
                failed.extend(r.failed)
                not_looked_up.extend(r.not_looked_up)
                not_run.extend(reason for reason in r.not_run if reason not in not_run)
            vulns_known = not any(
                r.vuln_report.failed or r.vuln_report.not_looked_up or r.vuln_report.not_run
                for r in reports
            )
            looked_up += vulns_known
            guarddog_clean += bool(guarddog.clean)
            ratings.extend(guarddog.ratings)
            if vulns_known or guarddog.clean or guarddog.flagged or guarddog.ratings:
                scanned.append(pkg)
            for f in (f for r in reports for f in r.vuln_report.findings):
                all_vulns.append(
                    {
                        "package": f.package,
                        "installed_version": f.installed_version,
                        "vuln_id": f.vuln_id,
                        "fix_version": f.fix_version,
                        "description": f.description,
                    }
                )
            for f in report.guarddog_report.flagged:
                all_flagged.append(
                    {
                        "package": f.package,
                        "rule_name": f.rule_name,
                        "severity": f.severity,
                        "file_path": f.file_path,
                        "evidence": f.evidence,
                    }
                )
        except (ImportError, RuntimeError) as exc:
            failed.append(f"{pkg}: {exc}")

    if all_vulns:
        click.echo(f"\n[SCA-VULN] {len(all_vulns)} vulnerabilities found:")
        for v in all_vulns:
            fix_str = f" (fix: {v['fix_version']})" if v.get("fix_version") else ""
            click.echo(f"  {v['package']}  {v['vuln_id']}{fix_str}")
    elif looked_up and not failed:
        click.echo(f"\n[SCA-OK] No known vulnerabilities in {looked_up} dependencies looked up.")

    if all_flagged:
        click.echo(f"\n[SCA-MALWARE] {len(all_flagged)} guarddog findings:")
        for f in all_flagged:
            click.echo(f"  [{f['severity']}] {f['package']} — {f['rule_name']}")
    elif guarddog_clean and not failed:
        click.echo(f"[SCA-OK] GuardDog: {guarddog_clean} packages clean.")

    _print_unchecked("GuardDog rating, not counted as a finding", ratings)
    _print_unchecked("not looked up", not_looked_up)
    return {
        "vulnerabilities": all_vulns,
        "guarddog_flagged": all_flagged,
        "guarddog_ratings": ratings,
        "packages_scanned": scanned,
        "not_looked_up": not_looked_up,
        **_unchecked(failed, not_run),
    }


def _run_sast_scan(target: Path) -> dict:
    """Run SAST scanning via Semgrep and return JSON-compatible dict."""
    from open_workspace_builder.security.sast import run_semgrep

    click.echo(f"\n--- SAST: Running Semgrep on {target} ---")
    try:
        report = cast("SastReport", run_semgrep(target))
    except ImportError:
        return {
            "findings": [],
            "errors": ["semgrep not installed"],
            "rules_run": 0,
            "files_scanned": 0,
            **_unchecked(not_run=["semgrep is not installed"]),
        }
    except RuntimeError as exc:
        return {
            "findings": [],
            "errors": [str(exc)],
            "rules_run": 0,
            "files_scanned": 0,
            **_unchecked(failed=[str(exc)]),
        }

    findings_data = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity,
            "message": f.message,
            "file": f.file,
            "line": f.line,
            "code": f.code,
        }
        for f in report.findings
    ]

    errors_by_severity = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for f in report.findings:
        errors_by_severity[f.severity] = errors_by_severity.get(f.severity, 0) + 1

    if report.findings:
        click.echo(f"\n[SAST] {len(report.findings)} findings:")
        for f in report.findings:
            click.echo(f"  [{f.severity}] {f.rule_id}")
            click.echo(f"    {f.file}:{f.line}")
    elif not report.failed and not report.errors:
        if report.files_scanned:
            click.echo(f"\n[SAST-OK] No findings in {report.files_scanned} file(s).")
        else:
            click.echo("\n[SAST] No files that the Semgrep rules cover.")
    elif not report.failed:
        click.echo("\n[SAST] No findings, but some files were not fully checked.")

    if not report.failed:
        _print_unchecked("not fully checked", report.errors)
    return {
        "findings": findings_data,
        "errors": list(report.errors),
        "rules_run": report.rules_run,
        "files_scanned": report.files_scanned,
        **_unchecked(failed=[report.failed] if report.failed else []),
    }


def _run_secrets_scan(target: Path, config: "Config") -> dict:
    """Run secrets scanning and return JSON-compatible dict."""
    from open_workspace_builder.security.secrets_scanner import (
        IncompleteSecretsScan,
        get_secrets_backend,
    )

    scanner_name = config.security.secrets_scanner
    click.echo(f"\n--- Secrets: Running {scanner_name} on {target} ---")

    backend = get_secrets_backend(scanner_name)
    if not backend.is_available():
        return {
            "findings": [],
            "scanner": scanner_name,
            "error": f"{scanner_name} not available",
            **_unchecked(not_run=[_secrets_unavailable(scanner_name)]),
        }

    try:
        findings, _exit_code = backend.scan_path(target)
        gaps: list[str] = []
    except IncompleteSecretsScan as exc:
        findings, gaps = exc.findings, [str(exc)]
    except RuntimeError as exc:
        return {
            "findings": [],
            "scanner": scanner_name,
            "error": str(exc),
            **_unchecked(failed=[str(exc)]),
        }
    findings_data = [
        {
            "file": f.file,
            "line": f.line,
            "rule_id": f.rule_id,
            "description": f.description,
            "match": f.match,
        }
        for f in findings
    ]

    if findings:
        click.echo(f"\n[SECRETS] {len(findings)} finding(s):")
        for f in findings:
            click.echo(f"  [{f.rule_id}] {f.file}:{f.line} — {f.description}")
    elif not gaps:
        click.echo("\n[SECRETS-OK] No secrets found.")

    return {"findings": findings_data, "scanner": scanner_name, **_unchecked(failed=gaps)}


def _secrets_unavailable(scanner_name: str) -> str:
    if scanner_name == "ggshield":
        return "ggshield is not installed or GITGUARDIAN_API_KEY is not set"
    return f"{scanner_name} is not installed"


def _run_trivy_scan(target: Path) -> dict:
    """Run Trivy scanning and return JSON-compatible dict."""
    from open_workspace_builder.security.trivy import scan_filesystem

    click.echo(f"\n--- Trivy: Scanning {target} ---")
    try:
        result = scan_filesystem(target)
    except ImportError:
        return {
            "findings": [],
            "errors": ["trivy not installed"],
            **_unchecked(not_run=["trivy is not installed"]),
        }
    except RuntimeError as exc:
        return {"findings": [], "errors": [str(exc)], **_unchecked(failed=[str(exc)])}

    findings_data = [
        {
            "vulnerability_id": f.vulnerability_id,
            "package_name": f.package_name,
            "installed_version": f.installed_version,
            "fixed_version": f.fixed_version,
            "severity": f.severity,
            "title": f.title,
            "ecosystem": f.ecosystem,
        }
        for f in result.findings
    ]

    if result.findings:
        click.echo(f"\n[TRIVY] {len(result.findings)} vulnerabilities found:")
        for f in result.findings:
            fix_str = f" (fix: {f.fixed_version})" if f.fixed_version else ""
            click.echo(f"  [{f.severity}] {f.package_name} {f.vulnerability_id}{fix_str}")
    else:
        click.echo("\n[TRIVY-OK] No vulnerabilities found.")

    return {
        "findings": findings_data,
        "trivy_version": result.trivy_version,
        "ecosystems_scanned": list(result.ecosystems_scanned),
        **_unchecked(),
    }


_LAYER3_NOT_CONFIGURED = "Layer 3 (semantic) is not configured; running Layers 1-2."


def _warn_layer3_missing(reason: str) -> None:
    click.echo(
        f"WARNING: Layer 3 (semantic) is enabled in config but will NOT run: {reason}. "
        f"Files are not fully checked without it. To leave Layer 3 out, set "
        f"security.scanner_layers: [1, 2].",
        err=True,
    )


def _announce_layer3(config: Config) -> None:
    """Say before files are installed that Layer 3 will not check them."""
    from open_workspace_builder.config import layer3_unavailable_reason

    if 3 in selected_layers(config):
        unavailable = layer3_unavailable_reason(config)
        if unavailable is not None:
            _warn_layer3_missing(unavailable)
    elif config.security.scanner_layers is None:
        click.echo(_LAYER3_NOT_CONFIGURED, err=True)


def _print_verdict(file_path: str, verdict: str, flag_count: int) -> None:
    """Print a single file verdict line."""
    icon = {"clean": "OK", "flagged": "WARN", "malicious": "FAIL", "error": "ERR"}
    click.echo(f"[{icon.get(verdict, '??')}] {file_path} — {verdict} ({flag_count} flags)")


@security.command("sast")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--config",
    "semgrep_config",
    default="auto",
    help="Semgrep config (auto, p/python, p/owasp-top-ten, or file path).",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json", "sarif"]),
    default="text",
    help="Output format.",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write output to file.",
)
def security_sast(
    path: str,
    semgrep_config: str,
    fmt: str,
    output_file: str | None,
) -> None:
    """Run SAST scan (Semgrep) against source code."""
    from open_workspace_builder.security.sast import run_semgrep

    target = Path(path)

    try:
        result = run_semgrep(target, config=semgrep_config, sarif=(fmt == "sarif"))
    except ImportError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)
    except RuntimeError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)

    if isinstance(result, str):
        output = result
    elif fmt == "json":
        output = json.dumps(
            {
                "findings": [
                    {
                        "rule_id": f.rule_id,
                        "severity": f.severity,
                        "message": f.message,
                        "file": f.file,
                        "line": f.line,
                        "code": f.code,
                    }
                    for f in result.findings
                ],
                "errors": list(result.errors),
                "rules_run": result.rules_run,
                "files_scanned": result.files_scanned,
                "failed": [result.failed] if result.failed else [],
            },
            indent=2,
        )
    else:
        output = _format_sast_text(result)

    if output_file:
        Path(output_file).write_text(output + "\n", encoding="utf-8")
        click.echo(f"Report written to {output_file}")
    else:
        click.echo(output)

    # Exit 2 if any ERROR-severity findings
    if isinstance(result, str):
        return
    if any(f.severity == "ERROR" for f in result.findings):
        sys.exit(2)
    if result.failed:
        click.echo(f"Error: {result.failed}; this is not a clean result", err=True)
        sys.exit(1)


def _format_sast_text(report) -> str:  # noqa: ANN001
    """Format a SastReport as human-readable text."""
    from open_workspace_builder.security.sast import SastReport
    from open_workspace_builder.security.tool_errors import one_line

    if not isinstance(report, SastReport):
        return str(report)

    lines = [
        "=== SAST Scan (Semgrep) ===",
        f"Files scanned: {report.files_scanned}",
        "",
    ]

    counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}
    for f in report.findings:
        severity_tag = f.severity if f.severity in counts else "INFO"
        counts[severity_tag] = counts.get(severity_tag, 0) + 1
        lines.append(f"[{f.severity}] {f.rule_id}")
        lines.append(f"  {f.file}:{f.line}")
        lines.append(f"  {f.message}")
        if f.code:
            lines.append(f"  > {f.code}")
        lines.append("")

    if report.errors:
        lines.append("Not fully checked:")
        lines.extend(f"  {one_line(error, 500)}" for error in report.errors)
        lines.append("")

    lines.append(
        f"Summary: {counts['ERROR']} error, {counts['WARNING']} warning, {counts['INFO']} info"
    )
    return "\n".join(lines)


# ── owb security secrets ────────────────────────────────────────────────────


@security.command("secrets")
@click.argument("path", type=click.Path(exists=True), default=".")
@click.option(
    "--scanner",
    type=click.Choice(["gitleaks", "ggshield"]),
    default=None,
    help="Secrets scanner backend (default: from config or gitleaks).",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format.",
)
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.pass_context
def security_secrets(
    ctx: click.Context,
    path: str,
    scanner: str | None,
    output_format: str,
    config_path: str | None,
) -> None:
    """Scan for hardcoded secrets and credentials."""
    from open_workspace_builder.security.secrets_scanner import (
        IncompleteSecretsScan,
        get_secrets_backend,
    )

    config = load_config(config_path, cli_name=ctx.obj.get("cli_name"))

    # CLI flag > config > default
    scanner_name = scanner or config.security.secrets_scanner

    backend = get_secrets_backend(scanner_name)
    if not backend.is_available():
        click.echo(
            f"Error: {scanner_name} is not available. Install it or choose a different scanner.",
            err=True,
        )
        sys.exit(1)

    target = Path(path)
    try:
        findings, _exit_code = backend.scan_path(target)
        incomplete = False
    except IncompleteSecretsScan as exc:
        findings, incomplete = exc.findings, True
        click.echo(f"Error: {exc}", err=True)
    except RuntimeError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)

    if output_format == "json":
        data = [
            {
                "file": f.file,
                "line": f.line,
                "rule_id": f.rule_id,
                "description": f.description,
                "match": f.match,
            }
            for f in findings
        ]
        click.echo(json.dumps(data, indent=2))
    else:
        if findings:
            click.echo(f"[SECRETS] {len(findings)} finding(s):")
            for f in findings:
                click.echo(f"  [{f.rule_id}] {f.file}:{f.line} — {f.description}")
        elif not incomplete:
            click.echo("[SECRETS-OK] No secrets found.")

    sys.exit(2 if findings else int(incomplete))


# ── owb security trivy ──────────────────────────────────────────────────────


@security.command("trivy")
@click.argument("path", type=click.Path(exists=True), default=".")
@click.option("--severity", default="CRITICAL,HIGH", help="Severity filter (comma-separated).")
@click.option("--json", "json_output", is_flag=True, help="JSON output.")
def security_trivy(path: str, severity: str, json_output: bool) -> None:
    """Scan with Trivy for multi-ecosystem vulnerabilities."""
    from open_workspace_builder.security.trivy import (
        check_version_safety,
        get_version,
        is_available,
        scan_filesystem,
    )

    if not is_available():
        click.echo("Error: Trivy is not installed. Install with: brew install trivy", err=True)
        sys.exit(1)

    version = get_version()
    if version is None:
        click.echo("Error: Could not determine Trivy version.", err=True)
        sys.exit(1)

    is_safe, msg = check_version_safety(version)
    if not is_safe:
        click.echo(f"Error: {msg}", err=True)
        sys.exit(1)

    try:
        result = scan_filesystem(Path(path), severity_filter=severity)
    except (ImportError, RuntimeError) as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(1)

    if json_output:
        data = {
            "findings": [
                {
                    "vulnerability_id": f.vulnerability_id,
                    "package_name": f.package_name,
                    "installed_version": f.installed_version,
                    "fixed_version": f.fixed_version,
                    "severity": f.severity,
                    "title": f.title,
                    "ecosystem": f.ecosystem,
                }
                for f in result.findings
            ],
            "target": result.target,
            "trivy_version": result.trivy_version,
            "ecosystems_scanned": list(result.ecosystems_scanned),
        }
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo(f"=== Trivy Scan ({result.trivy_version}) ===")
        click.echo(f"Target: {result.target}")
        if result.ecosystems_scanned:
            click.echo(f"Ecosystems: {', '.join(result.ecosystems_scanned)}")
        click.echo("")
        if result.findings:
            for f in result.findings:
                fix_str = f" (fix: {f.fixed_version})" if f.fixed_version else ""
                click.echo(
                    f"[{f.severity}] {f.vulnerability_id} — "
                    f"{f.package_name} {f.installed_version}{fix_str}"
                )
                click.echo(f"  {f.title} [{f.ecosystem}]")
            click.echo(f"\n{len(result.findings)} vulnerabilities found.")
        else:
            click.echo("[TRIVY-OK] No vulnerabilities found.")

    has_issues = any(f.severity in ("CRITICAL", "HIGH") for f in result.findings)
    sys.exit(2 if has_issues else 0)


# ── owb security drift ───────────────────────────────────────────────────────


@security.command("drift")
@click.argument("workspace_path", type=click.Path(exists=True), default=".")
@click.option(
    "--update-baseline",
    is_flag=True,
    default=False,
    help="Recompute and store the drift baseline.",
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    default=False,
    help="Output machine-readable JSON.",
)
@click.option(
    "--files",
    "file_glob",
    default=None,
    help="Glob pattern to restrict which files are checked.",
)
@click.option(
    "--baseline",
    "baseline_path",
    default=None,
    type=click.Path(),
    help="Path to baseline file (default: <workspace>/.owb/drift-baseline.json).",
)
def security_drift(
    workspace_path: str,
    update_baseline: bool = False,
    json_output: bool = False,
    file_glob: str | None = None,
    baseline_path: str | None = None,
) -> None:
    """Detect modifications to workspace directive files since last baseline.

    Compares SHA-256 hashes of CLAUDE.md, agent definitions, ECC rules, and
    other directive files against a stored baseline. Reports modified, added,
    and deleted files.

    Exit codes: 0 = no drift, 1 = drift detected, 2 = no baseline exists.
    """
    from open_workspace_builder.security.drift import check_drift
    from open_workspace_builder.security.drift import update_baseline as do_update_baseline

    workspace = Path(workspace_path).resolve()
    bp = Path(baseline_path) if baseline_path else workspace / ".owb" / "drift-baseline.json"

    if update_baseline:
        do_update_baseline(workspace, bp)
        click.echo(f"Baseline updated: {bp}")
        return

    report = check_drift(workspace, bp, file_glob=file_glob)

    if json_output:
        click.echo(report.to_json())
    else:
        _format_drift_report(report)

    if report.exit_code != 0:
        sys.exit(report.exit_code)


def _format_drift_report(report) -> None:  # noqa: ANN001
    """Format a DriftReport as human-readable text."""
    from open_workspace_builder.security.drift import DriftReport

    if not isinstance(report, DriftReport):
        return

    if report.exit_code == 2:
        click.echo("No baseline found. Run 'owb security drift --update-baseline' first.")
        return

    click.echo("Directive Drift Report")
    click.echo("=" * 22)
    if report.baseline_timestamp:
        click.echo(f"Baseline: {report.baseline_timestamp}")
    click.echo()

    for entry in report.modified:
        click.echo(f"MODIFIED  {entry.rel_path}    ({entry.message})")
    for entry in report.added:
        click.echo(f"ADDED     {entry.rel_path}    (not in baseline)")
    for entry in report.deleted:
        click.echo(f"DELETED   {entry.rel_path}    (missing from disk)")
    for entry in report.unchanged:
        click.echo(f"OK        {entry.rel_path}")
    for entry in report.errors:
        click.echo(f"ERROR     {entry.rel_path}    ({entry.message})")

    click.echo()
    click.echo(
        f"Summary: {len(report.modified)} modified, {len(report.added)} added, "
        f"{len(report.deleted)} deleted, {len(report.unchanged)} unchanged"
    )
    if report.errors:
        click.echo(f"  Errors: {len(report.errors)}")


# ── owb security hooks ──────────────────────────────────────────────────────


@security.group()
def hooks() -> None:
    """Pre-commit hook management."""


@hooks.command()
@click.argument("path", type=click.Path(exists=True), default=".")
def install(path: str) -> None:
    """Install pre-commit hooks in the workspace.

    Generates .pre-commit-config.yaml (if missing), runs ``pre-commit install``,
    and executes ``pre-commit run --all-files`` as a validation pass.
    """
    import subprocess

    from open_workspace_builder.security.hooks import (
        generate_precommit_config,
        merge_precommit_config,
        default_hooks,
    )

    workspace = Path(path).resolve()

    # 1. Check pre-commit availability
    try:
        subprocess.run(
            ["pre-commit", "--version"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        click.echo(
            "Error: pre-commit is not installed.\nInstall it with: uv pip install pre-commit",
            err=True,
        )
        sys.exit(1)

    # 2. Generate or merge .pre-commit-config.yaml
    config_path = workspace / ".pre-commit-config.yaml"
    if config_path.is_file():
        existing = config_path.read_text(encoding="utf-8")
        merged = merge_precommit_config(existing, default_hooks())
        config_path.write_text(merged, encoding="utf-8")
        click.echo("Merged OWB hooks into existing .pre-commit-config.yaml")
    else:
        config_path.write_text(generate_precommit_config(), encoding="utf-8")
        click.echo("Created .pre-commit-config.yaml")

    # 3. Run pre-commit install
    result = subprocess.run(
        ["pre-commit", "install"],
        cwd=str(workspace),
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        click.echo(f"pre-commit install failed: {result.stderr}", err=True)
        sys.exit(1)
    click.echo(result.stdout.strip())

    # 4. Run pre-commit run --all-files
    result = subprocess.run(
        ["pre-commit", "run", "--all-files"],
        cwd=str(workspace),
        capture_output=True,
        text=True,
    )
    click.echo(result.stdout.strip())
    if result.returncode != 0:
        click.echo("Some hooks reported issues (see output above).")


@hooks.command("status")
@click.argument("path", type=click.Path(exists=True), default=".")
def hooks_status(path: str) -> None:
    """Show installed hook status."""
    import yaml as _yaml

    workspace = Path(path).resolve()
    config_path = workspace / ".pre-commit-config.yaml"

    if not config_path.is_file():
        click.echo("No .pre-commit-config.yaml found.")
        return

    try:
        parsed = _yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except Exception as exc:
        click.echo(f"Error reading config: {exc}", err=True)
        sys.exit(1)

    repos = parsed.get("repos", [])
    click.echo(f"Pre-commit config: {config_path}")
    click.echo(f"Repos configured: {len(repos)}")
    click.echo()

    for repo in repos:
        click.echo(f"  repo: {repo.get('repo', 'unknown')}")
        click.echo(f"  rev:  {repo.get('rev', 'N/A')}")
        for hook in repo.get("hooks", []):
            hook_id = hook.get("id", "unknown")
            args = hook.get("args", [])
            args_str = f" (args: {args})" if args else ""
            click.echo(f"    - {hook_id}{args_str}")
        click.echo()


# ── owb auth ─────────────────────────────────────────────────────────────────


@owb.group()
@click.pass_context
def auth(ctx: click.Context) -> None:
    """Manage API keys and secrets backends."""
    ctx.ensure_object(dict)


@auth.command("store-key")
@click.option("--backend", "backend_name", default=None, help="Backend to use (env, keyring, age).")
@click.option("--key-name", default="anthropic_api_key", help="Logical key name to store.")
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.pass_context
def store_key(
    ctx: click.Context,
    backend_name: str | None,
    key_name: str,
    config_path: str | None,
) -> None:
    """Store an API key in the configured secrets backend.

    Prompts for the secret value (input is masked). Use --backend to override
    the configured backend. Refuses to store empty values.
    """
    from open_workspace_builder.secrets.factory import get_backend

    config = load_config(config_path, cli_name=ctx.obj.get("cli_name"))
    secrets_cfg = config.secrets
    if backend_name is not None:
        from open_workspace_builder.config import SecretsConfig

        secrets_cfg = SecretsConfig(
            backend=backend_name,
            keyring_service=config.secrets.keyring_service,
        )

    try:
        backend = get_backend(secrets_cfg)
    except (ValueError, ImportError) as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)

    value = click.prompt(f"Enter value for '{key_name}'", hide_input=True)
    if not value or not value.strip():
        click.echo("Error: empty value. Nothing stored.")
        sys.exit(1)

    try:
        backend.set(key_name, value.strip())
    except Exception as exc:
        click.echo(f"Error storing key: {exc}")
        sys.exit(1)

    click.echo(f"Key '{key_name}' stored in {backend.backend_name} backend.")


@auth.command("get-key")
@click.option("--key-name", default="anthropic_api_key", help="Logical key name to retrieve.")
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.pass_context
def get_key(ctx: click.Context, key_name: str, config_path: str | None) -> None:
    """Retrieve and display an API key.

    Warns that sensitive data will be displayed and requires confirmation.
    Uses the configured backend with environment variable fallback.
    """
    from open_workspace_builder.secrets.factory import get_backend
    from open_workspace_builder.secrets.resolver import resolve_key  # noqa: F811

    click.echo("WARNING: This displays sensitive data.")
    if not click.confirm("Display API key?", default=False):
        click.echo("Aborted.")
        return

    config = load_config(config_path, cli_name=ctx.obj.get("cli_name"))
    try:
        backend = get_backend(config.secrets)
    except (ValueError, ImportError):
        backend = None

    try:
        value = resolve_key(key_name, backend)
    except ValueError as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)

    click.echo(value)


@auth.command("status")
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.pass_context
def auth_status(ctx: click.Context, config_path: str | None) -> None:
    """Show secrets backend status, health, and stored keys."""
    import os

    from open_workspace_builder.secrets.factory import get_backend

    config = load_config(config_path, cli_name=ctx.obj.get("cli_name"))
    click.echo(f"Configured backend: {config.secrets.backend}")

    try:
        backend = get_backend(config.secrets)
    except (ValueError, ImportError) as exc:
        click.echo(f"Backend status: UNAVAILABLE ({exc})")
        return

    click.echo("Backend status: available")

    # List stored keys
    try:
        keys = backend.list_keys()
        if keys:
            click.echo(f"Stored keys: {', '.join(keys)}")
        else:
            click.echo("Stored keys: (none)")
    except Exception:
        click.echo("Stored keys: (unable to enumerate)")

    # For env backend, also show which OWB env vars are set (names only)
    if config.secrets.backend == "env":
        _ENV_NAMES = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OWB_API_KEY", "LITELLM_API_KEY")
        present = [k for k in _ENV_NAMES if k in os.environ]
        if present:
            click.echo(f"Environment variables set: {', '.join(present)}")


@auth.command("backends")
def auth_backends() -> None:
    """List all available secrets backends and their status.

    Backends are provided by himitsubako. See https://github.com/originalrgsec/himitsubako
    for full documentation.
    """
    import shutil

    click.echo("Available backends (via himitsubako):\n")

    # env — always available
    click.echo("  env       : available (reads from environment variables)")

    # sops — requires sops + age binaries
    if shutil.which("sops") and shutil.which("age"):
        click.echo("  sops      : available (sops + age found)")
    else:
        missing = []
        if not shutil.which("sops"):
            missing.append("sops")
        if not shutil.which("age"):
            missing.append("age")
        click.echo(f"  sops      : not available (install {', '.join(missing)})")

    # keychain — requires keyring package
    try:
        from himitsubako.backends.keychain import KeychainBackend  # noqa: F401

        click.echo("  keychain  : available")
    except ImportError:
        click.echo("  keychain  : not installed (pip install 'himitsubako[keychain]')")

    # bitwarden — requires bw CLI
    if shutil.which("bw"):
        click.echo("  bitwarden : available (bw CLI found)")
    else:
        click.echo("  bitwarden : not available (install bw CLI: https://bitwarden.com/help/cli/)")


@auth.command("google-store")
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    help="Path to YAML config file.",
)
@click.pass_context
def auth_google_store(ctx: click.Context, config_path: str | None) -> None:
    """Store Google OAuth client credentials (encrypted with age).

    Prompts for client_id and client_secret (input is masked).
    Credentials are encrypted with age and stored in the config directory.
    """
    cli_name = ctx.obj.get("cli_name", "owb")
    config = load_config(config_path, cli_name=cli_name)
    config_dir = config.paths.config_dir

    client_id = click.prompt("Google OAuth client_id", hide_input=True)
    client_secret = click.prompt("Google OAuth client_secret", hide_input=True)

    if not client_id or not client_secret:
        click.echo("Error: client_id and client_secret cannot be empty.")
        sys.exit(1)

    try:
        from open_workspace_builder.auth.google import store_google_credentials

        secrets_file = store_google_credentials(
            client_id=client_id,
            client_secret=client_secret,
            config_dir=config_dir,
            age_key_path=_resolve_age_key_path(),
        )
        click.echo(f"Google OAuth credentials stored at {secrets_file}")
    except (ImportError, FileNotFoundError) as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)


def _resolve_age_key_path() -> str:
    """Resolve the age identity key path for Google OAuth encryption.

    Checks SOPS_AGE_KEY_FILE environment variable first, then falls back
    to the sops/age default location.
    """
    import os

    return os.environ.get("SOPS_AGE_KEY_FILE", "~/.config/sops/age/keys.txt")


@auth.command("google")
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    help="Path to YAML config file.",
)
@click.pass_context
def auth_google(ctx: click.Context, config_path: str | None) -> None:
    """Run Google OAuth flow for Sheets API access.

    Opens a browser for user consent. The resulting token is saved for
    use by 'owb metrics export --format gsheets'.
    """
    cli_name = ctx.obj.get("cli_name", "owb")
    config = load_config(config_path, cli_name=cli_name)

    try:
        from open_workspace_builder.auth.google import run_oauth_flow

        token_path = run_oauth_flow(
            config_dir=config.paths.config_dir,
            age_key_path=_resolve_age_key_path(),
        )
        click.echo(f"Google Sheets OAuth token saved at {token_path}")
    except (ImportError, FileNotFoundError, ValueError) as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)


# ── owb audit ────────────────────────────────────────────────────────────


@owb.group()
def audit() -> None:
    """Dependency supply-chain scanning (pip-audit + GuardDog)."""


@audit.command("deps")
@click.option("--fix", is_flag=True, default=False, help="Include fix-version suggestions.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format (default: text).",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write report to file.",
)
@click.option("--deep", is_flag=True, default=False, help="Also run GuardDog malware scan.")
@click.option(
    "--suppressions",
    default=None,
    type=click.Path(exists=True),
    help="Path to guarddog suppressions YAML.",
)
@click.option("--licenses", is_flag=True, default=False, help="Also run license compliance check.")
@click.option(
    "--policy",
    default=None,
    type=click.Path(exists=True),
    help="Path to allowed-licenses.md (used with --licenses).",
)
def audit_deps(
    fix: bool,
    fmt: str,
    output_file: str | None,
    deep: bool,
    suppressions: str | None,
    licenses: bool,
    policy: str | None,
) -> None:
    """Scan installed dependencies for known vulnerabilities and malicious code.

    By default runs pip-audit (Layer A) only. Use --deep to add GuardDog
    heuristic scanning (Layer B). Use --licenses to include license compliance
    checking. Exit code 0 if clean, 2 if findings, 1 if a check failed.
    """
    from open_workspace_builder.security.dep_audit import run_full_audit

    suppressions_path = Path(suppressions) if suppressions else None

    try:
        report = run_full_audit(deep=deep, fix=fix, suppressions_file=suppressions_path)
    except ImportError as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)
    except RuntimeError as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)

    report_data = _format_full_report(report, include_fix=fix)
    has_findings = bool(report.vuln_report.findings or report.guarddog_report.flagged)

    if fmt == "json":
        click.echo(json.dumps(report_data, indent=2))
    else:
        _print_audit_text(report, include_fix=fix)

    incomplete = bool(report.failed or report.guarddog_report.not_run)
    if licenses and not _run_license_check_inline(policy, fmt):
        incomplete = True

    if output_file:
        Path(output_file).write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")
        click.echo(f"Report written to {output_file}")

    sys.exit(2 if has_findings else 1 if incomplete else 0)


def _run_license_check_inline(policy_flag: str | None, fmt: str) -> bool:
    """Run license check as part of audit deps --licenses. Return False if it failed."""
    from open_workspace_builder.security.license_audit import (
        audit_licenses,
        format_license_report,
        print_license_report,
    )

    policy_path = Path(policy_flag) if policy_flag else _find_policy_file()
    try:
        report = audit_licenses(policy_path)
    except (ValueError, RuntimeError) as exc:
        click.echo(f"License check error: {exc}")
        return False

    if fmt == "json":
        click.echo(json.dumps(format_license_report(report), indent=2))
    else:
        print_license_report(report)
    return True


@audit.command("package")
@click.argument("name")
@click.option("--version", "version", default=None, help="Version to scan.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format (default: text).",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write report to file.",
)
def audit_package(
    name: str,
    version: str | None,
    fmt: str,
    output_file: str | None,
) -> None:
    """Scan a single package for vulnerabilities and malicious code.

    Runs both pip-audit (Layer A) and GuardDog (Layer B) against NAME.
    Use before adding a new dependency or bumping a version.
    """
    from open_workspace_builder.security.dep_audit import audit_single_package

    try:
        report = audit_single_package(name, version=version)
    except (ImportError, RuntimeError) as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)

    report_data = _format_full_report(report, include_fix=False)
    has_findings = bool(report.vuln_report.findings or report.guarddog_report.flagged)

    if fmt == "json":
        click.echo(json.dumps(report_data, indent=2))
    else:
        _print_audit_text(report, include_fix=False)

    if output_file:
        Path(output_file).write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")
        click.echo(f"Report written to {output_file}")

    gd = report.guarddog_report
    incomplete = bool(report.failed or gd.not_run or gd.not_looked_up)
    sys.exit(2 if has_findings else 1 if incomplete else 0)


@audit.command("check-suppressions")
@click.option(
    "--registry",
    default=None,
    type=click.Path(exists=True),
    help="Path to suppressions YAML (default: bundled registry).",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format (default: text).",
)
def check_suppressions(registry: str | None, fmt: str) -> None:
    """Check if suppressed CVEs have upstream fixes available.

    Queries the OSV API for each entry in the suppression registry.
    Exit code 0 = no fixes available (all suppressions still valid).
    Exit code 1 = at least one fix available (action needed).

    An entry marked ``blocked_by`` has a fix that cannot be installed yet. It
    is reported but does not count as action needed until it expires.
    """
    from open_workspace_builder.security.suppression_monitor import (
        check_all_suppressions,
        needs_action,
    )

    registry_path = Path(registry) if registry else None

    try:
        statuses = check_all_suppressions(registry_path)
    except FileNotFoundError as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)

    fixes_available = sum(1 for s in statuses if needs_action(s))

    if fmt == "json":
        data = [
            {
                "cve": s.suppression.cve,
                "package": s.suppression.package,
                "pinned_version": s.suppression.pinned_version,
                "fix_available": s.fix_available,
                "fixed_version": s.fixed_version,
                "current_version": s.current_version,
                "days_suppressed": s.days_suppressed,
                "error": s.error,
                "action_needed": needs_action(s),
                "blocked_by": s.suppression.blocked_by,
                "expires": s.suppression.expires,
            }
            for s in statuses
        ]
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo("CVE Suppression Status Report")
        click.echo("=" * 30)
        for s in statuses:
            pinned = (
                f"pinned {s.suppression.pinned_version}"
                if s.suppression.pinned_version
                else "unpinned"
            )
            if s.fix_available and not needs_action(s):
                status_str = (
                    f"FIX BLOCKED until {s.suppression.expires}: {s.suppression.blocked_by}"
                )
            elif s.fix_available:
                status_str = f"FIX AVAILABLE: {s.fixed_version}"
            elif s.error:
                status_str = f"ERROR: {s.error}"
            else:
                status_str = "NO FIX"
            click.echo(
                f"{s.suppression.cve} | {s.suppression.package} | {pinned} "
                f"| {status_str} | {s.days_suppressed} day(s) suppressed"
            )
            if needs_action(s):
                click.echo(
                    f"  → Action: upgrade {s.suppression.package} to >={s.fixed_version}, "
                    f"remove {s.suppression.ci_flag or s.suppression.cve} from CI"
                )
        click.echo("-" * 30)
        click.echo(f"Summary: {len(statuses)} suppression(s), {fixes_available} fix(es) available")

    sys.exit(1 if fixes_available else 0)


@audit.command("licenses")
@click.option(
    "--policy",
    default=None,
    type=click.Path(exists=True),
    help="Path to allowed-licenses.md policy file.",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format (default: text).",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write report to file.",
)
def audit_licenses_cmd(
    policy: str | None,
    fmt: str,
    output_file: str | None,
) -> None:
    """Check dependency licenses against the allowed-licenses policy.

    Parses the policy file to build allow/conditional/deny lists, then runs
    pip-licenses and classifies each dependency. Exit code: 0 = all pass,
    1 = any fail or unknown, 2 = only conditional findings.
    """
    from open_workspace_builder.security.license_audit import (
        audit_licenses,
        format_license_report,
        print_license_report,
    )

    policy_path = Path(policy) if policy else _find_policy_file()

    try:
        report = audit_licenses(policy_path)
    except (ValueError, RuntimeError) as exc:
        click.echo(f"Error: {exc}")
        sys.exit(1)

    if fmt == "json":
        report_data = format_license_report(report)
        click.echo(json.dumps(report_data, indent=2))
    else:
        print_license_report(report)

    if output_file:
        report_data = format_license_report(report)
        Path(output_file).write_text(json.dumps(report_data, indent=2) + "\n", encoding="utf-8")
        click.echo(f"Report written to {output_file}")

    has_fail = any(f.status in ("fail", "unknown") for f in report.findings)
    has_conditional = any(f.status == "conditional" for f in report.findings)
    if has_fail:
        sys.exit(1)
    elif has_conditional:
        sys.exit(2)
    sys.exit(0)


def _find_policy_file() -> Path:
    """Locate the allowed-licenses policy file relative to content root."""
    # Try common locations
    candidates = [
        Path("content/policies/allowed-licenses.md"),
        Path("Obsidian/code/allowed-licenses.md"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise ValueError(
        "Could not find allowed-licenses.md policy file. Use --policy to specify the path."
    )


@audit.command("pins")
@click.option("--auto-advance", is_flag=True, help="Auto-advance clean candidates")
@click.option(
    "--bypass",
    type=str,
    default=None,
    help="Bypass quarantine for package==version with justification",
)
@click.option("--json", "json_output", is_flag=True, help="JSON output")
def audit_pins(
    auto_advance: bool,
    bypass: str | None,
    json_output: bool,
) -> None:
    """Check pinned dependencies for safe advancement opportunities."""
    from open_workspace_builder.security.quarantine import (
        QuarantineConfig,
        check_pin_advancements,
        record_bypass,
    )

    config = QuarantineConfig()

    # Handle bypass recording
    if bypass:
        if "==" not in bypass:
            click.echo("Error: --bypass must be in the format package==version")
            sys.exit(1)
        pkg, ver = bypass.split("==", 1)
        justification = click.prompt("Justification for bypass")
        record_bypass(pkg, ver, justification, config.bypass_log_path)
        click.echo(f"Recorded bypass for {pkg}=={ver}")
        sys.exit(0)

    # Find uv.lock
    lock_path = Path("uv.lock")
    if not lock_path.exists():
        click.echo("Error: uv.lock not found in current directory.")
        sys.exit(1)

    click.echo("Checking pinned dependencies against PyPI...")
    results = check_pin_advancements(lock_path, config.quarantine_days)

    if json_output:
        output = [
            {
                "package": r.package,
                "current_version": r.current_version,
                "current_publish_date": r.current_publish_date,
                "candidate_version": r.candidate_version,
                "candidate_publish_date": r.candidate_publish_date,
                "scan_passed": r.scan_passed,
            }
            for r in results
        ]
        click.echo(json.dumps(output, indent=2))
    else:
        advanceable = [r for r in results if r.candidate_version]
        current = [r for r in results if not r.candidate_version]

        if advanceable:
            click.echo(f"\nAdvancement candidates ({len(advanceable)}):")
            for r in advanceable:
                click.echo(
                    f"  {r.package}: {r.current_version} -> {r.candidate_version}"
                    f"  (published {r.candidate_publish_date})"
                )
        else:
            click.echo("\nNo advancement candidates found.")

        click.echo(f"\nUp to date ({len(current)}):")
        for r in current:
            pub = f" (published {r.current_publish_date})" if r.current_publish_date else ""
            click.echo(f"  {r.package}: {r.current_version}{pub}")

    if auto_advance and any(r.candidate_version for r in results):
        click.echo("\nAuto-advance is not yet implemented. Update pinned versions manually.")

    sys.exit(0)


def _format_full_report(report: object, *, include_fix: bool) -> dict:
    """Serialize a FullAuditReport to a JSON-compatible dict."""
    vuln = report.vuln_report  # type: ignore[union-attr]
    gd = report.guarddog_report  # type: ignore[union-attr]
    data: dict = {
        "vulnerabilities": [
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
        "guarddog_flagged": [
            {
                "package": f.package,
                "rule_name": f.rule_name,
                "severity": f.severity,
                "file_path": f.file_path,
                "evidence": f.evidence,
            }
            for f in gd.flagged
        ],
        "guarddog_clean": list(gd.clean),
        "guarddog_ratings": list(gd.ratings),
        "failed": list(report.failed),  # type: ignore[union-attr]
        "not_run": list(report.not_run),  # type: ignore[union-attr]
        "not_looked_up": list(report.not_looked_up),  # type: ignore[union-attr]
    }
    if include_fix:
        data["fix_suggestions"] = list(vuln.fix_suggestions)
    return data


def _print_audit_text(report: object, *, include_fix: bool) -> None:
    """Print a FullAuditReport as human-readable text."""
    vuln = report.vuln_report  # type: ignore[union-attr]
    gd = report.guarddog_report  # type: ignore[union-attr]

    if vuln.findings:
        click.echo(f"\n[VULN] {len(vuln.findings)} known vulnerabilities found:")
        for f in vuln.findings:
            fix_str = f" (fix: {f.fix_version})" if f.fix_version else ""
            click.echo(f"  {f.package}=={f.installed_version}  {f.vuln_id}{fix_str}")
            click.echo(f"    {f.description}")
    elif not (vuln.failed or vuln.not_looked_up or vuln.not_run):
        click.echo("\n[OK] No known vulnerabilities found.")

    _print_unchecked("NOT CHECKED", report.failed)  # type: ignore[union-attr]
    _print_unchecked("not run", report.not_run)  # type: ignore[union-attr]
    _print_unchecked("not looked up", report.not_looked_up)  # type: ignore[union-attr]
    if vuln.not_looked_up:
        click.echo("  `owb audit package NAME --version X` looks up an exact version.")
    _print_unchecked("GuardDog rating, not counted as a finding", gd.ratings)

    if include_fix and vuln.fix_suggestions:
        click.echo("\n[FIX] Suggested version pins:")
        for s in vuln.fix_suggestions:
            click.echo(f"  {s}")

    if gd.flagged:
        click.echo(f"\n[MALWARE] {len(gd.flagged)} guarddog findings:")
        for f in gd.flagged:
            click.echo(f"  [{f.severity}] {f.package} — {f.rule_name}")
            click.echo(f"    file: {f.file_path}")
            click.echo(f"    evidence: {f.evidence[:200]}")
    elif gd.clean:
        click.echo(f"\n[OK] GuardDog: {len(gd.clean)} packages clean.")

    unchecked = report.failed or report.not_run or report.not_looked_up  # type: ignore[union-attr]
    if not (vuln.findings or gd.flagged or gd.ratings or unchecked):
        click.echo("\nAll checks passed.")


@audit.command("gate")
@click.argument("package", required=False)
@click.option("--version", "pkg_version", default=None, help="Specific version to check.")
@click.option(
    "--all", "check_all", is_flag=True, help="Check all direct dependencies from pyproject.toml."
)
@click.option("--json", "json_output", is_flag=True, help="JSON output.")
def audit_gate(
    package: str | None,
    pkg_version: str | None,
    check_all: bool,
    json_output: bool,
) -> None:
    """Run full pre-install security gate on a package.

    Executes a 5-check battery: pip-audit, guarddog, oss-health, license,
    and quarantine. Exit code 0 if all pass, 2 if any fail.

    Hook integration: add ``owb audit gate <pkg>`` to your pre-install
    hook (S067 hook infrastructure) to enforce the gate automatically.
    """
    from open_workspace_builder.security.gate import (
        _parse_direct_deps,
        run_gate,
        run_gate_batch,
    )

    if check_all:
        try:
            deps = _parse_direct_deps()
        except FileNotFoundError as exc:
            click.echo(f"Error: {exc}")
            sys.exit(1)

        if not deps:
            click.echo("No direct dependencies found in pyproject.toml.")
            sys.exit(0)

        results = run_gate_batch(deps)
        _display_gate_batch(results, json_output)
        any_failed = any(not r.passed for r in results)
        sys.exit(2 if any_failed else 0)

    if not package:
        click.echo("Error: provide a PACKAGE argument or use --all.")
        sys.exit(1)

    result = run_gate(package, version=pkg_version)
    _display_gate_result(result, json_output)
    sys.exit(2 if not result.passed else 0)


def _display_gate_result(result: object, json_output: bool) -> None:
    """Display a single GateResult."""
    if json_output:
        import json as json_mod

        data = {
            "package": result.package,  # type: ignore[union-attr]
            "version": result.version,  # type: ignore[union-attr]
            "passed": result.passed,  # type: ignore[union-attr]
            "checks": [
                {"name": c.name, "passed": c.passed, "details": c.details}
                for c in result.checks  # type: ignore[union-attr]
            ],
        }
        click.echo(json_mod.dumps(data, indent=2))
        return

    pkg_label = f"{result.package}=={result.version}" if result.version else result.package  # type: ignore[union-attr]
    status = "PASS" if result.passed else "FAIL"  # type: ignore[union-attr]
    click.echo(f"\n=== SCA Gate: {pkg_label} [{status}] ===\n")
    for c in result.checks:  # type: ignore[union-attr]
        icon = "PASS" if c.passed else "FAIL"
        click.echo(f"  [{icon}] {c.name}: {c.details}")
    click.echo()


def _display_gate_batch(results: list, json_output: bool) -> None:
    """Display batch GateResult list."""
    if json_output:
        import json as json_mod

        data = [
            {
                "package": r.package,
                "version": r.version,
                "passed": r.passed,
                "checks": [
                    {"name": c.name, "passed": c.passed, "details": c.details} for c in r.checks
                ],
            }
            for r in results
        ]
        click.echo(json_mod.dumps(data, indent=2))
        return

    passed = sum(1 for r in results if r.passed)
    failed = sum(1 for r in results if not r.passed)
    click.echo(f"\n=== SCA Gate Batch: {len(results)} packages ===")
    click.echo(f"Passed: {passed} | Failed: {failed}\n")
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        click.echo(f"  [{status}] {r.package}")
        if not r.passed:
            for c in r.checks:
                if not c.passed:
                    click.echo(f"         {c.name}: {c.details}")
    click.echo()


# ── owb context ──────────────────────────────────────────────────────────


@owb.group()
@click.pass_context
def context(ctx: click.Context) -> None:
    """Manage workspace context files (about-me, brand-voice, working-style)."""
    ctx.ensure_object(dict)


@context.command("migrate")
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.option(
    "--accept-all",
    is_flag=True,
    default=False,
    help="Accept all reformatting without prompting.",
)
@click.pass_context
def context_migrate(
    ctx: click.Context,
    target: str,
    config_path: str | None,
    accept_all: bool,
) -> None:
    """Reformat existing context files to match current templates.

    Compares each context file against the template, identifies missing sections,
    and offers to append them interactively.
    """
    from open_workspace_builder.engine.context import ContextMigrator

    config = load_config(config_path, cli_name=ctx.obj.get("cli_name"))
    content_root = _find_content_root()
    migrator = ContextMigrator(content_root, config.context_templates, config.vault)
    migrator.migrate(Path(target), accept_all=accept_all)


@context.command("status")
@click.argument("target", type=click.Path(exists=True))
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.pass_context
def context_status(
    ctx: click.Context,
    target: str,
    config_path: str | None,
) -> None:
    """Check context file status: filled, stub, or missing."""
    from open_workspace_builder.engine.context import has_todo_markers

    config = load_config(config_path, cli_name=ctx.obj.get("cli_name"))
    parent = config.vault.parent_dir
    context_dir = Path(target) / parent if parent else Path(target)

    files = [f.replace(".template", "") for f in config.context_templates.files]
    for f in files:
        path = context_dir / f
        if not path.exists():
            click.echo(f"  [missing]  {f}")
        elif has_todo_markers(path):
            click.echo(f"  [stub]     {f} — needs filling")
        else:
            click.echo(f"  [filled]   {f}")


@owb.command()
@click.argument("path", type=click.Path(exists=True))
def validate(path: str) -> None:
    """Validate a skill directory against the Agent Skills spec."""
    from open_workspace_builder.evaluator.spec_validator import validate_skill

    result = validate_skill(path)

    if result.valid:
        click.echo(f"[PASS] {path}")
    else:
        click.echo(f"[FAIL] {path}")

    if result.errors:
        click.echo("\nErrors:")
        for error in result.errors:
            click.echo(f"  - {error}")

    if result.warnings:
        click.echo("\nWarnings:")
        for warning in result.warnings:
            click.echo(f"  - {warning}")

    if not result.errors and not result.warnings:
        click.echo("  No issues found.")

    sys.exit(0 if result.valid else 1)


@owb.group()
@click.pass_context
def metrics(ctx: click.Context) -> None:
    """Token consumption tracking and cost analysis."""
    ctx.ensure_object(dict)


@metrics.command("tokens")
@click.option("--since", default=None, help="Start date filter (YYYYMMDD)")
@click.option("--until", default=None, help="End date filter (YYYYMMDD)")
@click.option("--project", "project_filter", default=None, help="Filter by project name")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format",
)
@click.option(
    "--claude-dir",
    default=None,
    help="Path to Claude Code data directory (default: ~/.claude)",
)
def metrics_tokens(
    since: str | None,
    until: str | None,
    project_filter: str | None,
    output_format: str,
    claude_dir: str | None,
) -> None:
    """Report token consumption and API-equivalent costs.

    Parses Claude Code session files and calculates per-model, per-project,
    and per-day cost breakdowns.
    """
    from open_workspace_builder.tokens.calculator import build_report
    from open_workspace_builder.tokens.parser import (
        discover_session_files,
        parse_session_file,
        project_name_from_dir,
    )
    from open_workspace_builder.tokens.pricing import load_pricing

    projects_dir = Path(claude_dir or Path.home() / ".claude") / "projects"
    if not projects_dir.is_dir():
        click.echo(f"Error: Claude Code projects directory not found: {projects_dir}")
        sys.exit(1)

    pricing = load_pricing()
    session_files = discover_session_files(projects_dir)

    if not session_files:
        click.echo("No session files found.")
        sys.exit(0)

    # Parse all sessions and group by project.
    session_data: list[tuple[str, str, list]] = []
    for session_file in session_files:
        project_dir_name = session_file.parent.name
        project_name = project_name_from_dir(project_dir_name)

        if project_filter and project_filter.lower() not in project_name.lower():
            continue

        usages = parse_session_file(session_file)
        if usages:
            session_id = session_file.stem
            session_data.append((project_name, session_id, usages))

    report = build_report(session_data, pricing, since=since, until=until)

    if output_format == "json":
        from open_workspace_builder.tokens.reporter import format_report_json

        click.echo(json.dumps(format_report_json(report), indent=2))
    else:
        from open_workspace_builder.tokens.reporter import format_report

        click.echo(format_report(report))


@metrics.command("export")
@click.option(
    "--format",
    "export_format",
    type=click.Choice(["gsheets", "xlsx"]),
    required=True,
    help="Export format",
)
@click.option("--sheet-id", default=None, help="Google Sheet ID (required for gsheets)")
@click.option("--output", "output_path", default=None, help="Output file path (for xlsx)")
@click.option("--since", default=None, help="Start date filter (YYYYMMDD)")
@click.option("--until", default=None, help="End date filter (YYYYMMDD)")
@click.option(
    "--claude-dir",
    default=None,
    help="Path to Claude Code data directory (default: ~/.claude)",
)
def metrics_export(
    export_format: str,
    sheet_id: str | None,
    output_path: str | None,
    since: str | None,
    until: str | None,
    claude_dir: str | None,
) -> None:
    """Export token consumption data to Google Sheets or Excel.

    Google Sheets requires the [sheets] extra and configured OAuth credentials.
    Excel requires the [xlsx] extra.
    """
    if export_format == "gsheets" and not sheet_id:
        click.echo("Error: --sheet-id is required for Google Sheets export.")
        sys.exit(1)
    if export_format == "xlsx" and not output_path:
        click.echo("Error: --output is required for Excel export.")
        sys.exit(1)

    from open_workspace_builder.tokens.calculator import build_report
    from open_workspace_builder.tokens.parser import (
        discover_session_files,
        parse_session_file,
        project_name_from_dir,
    )
    from open_workspace_builder.tokens.pricing import load_pricing

    projects_dir = Path(claude_dir or Path.home() / ".claude") / "projects"
    if not projects_dir.is_dir():
        click.echo(f"Error: Claude Code projects directory not found: {projects_dir}")
        sys.exit(1)

    pricing = load_pricing()
    session_files = discover_session_files(projects_dir)
    session_data: list[tuple[str, str, list]] = []
    for session_file in session_files:
        project_name = project_name_from_dir(session_file.parent.name)
        usages = parse_session_file(session_file)
        if usages:
            session_data.append((project_name, session_file.stem, usages))

    report = build_report(session_data, pricing, since=since, until=until)

    if export_format == "gsheets":
        try:
            from open_workspace_builder.tokens.sheets_export import export_to_sheets
        except ImportError:
            click.echo(
                "Error: Google Sheets export requires additional packages.\n"
                "Install with: uv pip install open-workspace-builder[sheets]"
            )
            sys.exit(1)
        export_to_sheets(report, sheet_id)  # type: ignore[arg-type]
        click.echo(f"Exported to Google Sheet: {sheet_id}")
    elif export_format == "xlsx":
        try:
            from open_workspace_builder.tokens.xlsx_export import export_to_xlsx
        except ImportError:
            click.echo(
                "Error: Excel export requires xlsxwriter.\n"
                "Install with: uv pip install open-workspace-builder[xlsx]"
            )
            sys.exit(1)
        export_to_xlsx(report, output_path)  # type: ignore[arg-type]
        click.echo(f"Exported to: {output_path}")


def _record_sessions(
    projects_dir: Path,
    resolved_ledger: Path,
    story_id: str = "",
) -> tuple[int, list[tuple[str, str, list]]]:
    """Record all sessions to the ledger. Returns (count, session_data).

    The returned session_data can be reused for export without re-parsing.
    """
    from open_workspace_builder.tokens.calculator import build_report
    from open_workspace_builder.tokens.ledger import append_entry
    from open_workspace_builder.tokens.models import LedgerEntry
    from open_workspace_builder.tokens.parser import (
        discover_session_files,
        parse_session_file,
        project_name_from_dir,
    )
    from open_workspace_builder.tokens.pricing import load_pricing

    pricing = load_pricing()
    session_files = discover_session_files(projects_dir)
    recorded = 0
    all_session_data: list[tuple[str, str, list]] = []

    for session_file in session_files:
        project_name = project_name_from_dir(session_file.parent.name)
        usages = parse_session_file(session_file)
        if not usages:
            continue

        session_id = session_file.stem
        all_session_data.append((project_name, session_id, usages))

        session_data = [(project_name, session_id, usages)]
        report = build_report(session_data, pricing)

        entry = LedgerEntry(
            session_id=session_id,
            project=project_name,
            timestamp=usages[0].timestamp,
            total_input=report.total_input,
            total_output=report.total_output,
            total_cache_creation=report.total_cache_creation,
            total_cache_read=report.total_cache_read,
            cost=report.total_cost,
            story_id=story_id,
        )
        append_entry(resolved_ledger, entry)
        recorded += 1

    return recorded, all_session_data


@metrics.command("record")
@click.option(
    "--claude-dir",
    default=None,
    help="Path to Claude Code data directory (default: ~/.claude)",
)
@click.option(
    "--ledger",
    "ledger_path",
    default=None,
    help="Path to ledger file (default: ~/.owb/data/ledger.jsonl)",
)
@click.option("--story", "story_id", default="", help="Story ID to tag this session")
def metrics_record(
    claude_dir: str | None,
    ledger_path: str | None,
    story_id: str,
) -> None:
    """Record session costs to the local ledger.

    Parses all session files and appends a cost summary for each session.
    Skips sessions already in the ledger. Designed to be called from a
    Claude Code session-end hook.
    """
    projects_dir = Path(claude_dir or Path.home() / ".claude") / "projects"
    if not projects_dir.is_dir():
        click.echo(f"Error: Claude Code projects directory not found: {projects_dir}")
        sys.exit(1)

    resolved_ledger = Path(ledger_path or Path.home() / ".owb" / "data" / "ledger.jsonl")

    recorded, _ = _record_sessions(projects_dir, resolved_ledger, story_id)
    click.echo(f"Recorded {recorded} session(s) to {resolved_ledger}")


@metrics.command("forecast")
@click.option(
    "--ledger",
    "ledger_path",
    default=None,
    help="Path to ledger file (default: ~/.owb/data/ledger.jsonl)",
)
@click.option(
    "--current-date",
    default=None,
    help="Current date as YYYY-MM-DD (default: today)",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format",
)
def metrics_forecast(
    ledger_path: str | None,
    current_date: str | None,
    output_format: str,
) -> None:
    """Show monthly cost forecast from ledger data.

    Extrapolates month-to-date cost to a projected monthly total.
    """
    from datetime import date

    from open_workspace_builder.tokens.forecast import forecast_monthly
    from open_workspace_builder.tokens.ledger import read_entries

    resolved_ledger = Path(ledger_path or Path.home() / ".owb" / "data" / "ledger.jsonl")
    resolved_date = current_date or date.today().isoformat()

    entries = read_entries(resolved_ledger)
    if not entries:
        click.echo("No ledger data found.")
        sys.exit(0)

    result = forecast_monthly(entries, current_date=resolved_date)

    if output_format == "json":
        click.echo(
            json.dumps(
                {
                    "month_to_date": round(result.month_to_date, 2),
                    "projected_total": round(result.projected_total, 2),
                    "daily_average": round(result.daily_average, 2),
                    "days_elapsed": result.days_elapsed,
                    "days_in_month": result.days_in_month,
                },
                indent=2,
            )
        )
    else:
        click.echo(f"Month-to-date:   ${result.month_to_date:.2f}")
        click.echo(f"Daily average:   ${result.daily_average:.2f}")
        click.echo(
            f"Projected total: ${result.projected_total:.2f} "
            f"({result.days_elapsed}/{result.days_in_month} days)"
        )


@metrics.command("budget-check")
@click.option(
    "--ledger",
    "ledger_path",
    default=None,
    help="Path to ledger file (default: ~/.owb/data/ledger.jsonl)",
)
@click.option(
    "--threshold",
    type=float,
    required=True,
    help="Monthly budget threshold in dollars",
)
@click.option(
    "--current-date",
    default=None,
    help="Current date as YYYY-MM-DD (default: today)",
)
def metrics_budget_check(
    ledger_path: str | None,
    threshold: float,
    current_date: str | None,
) -> None:
    """Check month-to-date cost against budget threshold.

    Exits with code 2 if over budget (useful for hook scripts).
    Exit 0 means under budget.
    """
    from datetime import date

    from open_workspace_builder.tokens.budget import check_budget
    from open_workspace_builder.tokens.ledger import read_entries

    resolved_ledger = Path(ledger_path or Path.home() / ".owb" / "data" / "ledger.jsonl")
    resolved_date = current_date or date.today().isoformat()

    entries = read_entries(resolved_ledger)
    result = check_budget(entries, threshold=threshold, current_date=resolved_date)

    if result.exceeded:
        click.echo(
            f"OVER BUDGET: ${result.month_to_date:.2f} / "
            f"${result.threshold:.2f} ({result.pct_used:.1f}%)"
        )
        sys.exit(2)
    else:
        click.echo(
            f"Under budget: ${result.month_to_date:.2f} / "
            f"${result.threshold:.2f} ({result.pct_used:.1f}%) — "
            f"${result.remaining:.2f} remaining"
        )


@metrics.command("sync")
@click.option(
    "--claude-dir",
    default=None,
    help="Path to Claude Code data directory (default: ~/.claude)",
)
@click.option(
    "--ledger",
    "ledger_path",
    default=None,
    help="Path to ledger file (default: ~/.owb/data/ledger.jsonl)",
)
@click.option("--sheet-id", default=None, help="Google Sheet ID for export (optional)")
@click.option("--story", "story_id", default="", help="Story ID to tag sessions")
def metrics_sync(
    claude_dir: str | None,
    ledger_path: str | None,
    sheet_id: str | None,
    story_id: str,
) -> None:
    """Record session costs and optionally export to Google Sheets.

    Combines record + export into a single command for sprint-close hooks.
    If --sheet-id is provided, exports to Google Sheets after recording.
    """
    projects_dir = Path(claude_dir or Path.home() / ".claude") / "projects"
    if not projects_dir.is_dir():
        click.echo(f"Error: Claude Code projects directory not found: {projects_dir}")
        sys.exit(1)

    resolved_ledger = Path(ledger_path or Path.home() / ".owb" / "data" / "ledger.jsonl")

    recorded, all_session_data = _record_sessions(projects_dir, resolved_ledger, story_id)
    click.echo(f"Recorded {recorded} session(s) to {resolved_ledger}")

    if sheet_id:
        try:
            from open_workspace_builder.tokens.sheets_export import export_to_sheets
        except ImportError:
            click.echo(
                "Warning: Google Sheets export requires additional packages.\n"
                "Install with: uv pip install open-workspace-builder[sheets]"
            )
            return

        from open_workspace_builder.tokens.calculator import build_report
        from open_workspace_builder.tokens.pricing import load_pricing

        pricing = load_pricing()
        report = build_report(all_session_data, pricing)
        export_to_sheets(report, sheet_id)
        click.echo(f"Exported to Google Sheet: {sheet_id}")


@metrics.command("by-story")
@click.option(
    "--ledger",
    "ledger_path",
    default=None,
    help="Path to ledger file (default: ~/.owb/data/ledger.jsonl)",
)
@click.option("--since", default=None, help="Start date filter (YYYYMMDD)")
@click.option("--until", default=None, help="End date filter (YYYYMMDD)")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Output format",
)
def metrics_by_story(
    ledger_path: str | None,
    since: str | None,
    until: str | None,
    output_format: str,
) -> None:
    """Show cost breakdown by story ID from ledger data.

    Groups ledger entries by their story_id tag and shows total cost per story.
    """
    from collections import defaultdict

    from open_workspace_builder.tokens.ledger import read_entries

    resolved_ledger = Path(ledger_path or Path.home() / ".owb" / "data" / "ledger.jsonl")

    entries = read_entries(resolved_ledger, since=since, until=until)
    if not entries:
        click.echo("No ledger data found.")
        sys.exit(0)

    story_costs: dict[str, dict] = defaultdict(lambda: {"total_cost": 0.0, "sessions": 0})
    for entry in entries:
        tag = entry.story_id or "(untagged)"
        story_costs[tag]["total_cost"] += entry.cost.total
        story_costs[tag]["sessions"] += 1

    if output_format == "json":
        # Convert defaultdict to regular dict for JSON serialization
        out = {
            k: {"total_cost": round(v["total_cost"], 2), "sessions": v["sessions"]}
            for k, v in sorted(story_costs.items())
        }
        click.echo(json.dumps(out, indent=2))
    else:
        click.echo("Cost by Story")
        click.echo("=" * 50)
        for tag in sorted(story_costs):
            data = story_costs[tag]
            click.echo(
                f"  {tag:<20s}  ${data['total_cost']:>8.2f}  "
                f"({data['sessions']} session{'s' if data['sessions'] != 1 else ''})"
            )


@metrics.command("baseline")
@click.argument("project_path", type=click.Path(exists=True), default=".")
@click.option("--output-dir", default=None, help="Output directory (default: .owb/metrics/)")
@click.option("--tag-range", default=None, help="Git tag range (e.g., v0.2.0..v0.3.0)")
@click.option("--non-interactive", is_flag=True, help="Skip interactive prompts")
@click.option("--json", "json_output", is_flag=True, help="JSON output")
def metrics_baseline(
    project_path: str,
    output_dir: str | None,
    tag_range: str | None,
    non_interactive: bool,
    json_output: bool,
) -> None:
    """Collect baseline code quality metrics for a project.

    Scans a git repository to collect source LOC, test LOC, test count,
    commit history, and per-module breakdown.
    """
    from open_workspace_builder.metrics.baseline import (
        collect_baseline,
        metrics_to_dict,
        write_baseline,
    )

    resolved_path = Path(project_path).resolve()
    resolved_output = Path(output_dir) if output_dir else resolved_path / ".owb"

    metrics_data = collect_baseline(resolved_path, tag_range=tag_range)

    if json_output:
        click.echo(json.dumps(metrics_to_dict(metrics_data), indent=2))
        return

    written = write_baseline(metrics_data, resolved_output)
    for p in written:
        click.echo(f"Wrote: {p}")

    click.echo(f"\nSource LOC: {metrics_data.source_loc:,}")
    click.echo(f"Test LOC: {metrics_data.test_loc:,}")
    click.echo(f"Test Count: {metrics_data.test_count:,}")
    click.echo(f"Commits: {metrics_data.commit_count:,}")
    click.echo(f"Date Range: {metrics_data.date_range[0]} to {metrics_data.date_range[1]}")


@owb.group()
@click.pass_context
def stage(ctx: click.Context) -> None:
    """Bootstrap stage assessment and promotion."""
    ctx.ensure_object(dict)


@stage.command("status")
@click.option(
    "--vault", default=None, type=click.Path(exists=True), help="Path to vault directory."
)
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
def stage_status(vault: str | None, config_path: str | None) -> None:
    """Show current bootstrap stage and exit criteria for the next stage."""
    from open_workspace_builder.stage import StageEvaluator

    config = load_config(config_path)
    vault_path = Path(vault) if vault else Path(config.target)
    if not vault_path.is_dir():
        click.echo(f"Error: Vault path does not exist: {vault_path}")
        sys.exit(1)

    evaluator = StageEvaluator(vault_path=vault_path, config=config)
    assessment = evaluator.assess_current()

    click.echo(f"Current: Stage {assessment.current_stage}")
    if assessment.current_stage == assessment.target_stage:
        click.echo("Maximum stage reached. No further promotion available.")
        return

    click.echo(f"Next:    Stage {assessment.target_stage}")
    click.echo()

    if not assessment.criteria:
        return

    click.echo("Exit criteria:")
    for criterion in assessment.criteria:
        status = "PASS" if criterion.passed else "FAIL"
        click.echo(f"  [{status}] {criterion.name}")
        if not criterion.passed:
            click.echo(f"         {criterion.detail}")

    passed = sum(1 for c in assessment.criteria if c.passed)
    total = len(assessment.criteria)
    click.echo()
    click.echo(f"{passed}/{total} criteria met.")
    if assessment.can_promote:
        click.echo("Ready to promote. Run: owb stage promote")


@stage.command("promote")
@click.option(
    "--vault", default=None, type=click.Path(exists=True), help="Path to vault directory."
)
@click.option(
    "--config",
    "-c",
    "config_path",
    default=None,
    type=click.Path(exists=True),
    help="Path to YAML config file.",
)
@click.option(
    "--enable-hooks/--no-hooks",
    default=None,
    help="Enable/disable hook-based policy enforcement.",
)
def stage_promote(
    vault: str | None,
    config_path: str | None,
    enable_hooks: bool | None,
) -> None:
    """Promote to the next bootstrap stage after verifying exit criteria."""
    import yaml

    from open_workspace_builder.stage import StageEvaluator

    resolved_config_path = Path(config_path) if config_path else None
    config = load_config(config_path)
    vault_path = Path(vault) if vault else Path(config.target)
    if not vault_path.is_dir():
        click.echo(f"Error: Vault path does not exist: {vault_path}")
        sys.exit(1)

    evaluator = StageEvaluator(vault_path=vault_path, config=config)
    assessment = evaluator.assess_current()

    if assessment.current_stage == assessment.target_stage:
        click.echo(
            f"Already at maximum Stage {assessment.current_stage}. "
            "Phase 1 is OWB's operational ceiling. "
            "Phase 2 and Phase 3 capabilities are available "
            "in the ABOP Engineering Platform."
        )
        sys.exit(1)

    if not assessment.can_promote:
        click.echo(
            f"Cannot promote from Stage {assessment.current_stage} to Stage {assessment.target_stage}."
        )
        click.echo()
        click.echo("Criteria not met:")
        for criterion in assessment.criteria:
            if not criterion.passed:
                click.echo(f"  [FAIL] {criterion.name}")
                click.echo(f"         {criterion.detail}")
        sys.exit(1)

    new_stage = assessment.target_stage

    # Write updated stage (and enforcement config) to config file
    hooks_enabled = enable_hooks if enable_hooks is not None else config.enforcement.hooks_enabled
    if resolved_config_path and resolved_config_path.exists():
        raw = yaml.safe_load(resolved_config_path.read_text(encoding="utf-8")) or {}
        raw.setdefault("stage", {})["current_stage"] = new_stage
        if enable_hooks is not None:
            raw.setdefault("enforcement", {})["hooks_enabled"] = hooks_enabled
        resolved_config_path.write_text(
            yaml.dump(raw, default_flow_style=False, sort_keys=False),
            encoding="utf-8",
        )
    elif resolved_config_path is None:
        click.echo(
            "Warning: no config file specified — stage not persisted. Pass --config to save."
        )

    click.echo(f"Promoted to Stage {new_stage}")


@owb.group()
def mcp() -> None:
    """MCP (Model Context Protocol) server commands."""


@mcp.command()
def serve() -> None:
    """Start the OWB MCP server for AI desktop clients.

    Exposes security scan, dependency audit, and license audit as MCP tools.
    Requires the [mcp] extra: uv pip install open-workspace-builder[mcp]
    """
    try:
        from open_workspace_builder.mcp_server import run_server
    except ImportError:
        click.echo(
            "Error: MCP server requires the 'mcp' package.\n"
            "Install it with: uv pip install open-workspace-builder[mcp]"
        )
        sys.exit(1)

    click.echo("Starting OWB MCP server...")
    run_server()


# ── owb sbom ─────────────────────────────────────────────────────────────────


@owb.group()
def sbom() -> None:
    """Generate and inspect Software Bills of Materials for AI workspace extensions."""


@sbom.command("generate")
@click.argument("workspace", type=click.Path(exists=True, file_okay=False))
@click.option(
    "--output",
    "-o",
    "output_file",
    default=None,
    type=click.Path(),
    help="Write the SBOM to this file. Defaults to stdout.",
)
@click.option(
    "--format",
    "fmt",
    default="cyclonedx",
    type=click.Choice(["cyclonedx", "spdx"], case_sensitive=False),
    help="Output format. 'cyclonedx' (default, CycloneDX 1.6) or 'spdx' (SPDX 2.3, S107c).",
)
def sbom_generate(workspace: str, output_file: str | None, fmt: str) -> None:
    """Produce a CycloneDX 1.6 or SPDX 2.3 SBOM for an AI workspace.

    Discovers every skill, agent, command, and MCP server in the workspace
    and emits an SBOM with stable content hashes (algorithm sha256-norm1).
    Each component is enriched with declared capabilities, provenance
    (frontmatter / install record / git history / local), and a detected
    license cross-referenced against the bundled `allowed_licenses.toml`
    policy. CycloneDX is the canonical format; SPDX 2.3 is a write-only
    secondary format for downstream tools that only consume SPDX.

    Writes to stdout by default; use --output to write to a file instead.

    Exit codes:
      0  success, all components clean
      1  error (missing workspace, serialization failure, etc.)
      2  warnings (e.g., one or more components have a non-allowed license)
    """
    from open_workspace_builder.sbom.builder import (
        build_bom,
        count_non_allowed_licenses,
        serialize_bom,
    )
    from open_workspace_builder.sbom.discover import discover_components
    from open_workspace_builder.sbom.spdx import serialize_spdx

    workspace_path = Path(workspace)
    try:
        components = discover_components(workspace_path)
        wrapped = build_bom(components)
        if fmt.lower() == "spdx":
            output_str = serialize_spdx(components)
        else:
            output_str = serialize_bom(wrapped)
    except Exception as exc:  # pragma: no cover - defensive
        click.echo(f"Error generating SBOM: {exc}", err=True)
        sys.exit(1)

    if output_file:
        Path(output_file).write_text(output_str + "\n", encoding="utf-8")
        click.echo(f"SBOM written to {output_file}", err=True)
    else:
        click.echo(output_str)

    non_allowed = count_non_allowed_licenses(wrapped)
    if non_allowed > 0:
        click.echo(
            f"WARNING: {non_allowed} component(s) have a non-allowed or "
            "unrecognized license. See `owb:license:warning` properties.",
            err=True,
        )
        sys.exit(2)

    sys.exit(0)


# ── owb sbom diff ───────────────────────────────────────────────────────────


@sbom.command("diff")
@click.argument("old", type=click.Path(exists=True, dir_okay=False))
@click.argument("new", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--format",
    "fmt",
    default="json",
    type=click.Choice(["json", "text"], case_sensitive=False),
    help="Output format. 'json' (default, stable shape) or 'text' (one-line-per-change).",
)
def sbom_diff(old: str, new: str, fmt: str) -> None:
    """Structurally diff two CycloneDX SBOMs (joined by bom-ref).

    Reports added, removed, and changed components. Field-level deltas
    cover content hash, license, capability set, and provenance source/
    commit. The added_at metadata field is intentionally excluded so
    cosmetic mtime changes do not show as drift.

    Exit codes:
      0  no differences
      1  read or parse error
      2  differences present
    """
    from open_workspace_builder.sbom.diff import (
        diff_boms,
        load_bom,
        render_json,
        render_text,
    )

    try:
        old_bom = load_bom(Path(old))
        new_bom = load_bom(Path(new))
    except (FileNotFoundError, ValueError) as exc:
        click.echo(f"Error reading SBOM: {exc}", err=True)
        sys.exit(1)

    result = diff_boms(old_bom, new_bom)
    if fmt.lower() == "text":
        click.echo(render_text(result))
    else:
        click.echo(render_json(result))

    sys.exit(2 if result.has_differences else 0)


# ── owb sbom verify ─────────────────────────────────────────────────────────


@sbom.command("verify")
@click.option(
    "--workspace",
    "-w",
    "workspace",
    default=".",
    type=click.Path(file_okay=False),
    help="Workspace root to verify. Defaults to the current directory.",
)
@click.option(
    "--against",
    "-a",
    "against",
    default=None,
    type=click.Path(dir_okay=False),
    help="Canonical SBOM file. Defaults to <workspace>/.owb/sbom.cdx.json.",
)
@click.option(
    "--format",
    "fmt",
    default="text",
    type=click.Choice(["json", "text"], case_sensitive=False),
    help="Output format for any drift report.",
)
def sbom_verify(workspace: str, against: str | None, fmt: str) -> None:
    """Verify that a workspace's current state matches a canonical SBOM.

    Regenerates the workspace SBOM in-memory and diffs against the
    canonical file. Use this in pre-commit / CI to fail fast on drift.

    Exit codes:
      0  match (workspace state matches canonical SBOM)
      1  error (workspace not found, canonical SBOM missing or malformed)
      2  drift (regenerated SBOM differs from canonical)
    """
    from open_workspace_builder.sbom.diff import render_json, render_text
    from open_workspace_builder.sbom.verify import verify_workspace

    workspace_path = Path(workspace)
    canonical_path = Path(against) if against else None

    try:
        outcome = verify_workspace(workspace=workspace_path, canonical=canonical_path)
    except (FileNotFoundError, ValueError) as exc:
        click.echo(f"Error verifying SBOM: {exc}", err=True)
        sys.exit(1)

    if outcome.ok:
        click.echo("OK — workspace SBOM matches canonical.", err=True)
        sys.exit(0)

    click.echo("DRIFT — workspace SBOM differs from canonical:", err=True)
    if fmt.lower() == "text":
        click.echo(render_text(outcome.diff))
    else:
        click.echo(render_json(outcome.diff))
    sys.exit(2)


# ── owb sbom show ───────────────────────────────────────────────────────────


@sbom.command("show")
@click.argument("sbom_file", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--component",
    "-c",
    "component_ref",
    default=None,
    help="Show full enrichment for a single component by bom-ref.",
)
@click.option(
    "--format",
    "fmt",
    default="text",
    type=click.Choice(["json", "text"], case_sensitive=False),
    help="Output format.",
)
def sbom_show(sbom_file: str, component_ref: str | None, fmt: str) -> None:
    """Pretty-print an SBOM (or one component) from a CycloneDX file.

    Default mode prints a one-line-per-component summary with name,
    version, kind, license, provenance, and capability count. With
    --component, prints the full property and license dump for one
    component.

    Exit codes:
      0  success
      1  read or parse error
      2  --component specified and not found
    """
    from open_workspace_builder.sbom.diff import load_bom
    from open_workspace_builder.sbom.show import (
        find_component,
        render_detail_json,
        render_detail_text,
        render_summary_json,
        render_summary_text,
        summarize,
    )

    try:
        bom = load_bom(Path(sbom_file))
    except (FileNotFoundError, ValueError) as exc:
        click.echo(f"Error reading SBOM: {exc}", err=True)
        sys.exit(1)

    if component_ref:
        detail = find_component(bom, component_ref)
        if detail is None:
            click.echo(f"Component not found: {component_ref}", err=True)
            sys.exit(2)
        if fmt.lower() == "json":
            click.echo(render_detail_json(detail))
        else:
            click.echo(render_detail_text(detail))
        sys.exit(0)

    rows = summarize(bom)
    if fmt.lower() == "json":
        click.echo(render_summary_json(rows))
    else:
        click.echo(render_summary_text(rows))
    sys.exit(0)


# ── owb sbom quarantine ─────────────────────────────────────────────────────


@sbom.command("quarantine")
@click.option(
    "--workspace",
    "-w",
    "workspace",
    default=".",
    type=click.Path(file_okay=False),
    help="Workspace root. Defaults to the current directory.",
)
@click.option(
    "--days",
    "-d",
    default=7,
    type=click.IntRange(min=0),
    help="Quarantine window in days (default 7).",
)
@click.option(
    "--sbom",
    "sbom_path",
    default=None,
    type=click.Path(dir_okay=False),
    help="Use a pre-built SBOM file instead of regenerating from the workspace.",
)
@click.option(
    "--format",
    "fmt",
    default="text",
    type=click.Choice(["json", "text"], case_sensitive=False),
    help="Output format.",
)
def sbom_quarantine(workspace: str, days: int, sbom_path: str | None, fmt: str) -> None:
    """Flag AI extensions added inside the last N days.

    Reads the workspace SBOM (regenerates in-memory if --sbom is not
    given) and reports each component whose owb:provenance:added-at falls
    inside the quarantine window. Use during onboarding once with
    --days 0 to baseline a new clone.

    Exit codes:
      0  no components inside the window
      1  error
      2  one or more components inside the window
    """
    from open_workspace_builder.sbom.diff import load_bom
    from open_workspace_builder.sbom.quarantine import (
        check_quarantine,
        check_workspace_quarantine,
        render_report_json,
        render_report_text,
    )

    try:
        if sbom_path:
            bom = load_bom(Path(sbom_path))
            report = check_quarantine(bom, days=days)
        else:
            report = check_workspace_quarantine(workspace=Path(workspace), days=days)
    except (FileNotFoundError, ValueError) as exc:
        click.echo(f"Error running quarantine check: {exc}", err=True)
        sys.exit(1)

    if fmt.lower() == "json":
        click.echo(render_report_json(report))
    else:
        click.echo(render_report_text(report))

    sys.exit(2 if report.has_quarantined else 0)
