"""Configuration loading with defaults and optional YAML overlay."""

from __future__ import annotations

import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class VaultConfig:
    name: str = "Obsidian"
    parent_dir: str = ""
    assistant_name: str = "AI assistant"
    create_bootstrap: bool = True
    create_templates: bool = True


@dataclass(frozen=True)
class EccConfig:
    enabled: bool = False
    source_dir: str = "vendor/ecc"
    target_dir: str = ".ai"
    agents: tuple[str, ...] = (
        "architect",
        "build-error-resolver",
        "chief-of-staff",
        "code-reviewer",
        "database-reviewer",
        "doc-updater",
        "e2e-runner",
        "go-build-resolver",
        "go-reviewer",
        "harness-optimizer",
        "loop-operator",
        "planner",
        "python-reviewer",
        "refactor-cleaner",
        "security-reviewer",
        "tdd-guide",
    )
    commands: tuple[str, ...] = (
        "build-fix",
        "checkpoint",
        "code-review",
        "e2e",
        "eval",
        "go-build",
        "go-review",
        "go-test",
        "plan",
        "python-review",
        "refactor-clean",
        "tdd",
        "test-coverage",
        "update-docs",
        "verify",
    )
    rules: dict[str, tuple[str, ...]] = field(
        default_factory=lambda: {
            "common": (
                "agents",
                "coding-style",
                "dependency-security",
                "development-workflow",
                "git-workflow",
                "patterns",
                "performance",
                "security",
                "testing",
                "vault-policies",
            ),
            "golang": (
                "coding-style",
                "patterns",
                "security",
                "testing",
            ),
            "python": (
                "coding-style",
                "patterns",
                "security",
                "testing",
            ),
        }
    )


@dataclass(frozen=True)
class SkillsConfig:
    source_dir: str = "content/skills"
    install: tuple[str, ...] = (
        "mobile-inbox-triage",
        "vault-audit",
        "oss-health-check",
        "token-analysis",
    )


@dataclass(frozen=True)
class ContextTemplatesConfig:
    deploy: bool = True
    files: tuple[str, ...] = (
        "about-me.template.md",
        "brand-voice.template.md",
        "working-style.template.md",
    )


@dataclass(frozen=True)
class AgentConfigConfig:
    """Workspace configuration file deployed to the agent config directory."""

    deploy: bool = True
    directory: str = ".ai"
    filename: str = "WORKSPACE.md"


@dataclass(frozen=True)
class ModelsConfig:
    """Per-operation model strings. LiteLLM resolves provider from prefix."""

    classify: str = ""
    generate: str = ""
    judge: str = ""
    security_scan: str = ""
    security_scan_cross_file: str = ""


@dataclass(frozen=True)
class SecurityConfig:
    """Security scanner configuration.

    OWB-S142 — ``fail_closed`` (default ``True``): when a dependency-gate
    tool (pip-audit, guarddog, license audit, quarantine) raises an
    unexpected exception, the gate returns ``passed=False`` with a
    ``"errored: ..."`` detail instead of silently returning
    ``passed=True, "skipped"``. Distinguishes tool-crashed (a security
    signal) from tool-not-installed (not a signal, expected on
    minimally-provisioned systems). Set to ``False`` only if a flaky
    CI environment makes hard failures untenable; even then, the
    errored path is logged with an ``errored:`` marker so failures
    stay visible.

    OWB-S143 — ``http_max_bytes`` (default 1 MiB): cap on HTTP
    response bodies read by ``security/quarantine._fetch_pypi_json``
    and ``security/suppression_monitor._query_osv``. Prevents a
    compromised or spoofed endpoint from exhausting memory by
    returning a multi-megabyte payload.
    """

    active_patterns: tuple[str, ...] = ("owb-default",)
    # None means that the user did not choose. Read it through selected_layers().
    scanner_layers: tuple[int, ...] | None = None
    sca_enabled: bool = True
    sast_enabled: bool = True
    trivy_enabled: bool = False
    secrets_scanner: str = "gitleaks"
    secrets_enabled: bool = False
    trusted_upstream_urls: tuple[str, ...] = ("https://github.com/affaan-m/everything-claude-code",)
    fail_closed: bool = True
    http_max_bytes: int = 1_048_576
    # Ceilings for one directory scan. Reaching one makes the scan incomplete.
    scan_max_file_bytes: int = 1_048_576
    scan_max_files: int = 5_000
    scan_max_total_bytes: int = 104_857_600
    scan_max_semantic_files: int = 100
    scan_max_semantic_bytes: int = 1_048_576
    scan_max_seconds: int = 300


@dataclass(frozen=True)
class TrustConfig:
    """Trust tier policy configuration."""

    active_policies: tuple[str, ...] = ("owb-default",)


@dataclass(frozen=True)
class MarketplaceConfig:
    """Marketplace output format."""

    format: str = "generic"


@dataclass(frozen=True)
class SourceEntryConfig:
    """Configuration for a single upstream content source."""

    repo_url: str = ""
    pin: str = ""
    discovery_method: str = "glob"
    patterns: tuple[str, ...] = ("**/SKILL.md",)
    exclude: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourcesConfig:
    """Mapping of source names to their configurations.

    OWB-SEC-005 URL validation (``allowed_schemes`` / ``allowed_hosts``)
    applies uniformly across all entries. Default scheme allowlist is
    ``("https",)`` — ``sources/url_validator.validate_repo_url`` rejects
    ``file://``, ``ssh://``, ``git://``, and other dangerous schemes
    unless a user explicitly opts in. Empty host allowlist means any
    host is accepted.
    """

    entries: dict[str, SourceEntryConfig] = field(default_factory=dict)
    allowed_schemes: tuple[str, ...] = ("https",)
    allowed_hosts: tuple[str, ...] = ()


@dataclass(frozen=True)
class SecretsConfig:
    """Secrets backend configuration (delegates to himitsubako).

    SOPS custom paths (OWB-S132):
        ``sops_age_identity`` and ``sops_config_file`` expose the
        himitsubako 0.7.0 kwargs. When unset (None), himitsubako falls
        back to the sops/age defaults and any ``SOPS_AGE_KEY_FILE``
        environment variable set by the user's shell.
    """

    backend: str = "env"  # env | sops | keychain | bitwarden
    sops_secrets_file: str = ".secrets.enc.yaml"
    sops_age_identity: str | None = None  # path to age identity file; None = env/default
    sops_config_file: str | None = None  # path to .sops.yaml; None = default discovery
    keyring_service: str = "open-workspace-builder"
    bitwarden_item: str = "himitsubako"


@dataclass(frozen=True)
class TokensConfig:
    """Token tracking and budget configuration."""

    ledger_path: str = ""  # empty = derive from paths.data_dir/ledger.jsonl
    budget_threshold: float = 0.0  # monthly budget in dollars, 0 = disabled
    auto_record: bool = False  # enable session-end hook recording


@dataclass(frozen=True)
class StageConfig:
    """Bootstrap stage tracking (PRD stages 0-1)."""

    current_stage: int = 0


@dataclass(frozen=True)
class EnforcementConfig:
    """Policy enforcement configuration."""

    hooks_enabled: bool = False


@dataclass(frozen=True)
class PathsConfig:
    """Directory paths for config, data, and credentials."""

    config_dir: str = ""
    data_dir: str = ""
    credentials_dir: str = ""


@dataclass(frozen=True)
class Config:
    target: str = "output"
    vault: VaultConfig = field(default_factory=VaultConfig)
    ecc: EccConfig = field(default_factory=EccConfig)
    skills: SkillsConfig = field(default_factory=SkillsConfig)
    context_templates: ContextTemplatesConfig = field(default_factory=ContextTemplatesConfig)
    agent_config: AgentConfigConfig = field(default_factory=AgentConfigConfig)
    models: ModelsConfig = field(default_factory=ModelsConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    trust: TrustConfig = field(default_factory=TrustConfig)
    sources: SourcesConfig = field(default_factory=SourcesConfig)
    marketplace: MarketplaceConfig = field(default_factory=MarketplaceConfig)
    secrets: SecretsConfig = field(default_factory=SecretsConfig)
    tokens: TokensConfig = field(default_factory=TokensConfig)
    stage: StageConfig = field(default_factory=StageConfig)
    enforcement: EnforcementConfig = field(default_factory=EnforcementConfig)
    paths: PathsConfig = field(default_factory=PathsConfig)


def selected_layers(config: Config) -> tuple[int, ...]:
    """The scanner layers to run: the user's choice, or what they configured.

    Layer 3 needs a model, so it is on by default only for a user who named one.
    """
    if config.security.scanner_layers is not None:
        return tuple(config.security.scanner_layers)
    if config.models.security_scan:
        return (1, 2, 3)
    return (1, 2)


def layer3_unavailable_reason(config: Config) -> str | None:
    """Return why Layer 3 cannot run, or None if it can."""
    import importlib.util

    if importlib.util.find_spec("litellm") is None:
        return "litellm is not installed (install the 'llm' or 'security' extra)"
    if not config.models.security_scan:
        return "models.security_scan is empty in config"
    return None


# Mapping of section names to their dataclass types for DRY overlay building.
_SECTION_CLASSES: dict[str, type] = {
    "vault": VaultConfig,
    "ecc": EccConfig,
    "skills": SkillsConfig,
    "context_templates": ContextTemplatesConfig,
    "agent_config": AgentConfigConfig,
    "models": ModelsConfig,
    "security": SecurityConfig,
    "trust": TrustConfig,
    "sources": SourcesConfig,
    "marketplace": MarketplaceConfig,
    "secrets": SecretsConfig,
    "tokens": TokensConfig,
    "stage": StageConfig,
    "enforcement": EnforcementConfig,
    "paths": PathsConfig,
}


def _merge_dataclass(cls: type, defaults: Any, overrides: dict[str, Any]) -> Any:
    """Create a new dataclass instance by overlaying overrides on defaults."""
    merged = {}
    for fld in cls.__dataclass_fields__:
        if fld in overrides:
            val = overrides[fld]
            # Convert lists to tuples for frozen dataclasses
            if isinstance(val, list):
                val = tuple(val)
            merged[fld] = val
        else:
            merged[fld] = getattr(defaults, fld)
    return cls(**merged)


def _detect_cli_name() -> str:
    """Detect the CLI tool name from sys.argv[0]."""
    if sys.argv and sys.argv[0]:
        name = Path(sys.argv[0]).name
        if name.endswith("cwb"):
            return "cwb"
    return "owb"


def _resolve_paths(paths: PathsConfig, cli_name: str) -> PathsConfig:
    """Resolve empty PathsConfig fields based on CLI name."""
    config_dir = paths.config_dir or str(Path.home() / f".{cli_name}")
    data_dir = paths.data_dir or str(Path(config_dir) / "data")
    credentials_dir = paths.credentials_dir or str(Path(config_dir) / "credentials")
    return PathsConfig(
        config_dir=config_dir,
        data_dir=data_dir,
        credentials_dir=credentials_dir,
    )


def load_config(
    config_path: str | Path | None = None,
    cli_name: str | None = None,
) -> Config:
    """Load config from optional YAML file, overlaying on defaults.

    Resolution order:
    1. Built-in defaults (dataclass defaults)
    2. User config file (~/.owb/config.yaml or ~/.cwb/config.yaml)
    3. CLI flag (config_path overrides both)

    If PyYAML is not installed, warns and returns defaults.
    """
    if cli_name is None:
        cli_name = _detect_cli_name()

    defaults = Config()

    # Determine which config file to load: explicit path wins, else user config.
    resolved_path: Path | None = None
    if config_path is not None:
        resolved_path = Path(config_path)
        if not resolved_path.exists():
            raise FileNotFoundError(
                f"Config file not found: {resolved_path}. Check the path and try again."
            )
    else:
        user_config = Path.home() / f".{cli_name}" / "config.yaml"
        if user_config.exists():
            resolved_path = user_config

    if resolved_path is None:
        return _with_resolved_paths(defaults, cli_name)

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        warnings.warn(
            "PyYAML not installed. Using default config. Install with: pip install pyyaml",
            stacklevel=2,
        )
        return _with_resolved_paths(defaults, cli_name)

    try:
        raw = yaml.safe_load(resolved_path.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        raise ValueError(f"Could not parse config file {resolved_path}: {exc}") from exc

    config = _build_config_from_dict(defaults, raw)
    return _with_resolved_paths(config, cli_name)


def _with_resolved_paths(config: Config, cli_name: str) -> Config:
    """Return a new Config with PathsConfig fields resolved."""
    resolved = _resolve_paths(config.paths, cli_name)
    if resolved == config.paths:
        return config
    # Rebuild with resolved paths (frozen dataclass — must reconstruct).
    return Config(
        target=config.target,
        vault=config.vault,
        ecc=config.ecc,
        skills=config.skills,
        context_templates=config.context_templates,
        agent_config=config.agent_config,
        models=config.models,
        security=config.security,
        trust=config.trust,
        sources=config.sources,
        marketplace=config.marketplace,
        secrets=config.secrets,
        tokens=config.tokens,
        stage=config.stage,
        enforcement=config.enforcement,
        paths=resolved,
    )


_SECTION_ALIASES: dict[str, str] = {
    "claude_md": "agent_config",
}


def _build_config_from_dict(defaults: Config, raw: dict[str, Any]) -> Config:
    """Build a Config from raw dict, overlaying on defaults."""
    # Apply backward-compatible aliases before processing.
    for alias, canonical in _SECTION_ALIASES.items():
        if alias in raw and canonical not in raw:
            raw[canonical] = raw.pop(alias)

    sections: dict[str, Any] = {}
    for section_name, cls in _SECTION_CLASSES.items():
        default_val = getattr(defaults, section_name)
        if section_name in raw:
            if section_name == "sources":
                sections[section_name] = _build_sources_config(raw[section_name])
            else:
                sections[section_name] = _merge_dataclass(cls, default_val, raw[section_name])
        else:
            sections[section_name] = default_val

    return Config(
        target=raw.get("target", defaults.target),
        **sections,
    )


_SOURCES_RESERVED_KEYS = frozenset({"allowed_schemes", "allowed_hosts"})


def _build_sources_config(raw_sources: dict[str, Any]) -> SourcesConfig:
    """Build SourcesConfig from raw YAML dict of source entries.

    Reserved top-level keys (``allowed_schemes``, ``allowed_hosts``)
    set the OWB-SEC-005 URL validation allowlists; every other key is
    a named source entry. Reserved keys accept lists or tuples of
    strings; malformed values fall back to the SourcesConfig defaults.
    """
    entries: dict[str, SourceEntryConfig] = {}
    allowed_schemes: tuple[str, ...] = ("https",)
    allowed_hosts: tuple[str, ...] = ()
    for name, entry_raw in raw_sources.items():
        if name in _SOURCES_RESERVED_KEYS:
            if isinstance(entry_raw, (list, tuple)):
                values = tuple(str(v) for v in entry_raw)
                if name == "allowed_schemes":
                    allowed_schemes = values
                elif name == "allowed_hosts":
                    allowed_hosts = values
            continue
        if not isinstance(entry_raw, dict):
            continue
        defaults = SourceEntryConfig()
        entries[name] = _merge_dataclass(SourceEntryConfig, defaults, entry_raw)
    return SourcesConfig(
        entries=entries,
        allowed_schemes=allowed_schemes,
        allowed_hosts=allowed_hosts,
    )
