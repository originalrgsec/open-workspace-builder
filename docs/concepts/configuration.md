# Configuration

OWB uses a three-layer configuration system. Any setting you omit falls back to the layer below.

## Layer Priority

1. **CLI flags** (highest priority): Override any config value from the command line.
2. **User config file**: `~/.owb/config.yaml` (auto-detected) or any path via `--config`.
3. **Built-in defaults** (lowest priority): Sensible values that work out of the box.

The setup wizard (`owb init` on first run) generates `~/.owb/config.yaml` interactively. Subsequent runs load it automatically.

## Config Sections

| Section | Controls |
|---------|----------|
| `vault` | Obsidian vault name, parent directory, assistant name, template selection |
| `ecc` | ECC catalog enabled/disabled, target directory, agent/command/rule lists |
| `skills` | Which custom skills to install |
| `agent_config` | Workspace config file directory and filename |
| `models` | Per-operation LLM model strings (LiteLLM provider/model format) |
| `security` | Active pattern sets, scanner layer selection, SCA/SAST/Trivy/secrets toggles |
| `trust` | Trust tier policy selection |
| `marketplace` | Output format (generic, anthropic, openai) |
| `secrets` | Secrets backend selection (env, sops, keychain, bitwarden); SOPS custom paths (`sops_age_identity`, `sops_config_file`) |
| `tokens` | Token tracking: ledger path, budget threshold, auto-record |
| `paths` | Config, data, and credentials directory paths |
| `context_templates` | Whether to deploy personal context files |

## Name-Aware Resolution

OWB resolves configuration paths from the binary name at runtime. When invoked as `owb`, it reads from `~/.owb/config.yaml`. When invoked as `mwb` (or any other downstream wrapper), it reads from `~/.mwb/config.yaml`. This enables vendor-specific packages to share OWB's engine while maintaining separate configuration namespaces.

The `claude_md` YAML key is accepted as a backward-compatible alias for `agent_config`.

## Model Configuration

Models are specified using LiteLLM's `provider/model` format, which means OWB works with any LLM provider:

```yaml
models:
  default: anthropic/claude-sonnet-4-20250514
  security_scan: anthropic/claude-haiku-4-20250514
  eval: anthropic/claude-sonnet-4-20250514
```

Supported providers include Anthropic, OpenAI, Ollama, Azure, AWS Bedrock, and any other provider supported by LiteLLM.

## Token Tracking Configuration

The `tokens` section controls the cost tracking and budget alert system:

```yaml
tokens:
  ledger_path: ""              # default: ~/.owb/data/ledger.jsonl
  budget_threshold: 200.0      # monthly budget in dollars (0 = disabled)
  auto_record: false           # enable session-end hook recording
```

## Security Configuration

The `security` section controls which scanners are active in the unified scan pipeline:

```yaml
security:
  sca_enabled: true               # SCA via pip-audit + Trivy (default: true as of v1.2.0)
  sast_enabled: true              # SAST pattern matching (default: true as of v1.2.0)
  trivy_enabled: false            # include Trivy in unified scan
  secrets_enabled: false           # include secrets scanning in unified scan
  secrets_scanner: "gitleaks"      # "gitleaks" (default, local) or "ggshield" (requires API key)
```

`sca_enabled` and `sast_enabled` defaulted to `false` in earlier versions. As of v1.2.0, both default to `true`. Existing configs that explicitly set these to `false` will continue to be respected.

### Scan limits

`owb security scan` on a directory stops at these limits and reports an incomplete scan. The values shown are the defaults.

```yaml
security:
  scan_max_file_bytes: 1048576        # one file
  scan_max_files: 5000                # files in one scan
  scan_max_total_bytes: 104857600     # all files together
  scan_max_seconds: 300               # whole scan, checked between files
  scan_max_semantic_files: 100        # files sent to the Layer 3 model
  scan_max_semantic_bytes: 1048576    # bytes sent to the Layer 3 model
```

### Custom Model Pricing

Override API-equivalent pricing for models not in the built-in registry by creating `~/.owb/pricing.yaml`:

```yaml
my-custom-model:
  input_per_mtok: 3.0
  output_per_mtok: 15.0
  cache_write_per_mtok: 3.75
  cache_read_per_mtok: 0.30
```

### Google Sheets Export Setup

To export token data to Google Sheets:

1. Install the Sheets extra: `pip install "open-workspace-builder[sheets]"`
2. Store your Google OAuth client credentials: `owb auth google-store --client-id YOUR_ID --client-secret YOUR_SECRET`
3. Run the OAuth flow: `owb auth google`
4. Export: `owb metrics export --format gsheets --sheet-id YOUR_SHEET_ID`

Credentials are encrypted using the configured secrets backend (sops, keychain, bitwarden, or env).

## SOPS Backend Configuration

The SOPS backend delegates to [himitsubako](https://pypi.org/project/himitsubako/)'s SOPS integration (age recipients, encrypted-at-rest, git-friendly). Four fields under the `secrets:` block are relevant when `backend: sops`:

| Field | Default | Purpose |
|-------|---------|---------|
| `sops_secrets_file` | `.secrets.enc.yaml` | Path to the encrypted secrets file, relative to the workspace root. |
| `sops_age_identity` | `None` (env/default) | Absolute or `~`-expanded path to the age identity file. Propagated to sops as `SOPS_AGE_KEY_FILE`. Use when your age key lives outside `~/.config/sops/age/keys.txt`. |
| `sops_config_file` | `None` (default discovery) | Path to a custom `.sops.yaml`. Passed to sops as `--config`. Use when you keep the sops config somewhere other than the workspace root. |
| `sops_secrets_file` | see above | — |

When `sops_age_identity` is unset, sops reads `SOPS_AGE_KEY_FILE` from the environment or falls back to the default location. Setting the field in `workspace.yaml` removes the need to export that environment variable in every shell.

Example — age key stored outside the default location:

```yaml
secrets:
  backend: sops
  sops_secrets_file: .secrets.enc.yaml
  sops_age_identity: ~/keys/age/owb.txt
  sops_config_file: ~/keys/.sops.yaml
```

If a configured path points at a file that does not exist, OWB fails loudly at backend construction rather than silently falling back to the default — misconfiguration is surfaced immediately.

## Sources Configuration

The `sources:` section maps upstream content sources (ECC forks, custom
registries) to their `repo_url` / `pin` / discovery settings. Two
reserved keys control OWB-SEC-005 URL validation applied to every
clone:

| Reserved key | Default | Purpose |
|---|---|---|
| `allowed_schemes` | `[https]` | URL schemes permitted for `git clone`. Rejects `file://`, `ssh://`, `git://`, `http://`, and other dangerous schemes. |
| `allowed_hosts` | `[]` (any) | Optional hostname allowlist. Empty means any host is accepted; non-empty restricts clones to the listed hosts (case-insensitive, trailing-dot normalised). |

Validation runs at every call site that dispatches `git clone` — both
the multi-source updater (`owb sources update`) and the ECC upstream
sync path (`owb ecc update`). An attacker with write access to
`vendor/ecc/.upstream-meta.json` cannot bypass the default scheme
allowlist by setting `repo_url` to `file:///etc/passwd` or
`--upload-pack=evil`; the validator rejects the metadata load before
the subprocess fires.

Example — lock down to GitHub over https:

```yaml
sources:
  allowed_schemes:
    - https
  allowed_hosts:
    - github.com
  ecc:
    repo_url: https://github.com/originalrgsec/everything-claude-code
    pin: v1.0.0
```

Example — opt in to `ssh://` for a private mirror:

```yaml
sources:
  allowed_schemes:
    - https
    - ssh
  internal:
    repo_url: ssh://git@internal.example.com/content
    pin: main
```

## Optional Dependency Groups

| Extra | Provides | Install |
|-------|----------|---------|
| `[sheets]` | Google Sheets export for token tracking | `pip install "open-workspace-builder[sheets]"` |
| `[xlsx]` | Excel export for token tracking | `pip install "open-workspace-builder[xlsx]"` |
| `[llm]` | Layer 3 semantic scanner | `pip install "open-workspace-builder[llm]"` |
| `[mcp]` | MCP server for AI desktop clients | `pip install "open-workspace-builder[mcp]"` |
| `[dev]` | Development dependencies (pytest, ruff) | `pip install "open-workspace-builder[dev]"` |

## Example Config

See [`config.example.yaml`](https://github.com/originalrgsec/open-workspace-builder/blob/main/config.example.yaml) in the repository root for the full schema with inline comments documenting every key.

## Related concepts

- [Policy as Code](policy-as-code.md) — inline rules and scanner patterns configured through this system
- [IDP for AI Coding](idp-for-ai-coding.md) — why consistent configuration matters for workspace provisioning
