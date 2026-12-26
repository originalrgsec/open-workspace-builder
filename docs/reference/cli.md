# CLI Reference

All commands accept `--help` for detailed usage information.

## `owb init`

Scaffold a new workspace.

```bash
owb init                          # interactive wizard on first run
owb init --from-vault ~/vault     # generate config from existing vault
owb init --no-wizard              # skip wizard, use defaults
owb init --target ~/workspace     # scaffold to a specific directory
owb init --dry-run                # preview without writing files
owb init --config my-config.yaml  # use a pre-written config file
```

On first run, the wizard walks through model provider selection, vault structure, ECC enablement, and security settings, then writes the result to `~/.owb/config.yaml`.

## `owb diff`

Detect workspace drift by comparing an existing workspace against the reference state.

```bash
owb diff ./workspace              # print human-readable report
owb diff ./workspace -o report.json  # also write JSON for automation
```

Reports files that are missing, outdated, modified, or extra (user additions).

## `owb migrate`

Bring an existing workspace up to date. Each changed file is reviewed interactively unless `--accept-all` is used.

```bash
owb migrate ./workspace           # interactive review
owb migrate ./workspace --accept-all  # batch mode
owb migrate ./workspace --dry-run     # preview without writing
```

Files that fail the security scanner are blocked from migration, and the exit code is 2. It is 1 if Layer 3 is [configured](#owb-security-scan) but did not check every file that needed it.

## `owb security scan`

Run the three-layer content scanner on files or directories.

A directory is scanned with everything below it, including `node_modules`: markdown, `package.json`, scripts, files that start with a script header (`#!`), and files with no extension that are executable or inside a folder named `scripts`, `hooks` or `bin`. Script types are `.py`, `.pyw`, `.sh`, `.bash`, `.zsh`, `.ksh`, `.fish`, `.command`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`, `.rb`, `.pl`, `.php`, `.ps1`, `.psm1`, `.bat`, `.cmd` and `.vbs`. Other types are not opened. The output counts them and names each one (`NOT CHECKED`, or `out_of_scope_files` in the JSON report). A native executable is a finding. An archive or a bundled `node_modules` folder is a warning.

```bash
owb security scan ./path              # scan file or directory
owb security scan ./path --layers 1,2 # structural + pattern only
owb security scan ./path --sca        # run SCA (pip-audit + GuardDog)
owb security scan ./path --sast       # run Semgrep SAST
owb security scan ./path --secrets    # run secrets scanning (gitleaks/ggshield)
owb security scan ./path --trivy      # run Trivy multi-ecosystem scan
owb security scan ./path --all        # enable all scanners
owb security scan ./path --correlate  # cross-file correlation (requires Layer 3)
owb security scan ./path -o report.json  # write JSON report
```

Layers: 1 (structural), 2 (pattern), 3 (semantic/LLM). Layer 3 requires the `llm` package extra and a configured model. Layer 3 is on if you configured it: `models.security_scan` names a model, or `security.scanner_layers` includes 3. Otherwise Layers 1 and 2 run, and the output says that Layer 3 is not configured. If Layer 3 is configured and cannot run, the scan is incomplete and never ends as clean. To leave it out, pass `--layers 1,2` or set `security.scanner_layers: [1, 2]`. Asking for Layer 3 with `--layers` when it cannot run is a usage error. SCA and SAST scanners are enabled by default as of v1.2.0.

Exit codes:

- `2`: something was found.
- `1`: nothing was found, but the scan is not clean. The folder had nothing to check, some content was not checked, Layer 3 is configured and could not run, or one of the extra scanners failed. The output gives each reason.
- `0`: every file in scope was checked and is clean.

What the extra scanners (`--sca`, `--sast`, `--secrets`, `--trivy`) could not do is in the output and in the JSON report, per scanner:

- `NOT CHECKED` (`failed`): the tool started and failed, for all or some packages, for example without a network. The scan exits 1, or 2 if something was found.
- `not run` (`not_run`): the tool is not installed. The exit code does not change.
- `not looked up` (`not_looked_up`, SCA only): the dependency is not on PyPI, or pip-audit does not know its version. The exit code does not change. pip-audit looks up each version that a requirements file or `pyproject.toml` pins with `==`. For other dependencies it uses the version installed next to OWB, which can differ from yours.
- `not fully checked` (`errors`, SAST only): Semgrep could not read all of a file, which is common for templates. The exit code does not change.

GuardDog also rates the risk of a package. It gives some harmless packages a high rating, PyYAML for example, so OWB prints the rating (`guarddog_ratings`) and does not count it as a finding.

Before v1.19.0, a directory scan opened only the `.md` files directly inside it and exited 0 when there were none.

Limits per scan are 1 MiB for one file, 5,000 files, 100 MB in total and 300 seconds. Layer 3 stops at 100 files or 1 MiB. Reaching a limit exits 1 or 2, never 0. See [Configuration](../concepts/configuration.md#scan-limits) to change them.

### `owb security sast`

Run Semgrep SAST on a target path.

```bash
owb security sast ./path              # run Semgrep on target
owb security sast ./path --format json   # JSON output
owb security sast ./path --format sarif  # SARIF output
```

Exit codes: 2 (a finding with severity ERROR), 1 (Semgrep is missing or failed, for example because it could not download its rules), 0 (otherwise). Files that Semgrep could not fully read are listed and do not change the exit code.

### `owb security drift`

Check for directive drift against a stored baseline. The baseline is stored per-workspace at `<workspace>/.owb/drift-baseline.json`, so each project tracks its own directive state independently.

```bash
owb security drift ./workspace            # check for directive drift
owb security drift ./workspace --update-baseline  # create/update baseline
owb security drift ./workspace --json     # JSON output
owb security drift ./workspace --files "*.md"  # filter by glob
owb security drift ./workspace --baseline /custom/path.json  # custom baseline path
```

Exit codes: 0 (no drift), 1 (drift detected), 2 (no baseline exists).

### `owb security secrets`

Scan for hardcoded secrets. Default scanner: gitleaks (zero-config, fully local). Opt-in: ggshield (requires `GITGUARDIAN_API_KEY`). gitleaks must be version 8.21.3 or later.

Exit codes: 2 (secrets found), 1 (the scanner is missing or failed), 0 (clean).

```bash
owb security secrets ./path               # scan for hardcoded secrets
owb security secrets ./path --scanner ggshield  # use ggshield instead
owb security secrets ./path --format json      # JSON output
```

### `owb security trivy`

Run a multi-ecosystem vulnerability scan via Trivy. Requires Trivy v0.69.3 installed. Blocks compromised versions (0.69.4-0.69.6). It exits 1 if Trivy is missing or failed.

```bash
owb security trivy ./path                 # multi-ecosystem vulnerability scan
owb security trivy ./path --severity CRITICAL  # filter by severity
owb security trivy ./path --json          # JSON output
```

### `owb security hooks`

Manage pre-commit hook installation for supply chain protection.

```bash
owb security hooks install ./workspace    # install pre-commit hooks
owb security hooks status ./workspace     # show hook status
```

## `owb update`

Update content from named upstream sources.

```bash
owb update ecc                    # update ECC source
owb update <source>               # update any configured source
owb ecc update                    # backward-compatible alias
owb ecc update --accept-all       # auto-accept clean files
owb ecc status                    # show pinned commit, flag history
```

Both update commands exit 1 if Layer 3 is [configured](#owb-security-scan) but did not check every file. `owb ecc update` runs Layer 1 only for the trusted Everything Claude Code repository, and says so.

## `owb eval`

Evaluate skills using the multi-stage pipeline: classify, generate tests, execute, score, decide.

```bash
owb eval ./path/to/skill              # evaluate a new skill
owb eval ./path/to/skill --compare    # compare against existing version
```

## `owb audit`

Run supply chain and license audits.

```bash
owb audit deps                        # pip-audit + GuardDog scan
owb audit package <name>              # audit a single package before install
owb audit licenses                    # check dependency licenses
owb audit check-suppressions          # review suppression registry
owb audit pins                        # check pin advancement opportunities
owb audit pins --auto-advance         # auto-advance clean candidates
owb audit pins --bypass pkg==1.0      # bypass quarantine with justification
owb audit gate <package>              # run full pre-install security gate
owb audit gate <package> --version 1.0    # check specific version
owb audit gate --all                  # check all direct dependencies
owb audit gate --json                 # JSON output
```

`owb audit deps` and `owb audit package` exit 2 if something was found and 1 if a lookup failed or GuardDog was needed and could not run. `owb audit package` also exits 1 if PyPI does not have the package. A package that is not installed is looked up in pip-audit only if you give `--version`; without it, the output says `not looked up` and the exit code does not change. `owb audit gate` fails a check whose tool failed, and passes one whose tool is not installed.

## `owb stage`

Show or advance the current product lifecycle stage.

```bash
owb stage status                          # show current stage and exit criteria
owb stage promote                         # verify criteria and advance stage
```

## `owb auth`

Manage API keys and authentication credentials.

```bash
owb auth setup                        # configure API key via secrets backend
owb auth google                       # run Google OAuth flow for Sheets export
owb auth google-store                 # store Google OAuth client credentials
```

`owb auth google-store` accepts `--client-id` and `--client-secret` flags, encrypts them via the configured secrets backend, then `owb auth google` runs the OAuth InstalledAppFlow to obtain refresh tokens.

## `owb validate`

Validate skill files against the AgentSkills specification.

```bash
owb validate ./path/to/skill          # validate a single skill
owb validate ./skills/                # validate all skills in directory
```

## `owb metrics`

Token consumption tracking, cost analysis, and budget management.

### `owb metrics baseline`

Collect code quality baseline metrics for a project.

```bash
owb metrics baseline ./project            # collect code quality baseline
owb metrics baseline ./project --tag-range v1.0.0..v1.2.0  # scoped to range
owb metrics baseline ./project --json     # JSON output
owb metrics baseline ./project --output-dir ./reports  # custom output
```

### `owb metrics tokens`

Report token consumption and API-equivalent costs from Claude Code session files.

```bash
owb metrics tokens                                # full report, text format
owb metrics tokens --format json                  # JSON output
owb metrics tokens --since 20260301 --until 20260331  # date range filter
owb metrics tokens --project myproject            # filter by project name
owb metrics tokens --claude-dir ~/.claude         # custom Claude data dir
```

### `owb metrics export`

Export token data to Google Sheets or Excel.

```bash
owb metrics export --format gsheets --sheet-id SHEET_ID   # Google Sheets
owb metrics export --format xlsx --output report.xlsx     # Excel file
owb metrics export --format gsheets --sheet-id ID --since 20260301
```

Google Sheets export requires the `[sheets]` extra and configured OAuth credentials (see `owb auth google`). Excel export requires the `[xlsx]` extra.

### `owb metrics record`

Record session costs to a local JSONL ledger. Designed to be called from a Claude Code session-end hook.

```bash
owb metrics record                                # record all sessions
owb metrics record --story OWB-S076               # tag with story ID
owb metrics record --ledger ~/.owb/data/ledger.jsonl  # custom ledger path
owb metrics record --claude-dir ~/.claude         # custom Claude data dir
```

Skips sessions already in the ledger (deduplicates by session ID).

### `owb metrics sync`

Record sessions and optionally export to Google Sheets in one command. Designed for sprint-close hooks.

```bash
owb metrics sync                                  # record only
owb metrics sync --sheet-id SHEET_ID              # record + export to Sheets
owb metrics sync --story OWB-S076 --sheet-id ID   # tag and export
```

### `owb metrics forecast`

Show monthly cost forecast from ledger data.

```bash
owb metrics forecast                              # text output
owb metrics forecast --format json                # JSON output
owb metrics forecast --current-date 2026-03-28    # override current date
owb metrics forecast --ledger ~/.owb/data/ledger.jsonl
```

Extrapolates month-to-date cost to a projected monthly total based on daily average.

### `owb metrics budget-check`

Check month-to-date cost against a budget threshold. Exits with code 2 if over budget.

```bash
owb metrics budget-check --threshold 200          # check against $200/mo
owb metrics budget-check --threshold 200 --current-date 2026-03-28
```

Exit codes: 0 = under budget, 2 = over budget. Useful in hook scripts.

### `owb metrics by-story`

Show cost breakdown grouped by story ID from ledger data.

```bash
owb metrics by-story                              # text output
owb metrics by-story --format json                # JSON output
owb metrics by-story --since 20260301             # date filter
```

Requires sessions to have been recorded with `--story` tags via `owb metrics record`.

## Global Options

| Flag | Description |
|------|-------------|
| `--config PATH` | Use a specific config file instead of auto-detected |
| `--dry-run` | Preview actions without writing files |
| `--verbose` | Enable detailed output |
| `--version` | Print version and exit |
| `--help` | Show help for any command |

## Optional Dependencies

Install extras for additional functionality:

```bash
pip install "open-workspace-builder[sheets]"   # Google Sheets export
pip install "open-workspace-builder[xlsx]"     # Excel export
pip install "open-workspace-builder[llm]"      # Layer 3 semantic scanner
pip install "open-workspace-builder[mcp]"      # MCP server
pip install "open-workspace-builder[hooks]"    # Pre-commit hook management
pip install "open-workspace-builder[audit]"    # pip-audit dependency scanning
pip install "open-workspace-builder[sast]"     # Semgrep SAST
pip install "open-workspace-builder[secrets]"  # ggshield (optional, gitleaks needs no extra)
```
