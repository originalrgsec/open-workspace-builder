# Public API Changes

This file is the canonical record of public-API changes between
consecutive open-workspace-builder releases. Downstream consumers
(claude-workspace-builder and any future packages depending on OWB)
read this file to absorb breaking changes in their next sprint.

## v1.20.1 → v1.21.0

### Changed: `SecurityConfig.scanner_layers` defaults to `None`

- **Before:** `(1, 2, 3)`, whether or not a model was configured.
- **After:** `None` means that the user did not choose. `config.selected_layers(config)`
  gives the layers to run: the chosen ones, or 1, 2 and 3 if `models.security_scan` is
  set, or 1 and 2. `config.layer3_unavailable_reason(config)` says why Layer 3 cannot run. `Scanner()` without layers runs
  1 and 2, and 3 if it is given a `backend`.

**Consumer impact:** code that reads `scanner_layers` has to call `selected_layers`.
An existing config without a model behaves as before. One that names a model or lists
layer 3 has chosen Layer 3.

### Changed: a configured Layer 3 that cannot run makes the scan incomplete

- **Before:** `owb security scan` printed a warning and could exit 0.
- **After:** it exits 1, or 2 if something was found. `ScanReport.incomplete` is true
  when layer 3 is selected and `Scanner` was given no `backend`. The new field
  `ScanReport.semantic_missing` and property `Scanner.semantic_missing` say so.
  `scan_file` returns the same verdicts as before, so check the property.

### Changed: `owb migrate` runs Layer 3 when it is configured

Before, it selected Layer 3 and never ran it. If Layer 3 is configured but does not
check every file, `MigrateReport.layer3_not_run` gives the reason and the command
exits 1.

### Changed: `owb update` and `owb ecc update` run Layer 3 when it is configured

- **Before:** `owb update` always ran Layers 1 and 2, and `owb ecc update` did not read
  the configuration.
- **After:** both run the configured layers, and always 1 and 2. If Layer 3 is configured
  but does not check every file, they exit 1. The reason is in `UpdateSummary.layer3_not_run`
  and in `layer3_not_run` in `.update-log.jsonl`. `owb ecc update` still runs only Layer 1
  for the trusted repository, and now says so. The configuration can take that trust away
  and cannot give it to another repository.

A file that is blocked only because the model failed is recorded in the reputation ledger
as `unreviewed`, not as `confirmed_malicious`. `security.install_scan.InstallScanner` is
the scanner that all three install commands use. `run_update` without a scanner still runs
Layers 1 and 2.

### Changed: MCP tool `owb_security_scan`

Without `layers` it follows the configuration; before, it always ran 1 and 2. Layer 3
now really runs, after the cost confirmation. If it cannot run, the result is an error
with `incomplete` true and the reason in `layer3_not_run`.

### Changed: a security tool that failed is not reported as clean

- **Before:** `owb security scan`, `security sast`, `security secrets`, `audit deps`,
  `audit package` and `audit gate` could report "OK" when Semgrep, pip-audit, GuardDog,
  gitleaks or Trivy had failed.
- **After:** they name what was not checked and exit 1, or 2 if something was found.
  `audit gate` fails (exit 2), unless `fail_closed` is off. The MCP tools `owb_audit_deps`
  and `owb_audit_package` return an error with the same data.
- **JSON, added:** `failed` and `not_run` for each scanner in `owb security scan`;
  `not_looked_up` and `guarddog_ratings` for SCA; `files_scanned` for SAST. `audit deps`
  and `audit package` have all of these except `files_scanned`; `security sast` has
  `failed` and `files_scanned`. `packages_scanned` now holds only packages that at least
  one tool checked.
- **Python, added:** `SastReport.failed` and `files_scanned`; `failed`, `not_looked_up` and
  `not_run` on `AuditReport`, `GuardDogReport` and `FullAuditReport`;
  `GuardDogReport.ratings`; `audit_known_vulns(only=(name, version))`;
  `audit_malicious_code(collect_errors=True)`; `dep_discovery.discover_pins`.
- **Python, changed:** `run_semgrep`, `trivy.scan_filesystem` and the secrets backends raise
  `RuntimeError` when the tool gives no usable report. `run_full_audit` and
  `audit_single_package` report a GuardDog failure in `failed` or `not_run` and no longer
  raise it, so the pip-audit results are kept.
- **gitleaks:** if it skipped a file, `scan_path` raises `IncompleteSecretsScan`, a
  `RuntimeError` whose `findings` hold what it found. Versions before 8.21.3 are refused:
  they write the report, with the secrets, to a file named `-`.

`SastReport.rules_run` still holds the number of scanned files, as it always did. Use
`files_scanned`.

### Behavior changed: bundled `dependency-gate.py`

It blocks more commands; see the release notes. `PackageSpec` has a new field `channels`,
empty by default, and `Inspection` has one too. `ALLOWED_CONDA_CHANNELS` is a new list.
Hook input that is not a JSON object is denied.

### Behavior changed: `owb init` writes no `uv.toml`

An existing file is left alone.

**Removed** from `security.quarantine`: `compute_exclude_newer`, `generate_uv_toml` and
`render_uv_toml`.

### Added: names of files that were not opened

`ScanReport.out_of_scope_files`, and `out_of_scope_files` in the JSON report and the MCP
result. The MCP result names 200 at most and counts the rest in `out_of_scope_not_named`.
The JSON report also has `layer3_not_run`, and `incomplete` for a single file.
`Enumeration.out_of_scope` is now a read-only property.

### Changed: more files are opened

A file with no extension and no script header is scanned if it is executable or inside a
folder named `scripts`, `hooks` or `bin`.

## v1.19.0 → v1.20.0

### Added: `open_workspace_builder.security.install_commands`

`inspect_command(command, cwd=None, home=None)` returns an `Inspection` with the
packages, sources, package indexes and denials that a shell command implies. It runs nothing and uses
no network.

### Behavior changed: bundled `dependency-gate.py`

It blocks more commands; see the release notes. `PackageSpec` has two new fields with
defaults, `runner` and `cwd`. `INSTALL_VERBS`, `SHELL_TERMINATORS` and
`FLAGS_WITH_VALUE` are gone.

**Consumer impact:** a package that distributes its own copy of the hook has to update
that copy.

## v1.18.5 → v1.19.0

### Behavior changed: `Scanner.scan_directory` and `Scanner.scan_package`

- **Before:** `glob_pattern` defaulted to `"*.md"`, so only markdown files directly
  in the folder were opened.
- **After:** `glob_pattern` defaults to `None`, and every markdown file, script and
  `package.json` below the folder is opened. Passing a pattern works as before.

**Consumer impact:** a scan can report files it never opened before. Shell scripts in
a directory scan are judged by their contents.

### Added: `ScanReport` fields

`files_checked`, `out_of_scope`, `skipped`, `linked` and the property `incomplete`.
All have defaults. **Check `incomplete` before you treat a report as clean:** it is
true for an empty folder and whenever something was not checked.

### Added: `Scanner.scan_file(..., allow_scripts=False, semantic=True)`

The defaults keep the earlier behavior: shell scripts are refused, now including `.zsh`, `.bash` and
other shells, and files with a shell header and no extension. A file that
cannot be read now has the verdict `flagged` instead of `clean`.

### Added: `SecurityConfig.scan_max_*`

Six limits, listed in [Configuration](concepts/configuration.md#scan-limits).

### Changed: exit code of `owb security scan`

Exit 1 is new. It means the folder had nothing to check or some content was not
checked. CI jobs that scan an empty folder will now fail.

### Changed: MCP tool `owb_security_scan`

The result has `incomplete`. When it is true, the call is an MCP error result that
still carries `error` and every finding.

## v1.16.0 → v1.17.0

### Signature Changed — `sbom.builder.build_bom`

- **Before:** `build_bom(components, *, options=None) -> cyclonedx.model.bom.Bom`
- **After:** `build_bom(components, *, options=None) -> BomWithMetadata`

**Why:** OWB-S144. The previous implementation stashed OWB metadata
(`_owb_options`, `_owb_non_allowed_count`) on the vendored
`cyclonedx.model.bom.Bom` instance via `# type: ignore[attr-defined]`.
That leaked abstraction (upgrading CycloneDX could break OWB) and
dominated the pyright basic-mode error count. The new
`BomWithMetadata` dataclass (in `sbom._bom_metadata`) holds
`(bom, options, non_allowed_count)` adjacent to the underlying Bom
without touching it.

**Consumer impact:** direct callers of `build_bom` must read the
underlying Bom via `wrapped.bom` explicitly. `serialize_bom` and
`count_non_allowed_licenses` already accept the wrapper; other code
paths that previously treated the return as a bare `Bom` (for access
to `.components`, `.metadata`, etc.) need `wrapped.bom.components`.
No public OWB CLI command changes — the wrapper is internal plumbing.

**How to migrate:**

```python
# Old
bom = build_bom(components)
for c in bom.components:        # AttributeError after upgrade
    ...

# New
wrapped = build_bom(components)
for c in wrapped.bom.components:
    ...
```

### Changed Default — `SecurityConfig.fail_closed`

- **New field, default `True`** (`SecurityConfig.fail_closed: bool = True`).
- **Behaviour change:** when a wrapped dependency-gate tool (pip-audit,
  guarddog, license audit, quarantine, skill-quarantine) raises an
  unexpected exception, the gate now returns `passed=False` with a
  `"errored: ..."` detail instead of the previous `passed=True,
  "skipped — ... error: ..."`. Tool-not-installed is unchanged (still
  `passed=True, "skipped"`).

**Why:** OWB-S142. The previous shape was indistinguishable from
tool-missing, so an attacker who could induce a tool crash got a free
pass through the gate. Fail-closed is the correct default for a
security control.

**Consumer impact:** CI pipelines that legitimately want skip-on-error
semantics (e.g. flaky networks) can set `security.fail_closed: false`
in their OWB config. The errored path then labels the detail
`"errored (fail_closed=false): ..."` and the gate logs a WARNING so
the event stays visible.

### Added — `SecurityConfig.http_max_bytes`

- **New field, default `1_048_576`** (1 MiB).
- Documents the size-cap knob read by `security.quarantine._fetch_pypi_json`
  and `security.suppression_monitor._query_osv`.

**Why:** OWB-S143. Defensive-in-depth against a compromised or spoofed
PyPI/OSV endpoint returning a multi-megabyte payload. See CHANGELOG.

### Added — `sbom._bom_metadata.BomWithMetadata`

New internal dataclass. Exported through `sbom.builder` for type
annotations on direct callers, but the module is named with a leading
underscore to signal internal intent.

### Removed

- `bom._owb_options` attribute on `cyclonedx.model.bom.Bom` instances
  (was monkey-patched via `# type: ignore[attr-defined]`; replaced by
  `BomWithMetadata.options`).
- `bom._owb_non_allowed_count` attribute (same — replaced by
  `BomWithMetadata.non_allowed_count`).

Both removals are effectively internal; no consumer was expected to
read these attributes, and new regression tests assert the wrapped
`Bom` carries neither attribute going forward.

## v1.14.1 → v1.15.0

### Added

- **`open_workspace_builder.config.ModelsConfig.security_scan_cross_file`**
  (field) — new optional model string, defaults to `""`.
  - **Why:** OWB-S136 HIGH-1 fix. The semantic scanner's cross-file
    correlation layer dispatches through
    `ModelBackend.completion(operation="security_scan_cross_file")`,
    but that operation was missing from `_VALID_OPERATIONS`, so every
    cross-file invocation raised `ModelBackendError` at runtime.
  - **Consumer impact:** none required. If you leave the field unset,
    `_resolve_model` falls back to the `security_scan` model.
  - **When to set:** only if you want a dedicated model for cross-file
    correlation (typically a larger-context model, since the user
    message concatenates all files in the bundle).

### Removed

(none this release)

### Renamed

(none this release)

### Signature Changed

(none this release)

### Internal-only changes (no migration needed)

These do not affect consumers but are listed for transparency:

- `auth/google.py`: `_load_age_public_key` removed (private; zero
  callers in OWB or tests — superseded by callers passing keys
  directly).
- `metrics/baseline.py`: `_is_test_path` removed (private; zero
  callers, left over from an earlier baseline collector shape).
- `security/trivy.py`: `SAFE_COMMIT_SHA` module constant removed
  (unused; version-based checks use `SAFE_VERSION` +
  `COMPROMISED_VERSIONS`).
- `security/drift.py`: `DriftStatus` dataclass removed (drift logic
  uses the string constants `"ok"`, `"modified"`, etc. directly; the
  `DriftStatus` wrapper had zero callers).
- `security/quarantine.py`: `CveAuditFinding` dataclass,
  `parse_pip_audit_json`, and `collect_cve_exemptions` removed (zero
  callers in OWB or CI).

### Behaviour changes worth noting (no API change)

- **New ReDoS hardening in LLM JSON parsers.**
  `_llm_json.parse_json_object` and `parse_json_array` now cap input
  at 128 KiB before fence-regex matching
  (`_MAX_FENCE_INPUT = 131_072`). Legitimate LLM responses are well
  under this bound. Pathological inputs that previously risked
  catastrophic backtracking now fail fast with `ValueError("Could not
  parse ...")`. Same cap applied to the bracket fallback in
  `evaluator/generator._parse_test_cases`
  (`_MAX_BRACKET_INPUT = 131_072`). OWB-S136 HIGH-3 (CWE-1333).

- **LLM JSON error messages consolidated.** Five modules previously
  had slightly different phrasings for "could not parse LLM response
  as JSON". All now route through `_llm_json.parse_json_object`
  with a `context=` parameter; error messages are consistent across
  classifier, judge, org_layer, scorer, and semantic-scan paths.

- **`ModelsConfig` weight-vector defaults now deterministic.**
  `ManagerImpl._resolve_weight_vector` fell back to a uniform
  distribution over `REQUIRED_DIMENSIONS` (a `frozenset`). Key order
  was undefined. Now sorted. No change in weight values.

### Removal candidates (NOT removed this release — deferred to v2.0.0)

These public symbols have no known callers in OWB or tests, but
removing them is a breaking change and CWB (the primary consumer) is
currently dormant — we preserve them for the v1.x series pending a
future audit with CWB in active development.

- **`open_workspace_builder.llm.backend.ModelBackend.completion`**
  `response_format` parameter — accepted but never forwarded to the
  underlying litellm call (100% vulture confidence). Kept for now;
  any reliance on it by CWB would be silent. **Migration when
  removed:** drop the argument; set `response_format` inside your
  system prompt if needed.

- **`open_workspace_builder.cli`** `--non-interactive` flag on
  `metrics baseline` — accepted as a Click option but never read in
  the command body. **Migration when removed:** omit the flag.

### Scope and exclusions

- `src/open_workspace_builder/vendor/` is out of refactor-clean
  scope. Any dead code there is filed upstream at the ECC source and
  re-vendored per OWB-S131.
- `OrgLayerClassifier` is kept — tests exist in
  `tests/evaluator/test_org_layer.py`.

### Downstream coordination

- **CWB:** dormant per operator. This changelog is produced for
  future CWB resume or any external consumer. The
  `ModelsConfig.security_scan_cross_file` addition is backward
  compatible (default empty, fallback to `security_scan`) so no CWB
  action is required.
