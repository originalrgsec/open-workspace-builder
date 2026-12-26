# Supply Chain Security

**Software supply chain assurance (SSCA)** protects the integrity of the tools, dependencies, and content that enter a development environment. OWB applies SSCA to the AI workspace itself — scanning dependencies, quarantining new packages, auditing licenses, and verifying content provenance before anything reaches your sessions.

## What OWB protects

OWB's supply chain protections cover two attack surfaces:

1. **Python dependencies** — packages installed via pip/uv that OWB or downstream tools depend on
2. **Workspace content** — skills, agents, rules, and templates sourced from upstream repositories

Both surfaces are scanned before content enters the workspace. The principle is simple: nothing gets installed or deployed without passing a security gate.

## Supply chain capabilities

### Package quarantine

OWB enforces a 7-day quarantine on newly published packages via `exclude-newer` in `pyproject.toml`. The `owb audit pins` command checks pinned dependencies against PyPI publication dates and identifies packages that have aged past the quarantine window and are safe to advance.

This protects against supply chain attacks that rely on compromised packages being installed quickly before the community detects the compromise. The March 2026 litellm incident (versions 1.82.7 and 1.82.8 compromised within hours of publication) is the concrete example that drove this feature.

### Pre-install SCA gate

Before any package is installed, `owb audit package <name>` runs:

- **pip-audit** — checks for known vulnerabilities against the OSV database
- **GuardDog** — heuristic malware detection (typosquatting, obfuscated code, suspicious install hooks)
- **License check** — verifies the package license against the allowed-licenses policy
- **OSS health check** — evaluates maintenance cadence, bus factor, security posture, and community health

An inline policy rule in the workspace instructs the AI coding assistant to run this gate before any `pip install` or `uv add` command.

### Dependency gate for AI assistants

OWB ships `dependency-gate.py`, a hook that an AI coding assistant runs before each shell command. It is a single file that needs only Python 3.9 or later. OWB does not install it: copy it and register it yourself, as the header of the file shows.

It reads the command as a shell would and blocks:

- **an install or a one-off run** (`pip`, `uv`, `pipx`, `conda`, `mamba`, `npm`, `pnpm`, `yarn`, `bun`, `npx`, `bunx`, `uvx` and similar) of a package with a license that is not allowed, or published less than 7 days ago
- **a package from a repository or URL,** unless you list it as first-party
- **an install from another package index or registry,** unless you list its host in `ALLOWED_INDEX_HOSTS`
- **an install from another conda channel,** unless you list it in `ALLOWED_CONDA_CHANNELS` (`conda-forge`, `defaults`, `main` and `r` are listed)
- **a command line tool that installs agent skills,** such as `npx skills add`
- **a download, clone or copy into the skill folder** of Claude Code, Codex, Cursor, Gemini or `~/.agents`. This includes `git pull`, `hg`, `svn`, `degit`, and a download that is piped into `tee` or a redirection
- **a download that is sourced as a script,** such as `curl ... | source /dev/stdin` or `source <(curl ...)`
- **an install that gets its package names from `xargs`,** because they are not known before it runs. For local folders write `pip install -e ./{}`: a bare `-e {}` could also be a repository address
- **what it cannot check:** a requirement file that cannot be read, an unknown option before the name of a tool, more than 500 packages at once, and checks that take too long or fail

A tool that the project already has in `node_modules`, or at the exact version in its lock file, runs without a check.

**conda packages** are looked up on anaconda.org, in the channels that the command names. If it names none, the gate checks every channel in `CONDA_DEFAULT_CHANNELS` (`conda-forge` and `main`) that has the package, and all of them must pass. It does not read `.condarc`. A package without a version can take several seconds, and a very large one can time out and is then blocked: name the version (`name==1.2.3`), which is much faster. A `python` package is not checked.

**Reminders.** Some installs are not checked, and the gate only prints a reminder:

- `cargo`, `go` and `brew`
- dependencies that a project lists itself, as with `pip install .`, `-r pyproject.toml`, `poetry install`, and `uv sync` without `--locked` or `--frozen`
- packages listed in a conda `environment.yml`

**`bun add --config <file>`** is blocked if the file name is a `.toml`, because bun installs the word after a bare `--config` as a package. Write `--config=<file>`.

**What it cannot see:** package names in variables, strings built for `eval`, encoded commands, aliases, scripts that install something themselves, text piped into a shell (`curl ... | sh`), updates of what is already installed, skill folders whose path comes from another command (`$(ls ...)`, `find -exec`, `xargs`), package managers that it does not know, changes that an agent makes to `node_modules`, a lock file or the gate's own cache, and files written by tools other than the shell. It is a guard against mistakes and careless agents, not a sandbox.

The gate stops after 50 seconds at most and then blocks the command, on Windows too. CI compares its option tables with the real `npm`, `uv`, `yarn`, `pnpm`, `bun` and `pipx`.

### Secrets scanning

Pre-commit hooks run **gitleaks** (or optionally **ggshield**) on every commit to prevent API keys, tokens, passwords, and other secrets from entering the repository.

### Multi-ecosystem SCA

**Trivy** (pinned to a verified-safe version) provides vulnerability scanning across Python, Node.js, Go, and Rust ecosystems. This catches vulnerabilities in transitive dependencies that pip-audit alone would miss.

### Suppression monitoring

Known false positives are tracked in a suppression registry. The `owb audit check-suppressions` command queries the OSV API to check whether upstream fixes have landed for suppressed CVEs. A weekly CI job opens GitHub issues when fixes become available, ensuring suppressions do not become permanent.

### Skills and their scripts

A skill is a folder: instructions, scripts and sometimes a bundled `node_modules`. A hostile skill can keep its instructions ordinary and put the payload in a script. `owb security scan` opens the whole folder and reports:

- a download piped into a shell, or hidden content that is decoded and executed (critical)
- a script that downloads or decodes something on one line and runs it on another, also through a helper function (critical)
- a script that both downloads from the network and starts other programs (warning)
- an npm install hook in `package.json` (warning)
- a `SKILL.md` that tells the agent to run a bundled script as a setup step (warning)
- native executables (critical), archives and bundled `node_modules` folders (warning)

These rules find known shapes. An author who knows them can avoid them, so read a skill's scripts before you install it.

### Content provenance

When OWB pulls content from upstream sources (`owb update`), the security scanner checks every file before it is accepted. Layers 1 and 2 always run. Layer 3 runs if you [configured it](security.md#layer-3-semantic-analysis); if it cannot, the command says so and exits 1. `owb ecc update` runs Layer 1 only for the trusted Everything Claude Code repository, and says so. The reputation ledger tracks source history: how many updates have been clean, how many have been flagged, and what the overall trust posture of each source is. Sources that exceed a flag threshold are recommended for removal.

### AI extension SBOMs

OWB produces a CycloneDX 1.6 (and optionally SPDX 2.3) Software Bill of Materials for the AI extension surface of any workspace: every skill, agent, slash command, and MCP server. Each component is enriched with provenance (frontmatter, install-record, git history, or local), declared capabilities (tools, MCP connections, network, env keys, transport), a detected license cross-referenced against the bundled allowed-licenses policy, and a first-add timestamp. The same `owb sbom quarantine` command applies a 7-day window to AI extensions that the package quarantine applies to Python dependencies, so a freshly-imported skill gets the same hygiene treatment as a freshly-published pip package. See the [AI Extension SBOMs concept page](sbom.md) and the [SBOM howto](../howto-sbom.md) for the full model and worked examples.

## What OWB does not protect

OWB's SSCA protects the AI workspace and its development dependencies. It does not protect the artifacts you ship to production. If you are building a web application, OWB scans the tools and libraries you use during development, not the application's runtime dependencies (unless they overlap). Production supply chain assurance requires additional tooling in your CI/CD pipeline.

## Related concepts

- [IDP for AI Coding](idp-for-ai-coding.md) — the platform model that SSCA fits within
- [Policy as Code](policy-as-code.md) — the enforcement mechanism for supply chain policies
- [Security Model](security.md) — the three-layer scanner that content passes through
- [AI Extension SBOMs](sbom.md) — the CycloneDX/SPDX Software Bill of Materials for the AI workspace surface
