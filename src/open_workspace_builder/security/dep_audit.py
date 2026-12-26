"""Dependency supply-chain scanner: known-vuln audit (pip-audit) + malicious-code detection (guarddog).

Layer A uses the pip-audit Python API to check installed packages against the OSV database.
Layer B shells out to ``uvx guarddog`` (isolated tool, not imported) and parses JSON stdout.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from open_workspace_builder.security.tool_errors import failure_reason, one_line


# ── Dataclasses ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class VulnFinding:
    """A single known-vulnerability finding from pip-audit."""

    package: str
    installed_version: str
    vuln_id: str
    fix_version: str | None
    description: str


@dataclass(frozen=True)
class AuditReport:
    """Aggregated pip-audit results.

    ``skipped`` names every package without a result. ``failed`` and
    ``not_looked_up`` give the reason as ``"<package>: <reason>"``: a lookup that
    failed, or a package whose version is not known.
    """

    findings: tuple[VulnFinding, ...]
    skipped: tuple[str, ...]
    fix_suggestions: tuple[str, ...]
    failed: tuple[str, ...] = ()
    not_looked_up: tuple[str, ...] = ()
    not_run: str | None = None


@dataclass(frozen=True)
class GuardDogFinding:
    """A single malicious-code finding from guarddog."""

    package: str
    rule_name: str
    severity: str
    file_path: str
    evidence: str


@dataclass(frozen=True)
class GuardDogReport:
    """Aggregated guarddog results.

    ``ratings`` holds packages that GuardDog 3 gives a risk rating. It rates some
    harmless packages too, so they are not findings, but they are not ``clean``.
    """

    flagged: tuple[GuardDogFinding, ...]
    clean: tuple[str, ...]
    failed: tuple[str, ...] = ()
    not_looked_up: tuple[str, ...] = ()
    not_run: str | None = None
    ratings: tuple[str, ...] = ()


@dataclass(frozen=True)
class FullAuditReport:
    """Combined pip-audit + guarddog report."""

    vuln_report: AuditReport
    guarddog_report: GuardDogReport

    @property
    def failed(self) -> tuple[str, ...]:
        """Lookups that started and failed."""
        return self._tagged(self.vuln_report.failed, self.guarddog_report.failed)

    @property
    def not_looked_up(self) -> tuple[str, ...]:
        """Packages that a tool had no way to look up."""
        return self._tagged(self.vuln_report.not_looked_up, self.guarddog_report.not_looked_up)

    @property
    def not_run(self) -> tuple[str, ...]:
        """Tools that are not installed."""
        return tuple(r for r in (self.vuln_report.not_run, self.guarddog_report.not_run) if r)

    @staticmethod
    def _tagged(vulns: tuple[str, ...], guarddog: tuple[str, ...]) -> tuple[str, ...]:
        return (*(f"pip-audit: {v}" for v in vulns), *(f"GuardDog: {g}" for g in guarddog))


class ToolNotInstalled(RuntimeError):
    """An external tool is missing, so its check did not run."""


# ── Suppressions ─────────────────────────────────────────────────────────


def _load_suppressions(path: Path | None) -> dict[str, list[str]]:
    """Load guarddog suppressions YAML.

    Returns mapping of ``{package_name: [rule_name, ...]}``.
    """
    if path is None or not path.is_file():
        return {}

    import yaml

    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        return {}

    result: dict[str, list[str]] = {}
    for entry in data.get("suppressions", []):
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package", "")
        rule = entry.get("rule", "")
        if pkg and rule:
            result.setdefault(pkg, []).append(rule)
    return result


def _default_suppressions_path() -> Path:
    """Return the path to the bundled suppressions YAML."""
    return Path(__file__).parent / "data" / "dep_audit_suppressions.yaml"


# ── Layer A: pip-audit (Python API) ──────────────────────────────────────


def audit_known_vulns(
    fix: bool = False,
    *,
    only: tuple[str, str | None] | None = None,
) -> AuditReport:
    """Scan installed packages for known vulnerabilities via pip-audit.

    Uses the pip-audit Python API (``pip_audit._service``,
    ``pip_audit._dependency_source``) against the OSV database.

    Parameters
    ----------
    fix:
        When *True*, include fix-version suggestions in the report.
    only:
        Look up this ``(name, version)`` instead of the whole environment. It does
        not have to be installed. Without a version, the installed one is used.
    """
    try:
        from packaging.version import InvalidVersion, Version
        from pip_audit._dependency_source.pip import PipSource
        from pip_audit._service.interface import ResolvedDependency, SkippedDependency
        from pip_audit._service.osv import OsvService
    except ImportError as exc:
        raise ImportError(
            "pip-audit is required for vulnerability scanning. "
            "Install it with: uv pip install pip-audit"
        ) from exc

    service = OsvService()

    findings: list[VulnFinding] = []
    skipped: list[str] = []
    fix_suggestions: list[str] = []
    failed: list[str] = []
    not_looked_up: list[str] = []

    if only is not None:
        name, version = only
        version = version or _installed_version(name)
        dependencies = []
        if version is None:
            skipped.append(name)
            not_looked_up.append(f"{name}: not installed, and no exact version is given")
        else:
            try:
                dependencies.append(ResolvedDependency(name, Version(version)))
            except InvalidVersion as exc:
                skipped.append(name)
                failed.append(f"{name}: {one_line(exc)}")
    else:
        try:
            dependencies = list(PipSource().collect())
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"pip-audit could not list packages: {one_line(exc)}") from exc

    for dep in dependencies:
        if isinstance(dep, SkippedDependency):
            skipped.append(dep.name)
            not_looked_up.append(f"{dep.name}: {one_line(dep.skip_reason)}")
            continue

        if not isinstance(dep, ResolvedDependency):
            continue

        dep_name = dep.name
        dep_version = str(dep.version)
        try:
            _resolved, vulns = service.query(dep)
            for vuln in vulns:
                fix_ver = str(vuln.fix_versions[0]) if vuln.fix_versions else None
                findings.append(
                    VulnFinding(
                        package=dep_name,
                        installed_version=dep_version,
                        vuln_id=str(vuln.id),
                        fix_version=fix_ver,
                        description=vuln.description,
                    )
                )
                if fix and fix_ver:
                    fix_suggestions.append(f"{dep_name}=={fix_ver}")
        except Exception as exc:  # noqa: BLE001
            skipped.append(dep_name)
            failed.append(f"{dep_name}: {type(exc).__name__}: {one_line(exc)}")

    return AuditReport(
        findings=tuple(findings),
        skipped=tuple(skipped),
        fix_suggestions=tuple(fix_suggestions),
        failed=tuple(failed),
        not_looked_up=tuple(not_looked_up),
    )


def _installed_version(name: str) -> str | None:
    from importlib.metadata import PackageNotFoundError, version

    try:
        return version(name)
    except (PackageNotFoundError, ValueError):
        return None


# ── Layer B: guarddog (subprocess) ───────────────────────────────────────


def _run_guarddog(package: str) -> dict:
    """Shell out to ``uvx guarddog pypi scan <package>`` and return parsed JSON."""
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off"}
    try:
        proc = subprocess.run(
            ["uvx", "guarddog", "pypi", "scan", package, "--output-format", "json"],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
    except FileNotFoundError as exc:
        raise ToolNotInstalled(
            "guarddog requires uvx. Install uv first: https://docs.astral.sh/uv/"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"guarddog timed out scanning {package}") from exc

    stdout = proc.stdout.strip()
    if not stdout or proc.returncode != 0:
        reason = failure_reason(proc.returncode, proc.stderr)
        raise RuntimeError(f"guarddog failed for {package} ({reason})")

    try:
        raw = json.loads(stdout)
    except json.JSONDecodeError:
        raw = None
    if not isinstance(raw, dict) or not raw:
        raise RuntimeError(
            f"guarddog returned non-JSON or an empty report for {package}: {one_line(stdout, 200)}"
        )
    return raw


def _guarddog_rating(package: str, raw: dict, suppressions: dict[str, list[str]]) -> str | None:
    """Describe the risk rating that GuardDog 3 gives, or None if it found no risk."""
    rules = {str(risk.get("threat_rule")) for risk in raw.get("risks") or []}
    rules -= set(suppressions.get(package, []))
    if not rules:
        return None
    score = raw.get("risk_score") or {}
    label = f"{score.get('label', 'unknown')}, {score.get('score', '?')} of 10"
    return one_line(f"{package}: {label} ({', '.join(sorted(rules))})")


def _parse_guarddog_output(
    package: str,
    raw: dict,
    suppressions: dict[str, list[str]],
) -> list[GuardDogFinding]:
    """Parse guarddog JSON output into findings, applying suppressions."""
    suppressed_rules = suppressions.get(package, [])
    results: list[GuardDogFinding] = []

    for rule_name, rule_data in raw.items():
        if rule_name in ("errors", "metadata"):
            continue
        if rule_name in suppressed_rules:
            continue
        if not isinstance(rule_data, dict):
            continue

        rule_results = rule_data.get("results", [])
        if not rule_results:
            continue

        severity = _guarddog_severity(rule_data.get("score", 0))
        for hit in rule_results:
            if isinstance(hit, dict):
                file_path = hit.get("location", hit.get("file", ""))
                evidence = hit.get("code", hit.get("message", ""))
            else:
                file_path = ""
                evidence = str(hit)

            results.append(
                GuardDogFinding(
                    package=package,
                    rule_name=rule_name,
                    severity=severity,
                    file_path=str(file_path),
                    evidence=str(evidence)[:500],
                )
            )

    return results


def _guarddog_severity(score: float | int) -> str:
    """Map guarddog numeric score to severity label."""
    if score >= 0.7:
        return "critical"
    if score >= 0.4:
        return "high"
    if score >= 0.2:
        return "medium"
    return "low"


def audit_malicious_code(
    packages: list[str],
    suppressions_file: Path | None = None,
    *,
    collect_errors: bool = False,
) -> GuardDogReport:
    """Scan packages for malicious code patterns using guarddog.

    Shells out to ``uvx guarddog pypi scan <package>`` for each package and
    parses the JSON output.

    Parameters
    ----------
    packages:
        Package names to scan.
    suppressions_file:
        Path to suppressions YAML for acknowledged false positives.
        Defaults to the bundled ``dep_audit_suppressions.yaml``.
    collect_errors:
        When *True*, a failed run goes into ``failed`` or ``not_run`` and the other
        packages are still scanned. When *False*, it raises :class:`RuntimeError`.
    """
    effective_path = (
        suppressions_file if suppressions_file is not None else _default_suppressions_path()
    )
    suppressions = _load_suppressions(effective_path)
    all_flagged: list[GuardDogFinding] = []
    clean: list[str] = []
    failed: list[str] = []
    not_looked_up: list[str] = []
    ratings: list[str] = []
    not_run: str | None = None

    for pkg in packages:
        try:
            raw = _run_guarddog(pkg)
        except ToolNotInstalled:
            if not collect_errors:
                raise
            not_run = "GuardDog needs uvx, and uvx is not installed"
            break
        except RuntimeError as exc:
            if not collect_errors:
                raise
            failed.append(f"{pkg}: {exc}")
            continue

        errors = raw.get("errors") or {}
        reason = one_line(
            "; ".join(map(str, errors.values() if isinstance(errors, dict) else errors))
        )
        if reason.startswith("Received status code: 404"):
            not_looked_up.append(f"{pkg}: not found on PyPI")
        elif reason:
            failed.append(f"{pkg}: {reason}")

        pkg_findings = _parse_guarddog_output(pkg, raw, suppressions)
        rating = _guarddog_rating(pkg, raw, suppressions)
        if rating:
            ratings.append(rating)
        if pkg_findings:
            all_flagged.extend(pkg_findings)
        elif not reason and not rating:
            clean.append(pkg)

    return GuardDogReport(
        flagged=tuple(all_flagged),
        clean=tuple(clean),
        failed=tuple(failed),
        not_looked_up=tuple(not_looked_up),
        not_run=not_run,
        ratings=tuple(ratings),
    )


# ── Combined scanning ────────────────────────────────────────────────────


def audit_single_package(
    name: str,
    version: str | None = None,
) -> FullAuditReport:
    """Pre-addition scan of a single package (both layers).

    Parameters
    ----------
    name:
        Package name (PyPI).
    version:
        Version to look up with pip-audit (guarddog scans latest from PyPI).
        Without it, the installed version is used.
    """
    vuln_report = _audit_single_vuln(name, version)
    guarddog_report = audit_malicious_code([name], collect_errors=True)
    return FullAuditReport(vuln_report=vuln_report, guarddog_report=guarddog_report)


def _audit_single_vuln(name: str, version: str | None) -> AuditReport:
    """Look up a single package with pip-audit."""
    try:
        return audit_known_vulns(fix=False, only=(name, version))
    except ImportError:
        return AuditReport(
            findings=(),
            skipped=(name,),
            fix_suggestions=(),
            not_run="pip-audit is not installed",
        )


def run_full_audit(
    deep: bool = False,
    fix: bool = False,
    suppressions_file: Path | None = None,
) -> FullAuditReport:
    """Run both Layer A (pip-audit) and optionally Layer B (guarddog).

    Parameters
    ----------
    deep:
        When *True*, also runs guarddog on all installed packages (slow).
        When *False*, only runs pip-audit.
    fix:
        Passed through to pip-audit to include fix suggestions.
    suppressions_file:
        Path to guarddog suppressions YAML.
    """
    vuln_report = audit_known_vulns(fix=fix)

    if deep:
        packages = _installed_package_names()
        guarddog_report = audit_malicious_code(
            packages, suppressions_file=suppressions_file, collect_errors=True
        )
    else:
        guarddog_report = GuardDogReport(flagged=(), clean=())

    return FullAuditReport(vuln_report=vuln_report, guarddog_report=guarddog_report)


def _installed_package_names() -> list[str]:
    """Get list of installed package names via importlib.metadata."""
    from importlib.metadata import distributions

    return sorted({dist.metadata["Name"] for dist in distributions() if dist.metadata["Name"]})
