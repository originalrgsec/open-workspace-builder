# Quarantine Pin History

The 7-day package quarantine is the `exclude-newer` setting in `pyproject.toml`. This page records why it moved. Each advance is deliberate; entries before 2026-12-22 were moved here, lightly edited, from `uv.toml`.

## Dependabot and the fixed date

The weekly Dependabot `uv` job tries the newest version of each direct dependency on its own and fails if any one of them cannot be resolved. On 2026-12-23 four could not (runs 51270504857 and 51364667824):

| Package | Cause | What was done |
|---|---|---|
| google-auth-oauthlib 1.6.0 | Published after the `exclude-newer` date, so uv may not see it. Any package can hit this once the date is old | The cooldown for `uv` is 30 days instead of 7 |
| semgrep 1.189.0 | Requires exactly `mcp==1.29.0`; our floor is 1.30.0, which closes four CVEs | Ignored for version updates |
| pip-audit 2.10.1, cyclonedx-python-lib 11.x | Need a newer `tomli` than the locked semgrep 1.79.0 allows | Ignored for version updates |

The job stays green while the date is less than 30 days old. If it fails with "there is no version of ...", move the date as below. `uv lock --upgrade` also updates the ignored packages as far as the constraints allow. When semgrep accepts mcp 1.30 or later, remove the three `ignore` entries from `.github/dependabot.yml`.

The date itself is never removed or loosened to make the job pass. To move it: set `exclude-newer` to a UTC time at least 7 days in the past, run `uv lock --upgrade`, run the tests and the dependency scan, and add an entry here.

## 2026-12-23

Advanced from 2026-12-15T12:00:00Z to 2026-12-16T00:00:00Z and upgraded every package (replaces Dependabot PR #34). No quarantine override.

- semgrep, mcp, pip-audit and cyclonedx-python-lib did not move; see the table above. The `mcp<2` limit stays: PR #34 would have raised it to `<3`.
- New major versions, all transitive: cryptography 51, openai 3, huggingface-hub 2, protobuf 7, python-dateutil 4, rich 15, sse-starlette 4, more-itertools 11, zipp 4.
- New packages, all transitive: httpx2, httpcore2, httpx2-jsfetch (published by the pydantic project, required by openai and huggingface-hub), truststore, opentelemetry-api, tzdata. All have permissive licenses.
- Ruff 0.17 enforces 407 rules by default instead of 59 and drops 17 of the old ones. `pyproject.toml` now names the previous set, so the enforced rules are unchanged.

## 2026-12-22

Advanced from 2026-11-13 to 2026-12-15T12:00:00Z to admit bracex 3.3 and filelock 4.6.1. No quarantine override. `uv.toml` was removed: with both files present, uv warned that the version floors in `pyproject.toml` were ignored. They were in fact applied, but the warning invited a change that would have disabled them.

## Earlier entries

```text
Supply-chain post-release quarantine pin per the supply-chain policy.
Advances are deliberate, audited via the dependency pre-install gate.

2026-04-11 (OWB-S118 / OWB-SEC-003): pin advanced from 2026-04-02 to
2026-04-09 to allow cryptography 46.0.7 (CVE-2026-39892, published
2026-04-08, 7-day quarantine clears 2026-04-15). Sprint 23 schedule
required the SEC-003 patch to ship inside the sprint window rather
than slip to a v1.9.1 patch, so the maintainer authorized a
4-day-early quarantine override. Only cryptography is upgraded;
`uv lock --upgrade-package cryptography` keeps every other package
at its previous lock entry. The override and rationale are recorded
in the v1.9.0 release manifest.

2026-04-11 (OWB-S113): pin advanced from 2026-04-09 to 2026-04-12
to allow himitsubako 0.5.0 (published 2026-04-11). First-party
package (originalrgsec), exempt from supply-chain quarantine per
the first-party exemption in the pre-install gate.

2026-04-14 (OWB-S132): pin advanced from 2026-04-12 to 2026-04-15
to allow himitsubako 0.7.0 (published 2026-04-14). First-party
package (originalrgsec), exempt from supply-chain quarantine.
Sprint 7 close shipped HMB-S031 (SOPS age_identity/config_file
kwargs), HMB-S030 (google-oauth composite backend), HMB-S032
(hmb rotate OAuth plugin). Only the S031 fix is consumed by OWB.

2026-04-18 (OWB-S134): pin advanced from 2026-04-15 to 2026-04-18
during Sprint 31 kickoff. Intent was to allow himitsubako 0.8.0
(HMB Sprint 8 close) and 0.9.0 (HMB Sprint 9 close), both tagged
2026-04-18. Verified absorb: OWB's import surface
(`SopsBackend`, `BitwardenBackend`, `SecretsConfig`) is not
touched by either release — only the removed
`GoogleOAuthBackend.credential_name` is a public-API diff and
OWB does not use the Google OAuth backend. v0.9.0 changes are
CLI/behavior-only (`hmb init` exit code, `rotate-key --rule`
flag, pyright gate). Pyright (1.1.408) used by OWB-S138 spike
was released before this date.

**Mechanical pin bump deferred** — PyPI still serves himitsubako
0.7.0; v0.8.0/v0.9.0 release workflows are queued at the
`pypi-release` env gate awaiting maintainer approval. OWB-S141
filed to bump `himitsubako>=0.7.0` → `>=0.8.0` once PyPI is
current (non-blocking; v0.7.0 satisfies current callers).

2026-04-19 (OWB-S141, Sprint 33): pin advanced from 2026-04-18 to
2026-04-19 after himitsubako v0.8.0 and v0.9.0 landed on PyPI
earlier the same day via `pypi-release` env-gate approval.
First-party package (originalrgsec), exempt from the 7-day
quarantine per supply-chain-protection.md. Required so CI can
resolve `himitsubako>=0.9.0`; local resolved cleanly because the
uv cache had already seen the PyPI publish before CI's clean
clone did.
2026-05-25 (security audit): pin advanced from 2026-04-19 to 2026-05-18
to resolve three HIGH CVEs in transitive dependencies:
  urllib3 2.6.3 → 2.7.0: CVE-2026-44431 (header leak on cross-origin
    redirect), CVE-2026-44432 (decompression DoS). Published 2026-05-07,
    quarantine cleared 2026-05-14.
  python-multipart 0.0.22 → 0.0.27: CVE-2026-42561 + GHSA-mj87-hwqh-73pj
    (multipart parsing DoS). GHSA-pp6c-gr5w-3c5g (header-count DoS).
  starlette 1.0.0 → 1.0.1: PYSEC-2026-161 (host-header injection / auth
    bypass).
python-dotenv path-traversal fix (1.2.2) is blocked by litellm 1.83.10's
exact pin on python-dotenv==1.0.1. Tracked as a future litellm bump item.
2026-10-21 (dependency CVE sweep): pin advanced from 2026-05-18 to
2026-10-14 (7 days before the sweep) to close open advisories in
transitive and optional dependencies. Every fixed version below was
published on or before 2026-10-13, so no quarantine override is used.
Not closed by this sweep:
  certifi GHSA-6q48-6c7w-9gw2: closed in v1.18.4 (see below).
  pyjwt CVE-2026-103001: no fixed release published.
Explicit UTC timestamp: uv reads a bare date as the end of that day in
local time, which can land inside the 7-day window.
2026-11-02 (v1.18.4): pin advanced to 2026-10-26T00:00:00Z (7 days before
2026-11-02) to admit filelock 4.2.1 and virtualenv 21.14.9 (both published
2026-10-17). The certifi per-package quarantine exception is retired:
2026.10.19 (published 2026-10-20) is now admitted by the global pin. Its
"maintainer-approved" annotation could not be verified.
Deferred: pyasn1 0.6.5 (GHSA-2qm8/fm9c/mm57/9m75) published 2026-10-27,
  clears quarantine 2026-11-03. Advance the pin then.
2026-11-20 (v1.18.5): pin advanced to 2026-11-13T00:00:00Z (7 days before
2026-11-20) to admit pyasn1 0.6.5 (published 2026-10-27; quarantine cleared
2026-11-03) and oauthlib 4.0.1 (published 2026-10-31; quarantine cleared
2026-11-07). No quarantine override.
```
