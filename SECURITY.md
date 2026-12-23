# Security Policy

## Reporting a vulnerability

Report it privately through GitHub: open the repository's
[Security tab](https://github.com/originalrgsec/open-workspace-builder/security/advisories/new)
and choose **Report a vulnerability**. Do not open a public issue.

Include the version (`owb --version`), what you did, what happened and what you
expected. A small sample that shows the problem helps most. Do not send live malware;
describe it or defuse it first.

## Supported versions

Only the latest release gets fixes.

## Scope

In scope: the `owb` command, the content scanner, the MCP server, the bundled hooks
and policies, and the release workflow. A hostile file that the scanner misses is in
scope when the scanner should have opened it and did not, or when a small change to a
rule would catch it.
