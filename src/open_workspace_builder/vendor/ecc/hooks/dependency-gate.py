#!/usr/bin/env python3
"""
dependency-gate.py — Claude Code PreToolUse hook

Enforces the dependency pre-install gate before any command that installs a
package or fetches one to run it (npx, uvx and similar). Checks license against
allowed-licenses policy and verifies the 7-day supply-chain quarantine window.
Blocks packages from repositories and URLs, command line tools that install
agent skills, downloads or copies into an agent skill folder, downloads that are
sourced as a script, and installs whose package names come through xargs.

Designed for Claude Code's PreToolUse hook system. The hook logic (license
check, quarantine enforcement) is assistant-agnostic; only the trigger
mechanism and JSON response format are Claude Code-specific. Adapt the
stdin/stdout protocol for other assistants.

Install: Add to your Claude Code settings.json under hooks.PreToolUse:

    {
      "hooks": {
        "PreToolUse": [
          {
            "matcher": "Bash",
            "hooks": [
              {
                "type": "command",
                "command": "python3 -I /path/to/dependency-gate.py",
                "timeout": 60
              }
            ]
          }
        ]
      }
    }

The checks stop after CHECK_SECONDS and the command is then blocked. Keep that
below the timeout above: a hook that is stopped by its timeout blocks nothing.

This is a guard against mistakes, not a sandbox. It cannot see package names in
variables, strings built for eval, encoded commands, aliases, scripts that
install something themselves, text piped into a shell, files written by other
tools than Bash, updates of what is installed already, conda channels set in a
configuration file, or package managers it does not know. For cargo, go and brew,
and for the dependencies listed in a pyproject.toml or a conda environment file,
it only prints a reminder. An agent that can write files can also change what the gate
trusts: this file, its cache, lock files and node_modules.

Exit behavior:
  - Exit 0 with JSON {"hookSpecificOutput": {"permissionDecision": "deny", ...}}
    to block disallowed packages.
  - Exit 0 with no output (or "allow") to let the command proceed.
  - Non-install commands pass through immediately.
"""

from __future__ import annotations

import json
import signal
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from typing import Any

# --- BEGIN GENERATED: copy of open_workspace_builder/security/install_commands.py ---
# Do not edit here. Change that file, then run scripts/build_dependency_gate.py.

import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_NESTING = 5
MAX_REQUIREMENT_FILE_BYTES = 1_000_000
MAX_PACKAGES = 500
MAX_STEPS = 20_000
MAX_BRACKETS = 100
MAX_VALUE = 4096

SKILL_INSTALLERS = frozenset({"skills", "add-skill", "openskills"})
SKILL_INSTALLER_MESSAGE = (
    "Installing agent skills from the network is blocked, because a skill can carry "
    "instructions and scripts that run with your access. Import it by hand instead:\n"
    "  1. Clone the repository at a pinned commit, outside any skill folder.\n"
    "  2. Scan the whole folder: owb security scan <folder>\n"
    "  3. Read the instructions and every script.\n"
    "  4. The operator copies the skill into place from their own terminal."
)

_AGENT_FOLDERS = (".claude", ".codex", ".cursor", ".gemini", ".agents")
_SKILL_FOLDER = re.compile(
    r"/(?:" + "|".join(re.escape(name) for name in _AGENT_FOLDERS) + r")/skills(?:/|$)", re.I
)

# Exact-pin extractor: captures the version string from `pkg==X.Y.Z`.
# Only the `==` operator counts; a range does not name one version.
_EXACT_PIN_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?={2,3}([A-Za-z0-9_.\-+!]+)$")
_NAME_RE = re.compile(r"^([A-Za-z0-9_.\-]+)")
_TOOL_AT_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?@([A-Za-z0-9_.\-+!]+)$")
_NPM_NAME_RE = re.compile(r"^(@[a-z0-9][a-z0-9._\-]*/)?[a-z0-9~][a-z0-9._~\-]*$")
_SOURCE_RE = re.compile(
    r"^(?:(?:git|hg|svn|bzr)\+|(?:https?|ssh|git|ftp)://|git@|"
    r"(?:github|gitlab|bitbucket|gist):)",
    re.I,
)
_HOSTED = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org"}
_PROJECT_NOTE = "the dependencies of the project"
_REQUIREMENT_SUFFIXES = (".txt", ".in", ".lock", ".pip")
_VERSION = r"(?:===?|~=|!=|<=?|>=?) ?[A-Za-z0-9][A-Za-z0-9.*+!_-]*"
# Matched after runs of white space are reduced to one space.
_REQUIREMENT_LINE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])? ?(?:\[[A-Za-z0-9._, -]*\])? ?"
    r"(?:\(? ?" + _VERSION + r"(?: ?, ?" + _VERSION + r")* ?,? ?\)?|@ ?\S+)? ?(?:;.*)?|"
    r"(?:\.{0,2}/|~/)\S+|\.{1,2}|(?:(?:git|hg|svn|bzr)\+)?[a-z+]+://\S+|\S+\.whl)$",
    re.S,
)
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2")
_CONDA_LINE = re.compile(
    r"^(?:([\w.-]+(?:/[\w.-]+)*)::)?([A-Za-z0-9_][\w.-]*) ?((?:[=<>!~\[ ].*)?)$", re.S
)

# Stands for what xargs reads from its input. The "$" makes it unknown to the
# rest of this module, and a shell that gets it as text reads it unchanged.
_PIPED = "${xargs}"
_ARGUMENT = re.compile(r"\$(?:[@*0-9]|\{[@*0-9][^}]*\})")
_REFERENCE = re.compile(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)[^}]*\})")


@dataclass(frozen=True)
class PackageSpec:
    """A single package that a command would install or run.

    Attributes:
        ecosystem: "python", "node", "conda", "rust", "go", or "brew".
        name: Package name as it should be queried against the registry.
        pinned_version: Exact version for Python (``==X.Y.Z``), or ``None``
            for a range. For npm, whatever follows the ``@``. For conda,
            ``1.2.*`` stands for any version that starts that way.
        runner: The program that fetches and runs the package at once, such
            as "npx" or "uvx". Empty for an install.
        cwd: Folder the command runs in, or "" if that cannot be told.
        channels: The conda channels that the command names.
    """

    ecosystem: str
    name: str
    pinned_version: str | None = None
    runner: str = ""
    cwd: str = ""
    channels: tuple[str, ...] = ()


@dataclass(frozen=True)
class SourceSpec:
    """A package taken from a repository or URL, which no registry vouches for.

    ``location`` is ``host/owner/name`` in lower case, or "" if the text does
    not name a plain repository.
    """

    text: str
    location: str


@dataclass
class Inspection:
    """What a command would install.

    ``indexes`` and ``channels`` are the package indexes and conda channels that
    the command names itself. ``denials`` need no registry check.
    """

    packages: list[PackageSpec] = field(default_factory=list)
    sources: list[SourceSpec] = field(default_factory=list)
    indexes: list[str] = field(default_factory=list)
    channels: list[str] = field(default_factory=list)
    denials: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    installs: int = 0


class _Refused(Exception):
    """The command is too large or too deep to be checked."""


# --- Reading shell text ---


class _Unreadable(Exception):
    """The text ends inside a quote or a substitution."""


@dataclass
class _Command:
    """One simple command. ``scope`` names the subshell it runs in.

    ``feeds`` are the commands whose output it reads, as ranges of positions in
    the list of commands. They all come before it.
    """

    scope: tuple[int, ...]
    words: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    stdin: str | None = None
    feeds: list[tuple[int, int]] = field(default_factory=list)


class _Reader:
    """Split shell text into simple commands, including those in substitutions."""

    def __init__(
        self, text: str, commands: list[_Command], scope: tuple[int, ...], counter: list[int]
    ) -> None:
        self.text = text
        self.pos = 0
        self.commands = commands
        self.scope = scope
        self.counter = counter
        self.heredocs: list[tuple[_Command, str, bool, bool]] = []
        self.feeds: list[tuple[int, int]] = []  # What the next command reads from a pipe.

    def _child_scope(self) -> tuple[int, ...]:
        self.counter[0] += 1
        return (*self.scope, self.counter[0])

    def _nested(self) -> None:
        """Read up to the closing bracket as a subshell."""
        outer, self.scope = self.scope, self._child_scope()
        feeds = self.feeds
        if len(self.scope) > MAX_BRACKETS:
            raise _Refused("The command is nested too deeply to be checked.")
        try:
            self.read(nested=True)
        finally:
            self.scope = outer
            self.feeds = feeds

    def _arithmetic(self, start: int) -> bool:
        """Pass over ``((...))`` at *start*, reading only the substitutions in it."""
        if not self.text.startswith("((", start):
            return False
        close = self._matching(start, "(", ")", quotes=True)
        if self.text[close - 1] != ")":
            return False
        self._substitutions(self.text[start + 2 : close - 1])
        self.pos = close + 1
        return True

    def read(self, nested: bool = False) -> None:
        text, end = self.text, len(self.text)
        command = _Command(self.scope, feeds=[*self.feeds])
        outside = self.feeds
        pipeline = len(self.commands)  # Where the current pipeline starts.
        piped = False  # Whether the last operator was a pipe; a new line does not end it.
        groups: list[tuple[int, list[tuple[int, int]]]] = []

        def finish(operator: str = "") -> None:
            """End the command. *operator* is what follows it, if that is known."""
            nonlocal command, pipeline, piped
            if operator == "\n" and piped and not command.words and not command.writes:
                return
            piped = operator in ("|", "|&")
            if command.words or command.writes:
                self.commands.append(command)
            for word in command.words:
                if word in _GROUP_ENDS:
                    pipeline, self.feeds = groups.pop() if groups else (pipeline, self.feeds)
                elif word in _GROUP_STARTS:
                    groups.append((pipeline, self.feeds))
                elif word not in _KEYWORDS:
                    break
            if len(groups) > MAX_BRACKETS:
                raise _Refused("The command is nested too deeply to be checked.")
            around = groups[-1][1] if groups else outside
            if piped:
                self.feeds = [*around, (pipeline, len(self.commands))]
            elif operator:
                pipeline = len(self.commands)
                self.feeds = around
            command = _Command(self.scope, feeds=[*self.feeds])

        try:
            while self.pos < end:
                char = text[self.pos]
                if char in " \t\r":
                    self.pos += 1
                elif text.startswith("\\\n", self.pos):
                    self.pos += 2
                elif char == "\n":
                    self.pos += 1
                    finish("\n")
                    self._read_heredocs()
                elif char == "#":
                    line_end = text.find("\n", self.pos)
                    self.pos = end if line_end < 0 else line_end
                elif char == ")":
                    self.pos += 1
                    finish("" if nested else ")")
                    if nested:
                        return
                elif (
                    char == "("
                    and all(word in _BEFORE_ARITHMETIC for word in command.words)
                    and self._arithmetic(self.pos)
                ):
                    command.words.append("$(())")
                elif char == "(":
                    self.pos += 1
                    is_array = bool(command.words) and text[self.pos - 2] == "="
                    before = len(self.commands)
                    if not is_array:
                        finish()
                    self._nested()
                    if is_array:
                        del self.commands[before:]
                elif text.startswith("&>", self.pos) or char in "<>":
                    self._redirect(command)
                elif char in ";&|":
                    operator = "|&" if text.startswith("|&", self.pos) else char
                    operator = "||" if text.startswith("||", self.pos) else operator
                    self.pos += len(operator)
                    finish(operator)
                else:
                    match = re.compile(r"\d+(?=[<>])").match(text, self.pos)
                    if match:
                        self.pos = match.end()
                    else:
                        command.words.append(self._word())
            if nested:
                raise _Unreadable
        finally:
            finish()

    def _redirect(self, command: _Command) -> None:
        text = self.text
        before = len(self.commands)
        if text.startswith(("<(", ">("), self.pos):
            reads = text[self.pos] == "<"
            self.pos += 2
            self._nested()
            if reads:
                command.feeds.append((before, len(self.commands)))
            command.words.append("$()")
            return
        operator = re.compile(r"&>>?|<<<|<<-?|>>|>\||[<>]&|<>|[<>]").match(text, self.pos)
        assert operator is not None
        self.pos = operator.end()
        while self.pos < len(text) and text[self.pos] in " \t":
            self.pos += 1
        start = self.pos
        word = self._word()
        kind = operator.group()
        if kind == "<<<":
            command.stdin = word
            command.feeds.append((before, len(self.commands)))
        elif kind.startswith("<<"):
            quoted = any(c in text[start : self.pos] for c in "'\"\\")
            self.heredocs.append((command, word, kind == "<<-", quoted))
        elif kind[0] != "<" and not re.fullmatch(r"\d+-?|-", word):
            command.writes.append(word)

    def _read_heredocs(self) -> None:
        pending, self.heredocs = self.heredocs, []
        for command, delimiter, strip_tabs, quoted in pending:
            lines: list[str] = []
            while self.pos < len(self.text):
                line_end = self.text.find("\n", self.pos)
                line_end = len(self.text) if line_end < 0 else line_end
                line = self.text[self.pos : line_end]
                self.pos = min(line_end + 1, len(self.text))
                line = line.lstrip("\t") if strip_tabs else line
                if line == delimiter:
                    break
                lines.append(line)
            command.stdin = "\n".join(lines)
            if not quoted:
                self._substitutions(command.stdin)

    def _substitutions(self, text: str) -> None:
        """Read the commands inside text that the shell expands but does not split."""
        inner = _Reader(text, self.commands, self.scope, self.counter)
        while inner.pos < len(text):
            char = text[inner.pos]
            if char == "\\":
                inner.pos += 2
            elif char == "$":
                inner._dollar(quoted=True)
            elif char == "`":
                inner._backtick()
            else:
                inner.pos += 1

    def _word(self) -> str:
        """Read one word. Parts that only the shell can fill in keep a "$"."""
        text, parts = self.text, []
        while self.pos < len(text):
            char = text[self.pos]
            if char in " \t\r\n;&|()<>":
                break
            if char == "\\":
                following = text[self.pos + 1 : self.pos + 2]
                parts.append("" if following == "\n" else following)
                self.pos += 2
            elif char == "'":
                close = text.find("'", self.pos + 1)
                if close < 0:
                    raise _Unreadable
                parts.append(text[self.pos + 1 : close])
                self.pos = close + 1
            elif char == '"':
                parts.append(self._double_quoted())
            elif char == "$":
                parts.append(self._dollar())
            elif char == "`":
                parts.append(self._backtick())
            else:
                parts.append(char)
                self.pos += 1
        return "".join(parts)

    def _double_quoted(self) -> str:
        text, parts = self.text, []
        self.pos += 1
        while self.pos < len(text):
            char = text[self.pos]
            if char == '"':
                self.pos += 1
                return "".join(parts)
            if char == "\\":
                following = text[self.pos + 1 : self.pos + 2]
                if following in ("$", "`", '"', "\\"):
                    parts.append(following)
                elif following != "\n":
                    parts.append(char + following)
                self.pos += 2
            elif char == "$" and text[self.pos + 1 : self.pos + 2] not in ("'", '"'):
                parts.append(self._dollar(quoted=True))
            elif char == "`":
                parts.append(self._backtick())
            else:
                parts.append(char)
                self.pos += 1
        raise _Unreadable

    def _dollar(self, quoted: bool = False) -> str:
        text, start = self.text, self.pos
        following = text[start + 1 : start + 2]
        if following == "(":
            if self._arithmetic(start + 1):
                return "$(())"
            self.pos = start + 2
            self._nested()
            return "$()"
        if following == "{":
            close = self._matching(start + 1, "{", "}", quotes=not quoted)
            self.pos = start + 2
            self._substitutions(text[self.pos : close])
            self.pos = close + 1
            return text[start : close + 1]
        if following == "'":
            literal = re.compile(r"'((?:[^'\\]|\\.)*)'", re.S).match(text, start + 1)
            if literal is None:
                raise _Unreadable
            self.pos = literal.end()
            return _ansi_c(literal.group(1))
        self.pos += 1
        return "" if following == '"' else "$"

    def _matching(self, start: int, opening: str, closing: str, quotes: bool) -> int:
        """Position of the bracket that closes the one at *start*."""
        skipped = r"""\\.|"(?:[^"\\]|\\.)*"|""" + ("'[^']*'|" if quotes else "")
        depth = 0
        for match in re.compile(f"{skipped}[{opening}{closing}]", re.S).finditer(self.text, start):
            if len(match.group()) == 1:
                depth += 1 if match.group() == opening else -1
                if depth == 0:
                    return match.start()
        raise _Unreadable

    def _backtick(self) -> str:
        match = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(self.text, self.pos)
        if match is None:
            raise _Unreadable
        self.pos = match.end()
        body = re.sub(r"\\([`\\$])", r"\1", match.group(1))
        _Reader(body, self.commands, self._child_scope(), self.counter).read()
        return "$()"


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b"}


def _ansi_c(text: str) -> str:
    def value(match: re.Match[str]) -> str:
        body = match.group(1)
        if body[0] in "xuU" and len(body) > 1:
            code = int(body[1:], 16)
            return chr(code) if code < 0x110000 else ""
        if body[0] in "01234567":
            return chr(int(body, 8) & 0xFF)
        return _ESCAPES.get(body, body)

    pattern = r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)"
    return re.sub(pattern, value, text, flags=re.S)


def _is_dynamic(word: str) -> bool:
    return "$" in word


# --- Programs and their options ---
#
# These tables hold the options that take the next word as their value. A switch
# in one of them would hide the package after it, so the same letter needs its
# own table wherever its meaning differs. The tests compare them with the tools.

_PIP_VALUES = frozenset(
    "-c --constraint -i --index-url --extra-index-url -f --find-links -t --target --prefix --root "
    "--python --platform --python-version --implementation --abi --src --upgrade-strategy -C "
    "--config-settings --config-setting --global-option --no-binary --only-binary --report "
    "--progress-bar --root-user-action --group --log --proxy --retries --timeout --exists-action "
    "--trusted-host --cert --client-cert --cache-dir --keyring-provider --use-feature "
    "--use-deprecated -r --requirement --build-constraint --uploaded-prior-to".split()
)
_UV_VALUES = frozenset(
    (
        "--allow-insecure-host -b --bounds --branch --build-constraint --build-constraints -C -c "
        "--cache-dir --cert --color --config-file --config-setting --config-settings "
        "--config-settings-package --constraint --constraints --default-index --directory "
        "--env-file --exclude-newer --exclude-newer-package --excludes --extra --extra-index-url "
        "-f --find-links --fork-strategy --from --group -i --index --index-strategy --index-url "
        "--keyring-provider --link-mode -m --marker --module --no-binary --no-binary-package "
        "--no-build-isolation-package --no-build-package --no-editable-package --no-extra "
        "--no-group --no-install-package --no-sources-package --only-binary --only-group "
        "--optional --output-format --override --overrides -P -p --package --prefix --prerelease "
        "--prerelease-package --project --python --python-fetch --python-platform "
        "--python-preference --python-version -r --refresh-package --reinstall-package "
        "--requirement --requirements --resolution --rev --script -t --tag --target "
        "--torch-backend --upgrade-group --upgrade-package -w --with --with-editable "
        "--with-executables-from --with-requirements"
    ).split()
)
_UV_PROJECT_VALUES = _UV_VALUES - frozenset({"--no-binary"})  # uv add, uv tool, uvx
_UV_RUN_VALUES = _UV_PROJECT_VALUES - frozenset({"--script", "-m", "--module"})
_PIPX_VALUES = frozenset(
    (
        "--backend --fetch-python -i --index-url --pip-args --preinstall --python --python-args -r "
        "--requirement --spec --suffix --with"
    ).split()
)
_NPM_VALUES = frozenset(
    (
        "--_auth --access --allow-directory --allow-file --allow-git --allow-remote "
        "--allow-scripts --also --audit-level --auth-type --before -C -c --ca --cache "
        "--cache-max --cache-min --cafile --call --cert --cidr --cpu --depth "
        "--diff --diff-dst-prefix --diff-src-prefix --diff-unified "
        "--editor --expect-result-count --expires --fetch-retries "
        "--fetch-retry-factor --fetch-retry-maxtimeout --fetch-retry-mintimeout --fetch-timeout "
        "--git --globalconfig --heading --https-proxy --include "
        "--init-author-email --init-author-name --init-author-url --init-license --init-module "
        "--init-type --init-version --init.author.email --init.author.name --init.author.url "
        "--init.license --init.module --init.version --install-strategy --key -L --libc "
        "--local-address --location --lockfile-version --loglevel --logs-dir --logs-max -m "
        "--maxsockets --message --min-release-age --min-release-age-exclude --name --node-gyp "
        "--node-options --noproxy --omit --only --orgs --orgs-permission --os --otp -p "
        "--pack-destination --package --packages --packages-and-scopes-permission --password "
        "--prefix --preid --provenance-file --proxy --registry "
        "--replace-registry-host --save-prefix --sbom-format --sbom-type --scope --scopes "
        "--script-shell --searchexclude --searchlimit --searchopts --searchstaleness --shell "
        "--tag --tag-version-prefix --token-description --umask --user-agent --userconfig "
        "--viewer -w --which --workspace"
    ).split()
)
_NPM_INSTALL_VALUES = _NPM_VALUES - frozenset({"-p"})  # --parseable, except for npx
_PNPM_VALUES = frozenset(
    "-C --dir --filter -F --filter-prod --store-dir --virtual-store-dir --registry --package "
    "--allow-build --loglevel --reporter --config-dir --lockfile-dir --modules-dir "
    "--save-prefix --network-concurrency --use-node-version --cpu --os --libc".split()
)
# pnpm 12 reads the next word as the value, earlier versions do not.
_PNPM_UNCLEAR = frozenset({"--no-proxy"})
_YARN_VALUES = frozenset(
    "--cwd --registry --modules-folder --cache-folder --global-folder --prefix --tag -T "
    "--network-timeout --mutex --use-yarnrc -p --package --link-folder".split()
)
_YARN_INSTALL_VALUES = _YARN_VALUES - frozenset("-p --package -T --tag --prefix".split())
_BUN_VALUES = frozenset(
    "--cwd -c --config --registry --cache-dir --backend --cafile --ca -p --package --omit "
    "--minimum-release-age --linker --network-concurrency --concurrent-scripts --filter "
    "--env-file".split()
)
# bun takes a configuration file only as --config=<file>. It reads the word after
# a bare --config or -c as a package.
_BUN_RUN_VALUES = _BUN_VALUES - frozenset("-c --config".split())
_BUN_INSTALL_VALUES = _BUN_RUN_VALUES - frozenset("-p --package".split())
# Options without a value that may come before the tool of a runner. An option
# that is in neither table could hide the tool, so the runner is refused.
_UV_FLAGS = frozenset(
    (
        "--active --all-extras --all-groups --all-packages --allow-empty-requirements "
        "--break-system-packages --check --compile-bytecode --dev --dry-run --exact --force "
        "--frozen --gui-script -h --help --isolated --lfs --locked --managed-python -m --module -n "
        "--native-tls --no-allow-empty-requirements --no-break-system-packages --no-build "
        "--no-build-isolation --no-cache --no-config --no-default-groups --no-deps --no-dev "
        "--no-editable --no-env-file --no-index --no-install-local --no-install-project "
        "--no-install-workspace --no-managed-python --no-preview --no-progress --no-project "
        "--no-python-downloads --no-require-build-hashes --no-sources --no-sync "
        "--no-verify-hashes --no-workspace --offline --only-dev --preview -q --quiet --raw "
        "--refresh --reinstall --require-build-hashes --require-hashes -s --strict --system "
        "--system-certs -U --upgrade --user -v --verbose --workspace"
    ).split()
)
_NPM_FLAGS = frozenset(
    (
        "-a --all --allow-same-version --allow-scripts-pending --allow-scripts-pin "
        "--allow-unused-patches --audit -B --bin-links --bypass-2fa --color --commit-hooks -D -d "
        "--description "
        "--dangerously-allow-all-scripts -dd -ddd --dev --diff-ignore-all-space --diff-name-only "
        "--diff-no-prefix --diff-text --dry-run -E --engine-strict --expect-results -f --force "
        "--foreground-scripts --format-package-lock --fund -g --git-tag-version --global "
        "--global-style -H -h --if-present --ignore-existing --ignore-extension "
        "--ignore-patch-failures --ignore-scripts --include-attestations --include-staged "
        "--include-workspace-root --init-private --install-links --iwr --json --keep-edit-dir -l "
        "--legacy-bundling --legacy-peer-deps --link --long -n --no -O --offline "
        "--omit-lockfile-registry-resolved --optional -P --package-lock --package-lock-only "
        "--packages-all --parseable --prefer-dedupe --prefer-offline --prefer-online --production "
        "--progress --provenance -q --quiet --read-only --rebuild-bundle -S -s --save "
        "--save-bundle --save-dev --save-exact --save-optional --save-peer --save-prod "
        "--sign-git-commit --sign-git-tag --silent --strict-allow-scripts --strict-npmrc "
        "--strict-peer-deps --strict-ssl --timing --unicode --update-notifier --usage -v "
        "--verbose --version --versions --workspaces --workspaces-update --ws -ws -y --yes"
    ).split()
)
_OTHER_RUNNER_FLAGS = frozenset(
    (
        "-b --bun -c --force --ignore-workspace --offline --path --prefer-offline --pypackages --refresh -q --quiet "
        "-r --recursive -s --shell-mode --silent --system-site-packages -v --verbose -w "
        "--workspace-root -y --yes"
    ).split()
)
_PNPM_FLAGS = _OTHER_RUNNER_FLAGS | frozenset({"-p"})  # --parseable

_CARGO_VALUES = frozenset(
    "-F --features --package -p --manifest-path --registry --rename --target --target-dir --root "
    "--version --vers --branch --tag --rev --path --git --index -j --jobs --color --config -Z -C "
    "--profile --bin --example".split()
)
_GO_VALUES = frozenset("-C -p -tags -ldflags -gcflags -asmflags -mod -modfile -o -overlay".split())

_NPM_INSTALL = frozenset(
    "install add i in ins inst insta instal isnt isnta isntal isntall install-test it".split()
)
_NODE_INSTALL = {
    "npm": _NPM_INSTALL,
    "pnpm": frozenset({"install", "i", "add"}),
    "yarn": frozenset({"add"}),
    "bun": frozenset({"install", "i", "add", "a"}),
}
_NODE_RUN = {
    "npm": frozenset({"exec", "x"}),
    "pnpm": frozenset({"dlx"}),
    "yarn": frozenset({"dlx"}),
    "bun": frozenset({"x"}),
}
_NODE_CREATE = {
    "npm": frozenset({"init", "create", "innit"}),
    "pnpm": frozenset({"create"}),
    "yarn": frozenset({"create"}),
    "bun": frozenset({"create", "c"}),
}
_NODE_VALUES = {
    "npm": _NPM_VALUES,
    "pnpm": _PNPM_VALUES,
    "yarn": _YARN_VALUES,
    "bun": _BUN_RUN_VALUES,
}
_NODE_FLAGS = {
    "npm": _NPM_FLAGS,
    "pnpm": _PNPM_FLAGS,
    "yarn": _OTHER_RUNNER_FLAGS,
    "bun": _OTHER_RUNNER_FLAGS,
}
_NODE_INSTALL_VALUES = {
    "npm": _NPM_INSTALL_VALUES,
    "pnpm": _PNPM_VALUES,
    "yarn": _YARN_INSTALL_VALUES,
    "bun": _BUN_INSTALL_VALUES,
}
_RUNNER_PROGRAMS = {"npx": "npm", "pnpx": "pnpm", "bunx": "bun"}

# Subcommands that install nothing new. Used only to tell a subcommand from
# the value of an option this module does not know.
_OTHER_SUBCOMMANDS = frozenset(
    "run run-script test start exec ci list ls show view config cache uninstall remove rm update "
    "upgrade audit publish pack link outdated version help freeze check download wheel hash "
    "search sync lock tree venv python self build init new clean doc fmt clippy vet mod get "
    "generate info why prune rebuild patch dedupe login logout whoami tool pip".split()
)

# Programs that run the command given to them, with the options that take a
# value and the number of plain words that come before the command.
_WRAPPERS: dict[str, tuple[frozenset[str], int]] = {
    "sudo": (frozenset("-u -g -h -p -C -D -R -T -U -r -t --user --group --chdir".split()), 0),
    "doas": (frozenset("-u -C".split()), 0),
    "env": (frozenset("-u -C --unset --chdir -P -S --split-string".split()), 0),
    "command": (frozenset(), 0),
    "builtin": (frozenset(), 0),
    "exec": (frozenset({"-a"}), 0),
    "nohup": (frozenset(), 0),
    "setsid": (frozenset(), 0),
    "time": (frozenset("-o -f --output --format".split()), 0),
    "nice": (frozenset("-n --adjustment".split()), 0),
    "ionice": (frozenset("-c -n --class --classdata".split()), 0),
    "timeout": (frozenset("-s -k --signal --kill-after".split()), 1),
    "gtimeout": (frozenset("-s -k --signal --kill-after".split()), 1),
    "stdbuf": (frozenset("-i -o -e --input --output --error".split()), 0),
    "caffeinate": (frozenset("-t -w".split()), 0),
    "arch": (frozenset({"-arch"}), 0),
    "xargs": (
        frozenset(
            "-I -n -P -L -d -s -E -a -J -R -S --max-args --max-procs --max-chars --arg-file "
            "--delimiter --process-slot-var".split()
        ),
        0,
    ),
    "corepack": (frozenset(), 0),
    "busybox": (frozenset(), 0),
}
_KEYWORDS = frozenset("! { } -- if then elif else while until do time coproc".split())
_GROUP_STARTS = frozenset("{ if while until for select case".split())
_GROUP_ENDS = frozenset("} fi done esac".split())
_BEFORE_ARITHMETIC = _KEYWORDS | {"for"}
_PROJECT_TOOLS = {
    "poetry": frozenset({"add"}),
    "pdm": frozenset({"add"}),
    "rye": frozenset({"add"}),
    "pipenv": frozenset({"install"}),
    "hatch": frozenset[str](),
}
_PROJECT_VALUES = frozenset(
    "-G --group --source -E --extras --python --platform --markers -P --project -C --directory "
    "-p --path --git --url --categories -i --index --pypi-mirror -r --requirements".split()
)
_CONDA = frozenset({"conda", "mamba", "micromamba"})
_CONDA_VALUES = frozenset(
    "-n --name -p --prefix -r -c --channel --file --clone --solver --repodata-fn --subdir "
    "--platform --revision --root-prefix --channel-priority".split()
)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"})
_COPIERS = frozenset({"cp", "mv", "rsync", "install", "ditto", "ln"})
_COPY_VALUES = {
    "cp": frozenset("-t --target-directory -S --suffix".split()),
    "mv": frozenset("-t --target-directory -S --suffix".split()),
    "ln": frozenset("-t --target-directory -S --suffix".split()),
    "install": frozenset(
        "-t --target-directory -S --suffix -m --mode -o --owner -g --group".split()
    ),
    "rsync": frozenset(
        "-e --rsh --exclude --include --filter -f --files-from --exclude-from "
        "--include-from".split()
    ),
}
_DOWNLOADERS = frozenset({"curl", "wget", "http", "https", "xh"})
_STDIN_FILES = frozenset({"/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"})
_SCAFFOLDERS = frozenset({"degit", "tiged"})
_HG_VALUES = frozenset(
    "--cwd -R --repository --config -u --updaterev -r --rev -b --branch -e --ssh "
    "--remotecmd".split()
)
_SVN_VALUES = frozenset(
    "-r --revision --depth --set-depth --username --password --config-dir --config-option "
    "--native-eol --changelist --cl".split()
)
_CURL_VALUES = frozenset(
    "-o --output --output-dir -H --header -d --data --data-raw --data-binary -X --request -u "
    "--user -A --user-agent -b --cookie -c --cookie-jar -e --referer -F --form -K --config -m "
    "--max-time -r --range -T --upload-file -w --write-out -x --proxy --retry --connect-timeout "
    "--url --cacert --cert --key".split()
)
_WGET_VALUES = frozenset(
    "-O --output-document -P --directory-prefix -o --output-file -a --append-output -i "
    "--input-file -U --user-agent --header -T --timeout -t --tries -A -R -D -I -X -l".split()
)
_GIT_VALUES = frozenset("-C -c --git-dir --work-tree --namespace --exec-path".split())
_GIT_VARIABLES = ("GIT_DIR", "GIT_WORK_TREE")
_CLONE_VALUES = frozenset(
    "-b --branch -o --origin -u --upload-pack --reference --reference-if-able --depth "
    "--shallow-since --shallow-exclude --separate-git-dir -j --jobs --template -c --config "
    "--filter --bundle-uri --server-option --revision".split()
)
_INDEX_OPTIONS = frozenset(
    "--index-url -i --extra-index-url --index --default-index -f --find-links".split()
)
_INDEX_VARIABLES = re.compile(
    r"^(?:(?:PIP|UV)_(?:EXTRA_|DEFAULT_)?INDEX(?:_URL)?|(?:PIP|UV)_FIND_LINKS|"
    r"npm_config_registry|YARN_REGISTRY|YARN_NPM_REGISTRY_SERVER|BUN_CONFIG_REGISTRY)=(.+)$",
    re.I | re.S,
)
_NULLABLE = re.compile(
    r"^(?:--(?:expect-results|no|optional|production|workspaces|ws|yes)|-ws|-[A-Za-z]*[ny])$"
)

_Options = list[tuple[str, "str | None"]]


def _npm_takes(option: str, word: str) -> bool:
    """True if npm reads *word* as the value of a switch such as ``--yes``."""
    if word == "null":
        return bool(_NULLABLE.match(option))
    return word in ("true", "false") or (word == "always" and option == "--color")


def _options(
    args: list[str], values: frozenset[str], stop: bool = False
) -> tuple[_Options, list[str]]:
    """Separate options from plain words.

    With *stop*, everything from the first plain word on is returned untouched.
    """
    options: _Options = []
    plain: list[str] = []
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if word == "--":
            return options, plain + args[index:]
        if len(word) < 2 or word[0] != "-":
            if stop:
                return options, args[index - 1 :]
            plain.append(word)
        elif word.startswith("--") and "=" in word:
            name, _, value = word.partition("=")
            options.append((name, value))
        elif word in values:
            options.append((word, args[index] if index < len(args) else None))
            index += 1
        elif not word.startswith("--") and word[:2] in values:
            options.append((word[:2], word[2:].removeprefix("=")))
        else:
            options.append((word, None))
            if "--_auth" in values and index < len(args) and _npm_takes(word, args[index]):
                index += 1
    return options, plain


def _may_hide_the_tool(options: _Options, flags: frozenset[str]) -> str:
    """The option in front of the tool, if the "tool" may really be its value."""
    if not options or options[-1][1] is not None:
        return ""
    name = options[-1][0]
    if name in flags or (name.startswith("--no-") and name not in _PNPM_UNCLEAR):
        return ""
    if not name.startswith("--") and all(f"-{letter}" in flags for letter in name[1:]):
        return ""
    return name


def _subcommand(
    args: list[str], values: frozenset[str], known: frozenset[str]
) -> tuple[_Options, str, list[str]]:
    """Find the subcommand, allowing for options that this module does not know."""
    options: _Options = []
    rest = args
    while True:
        more, rest = _options(rest, values, stop=True)
        options += more
        after_unknown = bool(more) and more[-1][1] is None
        if not rest or rest[0] in known or not after_unknown:
            return options, rest[0] if rest else "", rest[1:]
        rest = rest[1:]


def _given(options: _Options, *names: str) -> list[str]:
    return [value for name, value in options if name in names and value]


def _program_name(word: str) -> str:
    """Name of the program, without folder, version or letter case."""
    name = word.rsplit("/", 1)[-1].lower().removesuffix(".exe")
    if re.fullmatch(r"pip[\d.]*", name):
        return "pip"
    if re.fullmatch(r"(?:python|pypy)[\d.]*t?", name):
        return "python"
    return name


# --- Packages and sources ---


def _parse_requirement(token: str) -> tuple[str, str | None] | None:
    """Parse a PEP 508-ish requirement into (name, pinned_version)."""
    token = token.split(";", 1)[0].strip().strip("'\"")
    exact = _EXACT_PIN_RE.match(re.sub(r"\s+", "", token))
    if exact:
        return exact.group(1), exact.group(2)
    name = _NAME_RE.match(token)
    return (name.group(1), None) if name else None


def _parse_npm_spec(token: str) -> tuple[str, str | None] | None:
    """Parse an npm token into (name, version_or_tag_or_None).

    Handles ``name``, ``name@1.2.3``, ``name@^1``, ``name@next`` and the
    scoped forms. Returns None for tokens that are not registry packages.
    """
    token = token.strip().strip("'\"")
    if not token or ":" in token:
        return None
    at = token.find("@", 1)
    name, spec = (token, None) if at == -1 else (token[:at], token[at + 1 :] or None)
    if not _NPM_NAME_RE.match(name.lower()):
        return None
    return name, spec


def _source(text: str) -> SourceSpec:
    """Describe a repository or URL; the location is empty unless it is plain."""
    address = re.sub(r"^(?:git|hg|svn|bzr)\+", "", text.strip(), flags=re.I)
    shown = re.sub(r"(?<=://)[^/@\s]*@", "", text)  # It may hold a password.
    hosted = re.match(r"^(github|gitlab|bitbucket):(?!//)(.*)$", address, re.I)
    remote = re.match(r"^(?:[\w.-]+@)([\w.-]+):(?!//)(.*)$", address)
    if not address.isascii() or "\\" in address:
        return SourceSpec(shown, "")
    if hosted:
        host, path = _HOSTED[hosted.group(1).lower()], hosted.group(2)
    elif remote:
        host, path = remote.group(1), remote.group(2)
    elif "://" in address:
        try:
            parts = urlsplit(address)
            host, path = parts.hostname or "", parts.path
            if parts.scheme.lower() not in ("https", "ssh") or parts.port:
                host = ""
        except ValueError:
            host, path = "", ""
    else:
        host, path = "github.com", address
    path = re.split(r"[#@?]", path, maxsplit=1)[0].strip("/").removesuffix(".git")
    plain = re.fullmatch(r"[\w-][\w.-]*/[\w-][\w.-]*", path)
    return SourceSpec(shown, f"{host}/{path}".lower() if host and plain else "")


def index_host(url: str) -> str:
    """Host of a package index, or "" if the address is not a plain https one."""
    url = re.sub(r"^[\w-]+=(?=https?:)", "", url.strip())
    try:
        parts = urlsplit(url)
        plain = parts.scheme.lower() == "https" and not parts.port and url.isascii()
        return (parts.hostname or "").lower() if plain and "\\" not in url else ""
    except ValueError:
        return ""


def _read_text(path: str) -> str | None:
    """Content of a regular file, up to one character past the size limit."""
    try:
        if not os.path.isfile(path):
            return None
        with open(path, encoding="utf-8-sig") as file:
            return file.read(MAX_REQUIREMENT_FILE_BYTES + 1)
    except (OSError, UnicodeDecodeError, ValueError):
        return None


class _Inspector:
    def __init__(self, home: str) -> None:
        self.home = home
        self.found = Inspection()
        self.cwd: str | None = None
        self.steps = 0
        self.known: set[PackageSpec] = set()
        self.indexes: list[str] = []
        self.downloads = 0  # Commands so far that print a download.
        self.fed = False  # Whether the current command reads a download.
        self.values: dict[str, str] = {}  # Shell variables, for finding folders only.
        self.channels: list[str] = []  # Conda channels set in the environment.

    # Reading

    def run(self, text: str, cwd: str | None, depth: int = 0) -> None:
        if depth > MAX_NESTING:
            raise _Refused("The command is nested too deeply to be checked.")
        commands: list[_Command] = []
        readable = True
        try:
            _Reader(text, commands, (), [0]).read()
        except _Unreadable:
            readable = False
        installs = self.found.installs
        folders: dict[tuple[int, ...], str | None] = {(): cwd}
        fed_from_outside = self.fed
        downloads = [0]  # How many of the commands before each position print a download.
        for command in commands:
            scope = command.scope
            while scope not in folders:
                scope = scope[:-1]
            self.cwd = folders[scope]
            self.fed = fed_from_outside or any(
                downloads[end] > downloads[start] for start, end in command.feeds
            )
            before = self.downloads
            if self.fed:
                self._deny_writes("A pipe", [self._path(name) for name in command.writes])
            self._command(command.words, command, depth)
            downloads.append(downloads[-1] + (self.downloads > before))
            folders[command.scope] = self.cwd
        self.fed = fed_from_outside
        self.cwd = folders[()]
        if readable:
            return
        if self.found.installs > installs:
            self.found.denials.append(
                "The command installs something but cannot be read to its end "
                "(is a quote or bracket left open?)."
            )
        else:
            self.found.notes.append("the command could not be read to its end")

    def _command(self, words: list[str], command: _Command, depth: int) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise _Refused("The command has too many parts to be checked.")
        start = self.cwd
        before: dict[str, str | None] = {}  # What "NAME=value program" hides for one command.
        moves = False
        while words:
            if words[0] == "function":
                words = words[2:]
                continue
            if words[0] in ("for", "select") and words[2:3] == ["in"]:
                self._loop(words[1], words[3:])
                return
            if words[0] in _KEYWORDS or re.match(r"^[A-Za-z_]\w*\+?=", words[0]):
                self._variable(words[0], before)
                words = words[2 if words[:2] == ["time", "-p"] else 1 :]
                continue
            program, args = _program_name(words[0]), words[1:]
            if program not in _WRAPPERS:
                self._program(program, args, command, depth)
                moves = program in ("cd", "pushd", "eval", "source", ".") and self.cwd != start
                break
            values, skip = _WRAPPERS[program]
            options, rest = _options(args, values, stop=True)
            if program in ("env", "sudo"):
                while rest and re.match(r"^[A-Za-z_]\w*=", rest[0]):
                    self._variable(rest[0], before)
                    rest = rest[1:]
                for folder in _given(options, "-C" if program == "env" else "-D", "--chdir"):
                    self.cwd = self._path(folder)
            if program == "command" and any(name in ("-v", "-V") for name, _ in options):
                return
            split = _given(options, "-S", "--split-string") if program == "env" else []
            if split:
                self.run(" ".join([*split, *rest]), self.cwd, depth + 1)
                break
            words = rest[skip:]
            if program == "xargs":
                words = self._xargs(options, words)
        else:
            if self.cwd == start:
                return  # Only assignments: they stay.
        if not moves:
            self.cwd = start
        for name, value in before.items():
            if value is None:
                self.values.pop(name, None)
            else:
                self.values[name] = value

    def _loop(self, name: str, words: list[str]) -> None:
        """Remember one value of a loop variable: the first in a skill folder, if any is."""
        paths = [(word, self._path(word)) for word in words]
        risky = [word for word, path in paths if path and _in_skill_folder(path)]
        self._set(name, (risky or words or ["$"])[0])

    def _set(self, name: str, value: str) -> None:
        value = self._expand(value)
        self.values[name] = value if len(value) <= MAX_VALUE else "$"

    def _expand(self, text: str) -> str:
        """Fill in the variables that are known, for finding folders.

        A variable can have another value when the command runs, so a "$" stays
        behind it and the result never counts as fully known.
        """
        return _REFERENCE.sub(
            lambda match: (
                f"{self.values[name]}/$"
                if (name := match.group(1) or match.group(2)) in self.values
                else match.group()
            ),
            text,
        )

    @staticmethod
    def _xargs(options: _Options, words: list[str]) -> list[str]:
        """The command that xargs starts, with a mark where its input goes."""
        marks = [value or "{}" for name, value in options if name in ("-I", "-J", "--replace")] + [
            name[2:] or "{}" for name, _ in options if name.startswith("-i")
        ]
        if marks:
            return [word.replace(marks[-1], _PIPED) for word in words]
        return [*words, _PIPED] if words else []

    def _program(self, program: str, args: list[str], command: _Command, depth: int) -> None:
        if program in _DOWNLOADERS or (program == "gh" and args[:1] == ["api"]):
            self.downloads += 1
        if program in _SHELLS or program == "su":
            self._shell(args, command, depth)
        elif program == "eval":
            self.run(" ".join(args), self.cwd, depth + 1)
        elif program in ("source", "."):
            self._source_file(args, command, depth)
        elif program in ("cd", "pushd"):
            _, plain = _options(args, frozenset())
            self.cwd = self._path(plain[0] if plain else "~")
        elif program == "find":
            started: list[str] | None = None
            for word in [*args, ";"]:
                if started is not None and word in (";", "+"):
                    self._command(started, command, depth)
                    started = None
                elif started is not None:
                    started.append(word)
                elif word in ("-exec", "-execdir", "-ok", "-okdir"):
                    started = []
        elif program in ("export", "declare", "typeset", "local", "readonly"):
            for word in args:
                self._variable(word)
        elif program in ("python", "py"):
            self._python(args, command, depth)
        elif program == "pip":
            self._pip(args)
        elif program in ("uv", "uvx"):
            self._uv(program, args, command, depth)
        elif program == "pipx":
            self._pipx(args)
        elif program in _PROJECT_TOOLS:
            verbs = _PROJECT_TOOLS[program]
            known = verbs | {"run", "install", "sync"}
            _, name, rest = _subcommand(args, _PROJECT_VALUES, known)
            if name == "run":
                self._command(rest, command, depth)
            elif name in ("install", "sync") and program in ("poetry", "pdm", "rye"):
                self._project_note(".")
            elif name in verbs:
                options, plain = _options(rest, _PROJECT_VALUES)
                self._python_install(options, [*plain, *_given(options, "--git", "--url")])
        elif program in _CONDA:
            self._conda(args, command, depth)
        elif program in _NODE_VALUES or program in _RUNNER_PROGRAMS:
            self._node(program, args, depth)
        elif program in SKILL_INSTALLERS:
            _, name, _ = _subcommand(args, frozenset(), frozenset({"add", "install", "a", "i"}))
            if name in ("add", "install", "a", "i", "experimental_install", "update"):
                self._deny_skill_installer()
        elif program in ("cargo", "go", "brew"):
            self._other(program, args)
        else:
            self._writes(program, args, command)

    def _shell(self, args: list[str], command: _Command, depth: int) -> None:
        index, takes_command = 0, False
        while index < len(args) and args[index][:1] in ("-", "+") and len(args[index]) > 1:
            word = args[index]
            index += 1
            if word in ("--rcfile", "--init-file", "-o", "+o", "-O", "+O"):
                index += 1
            elif word == "--command" or re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", word):
                takes_command = True
            elif word.startswith("--command="):
                self.run(word.partition("=")[2], self.cwd, depth + 1)
                return
            elif word == "--":
                break
        rest = args[index:]
        if not takes_command and "-c" in rest:  # su user -c '...'
            takes_command, rest = True, rest[rest.index("-c") + 1 :]
        if takes_command:
            if rest:
                text = rest[0]
                if any(_PIPED in word for word in rest[1:]):
                    text = _ARGUMENT.sub(lambda _: _PIPED, text)
                self.run(text, self.cwd, depth + 1)
        elif command.stdin is not None and (not rest or rest[0] == "-" or "-s" in args[:index]):
            self.run(command.stdin, self.cwd, depth + 1)

    def _source_file(self, args: list[str], command: _Command, depth: int) -> None:
        """``source /dev/stdin`` and ``source <(...)`` run what they are given."""
        args = args[1:] if args[:1] == ["--"] else args
        if not args or (args[0] not in _STDIN_FILES and args[0] != "$()"):
            return
        if self.fed:
            self.found.denials.append(
                "The command runs a script straight from a download. Save it to a file and read "
                "it before anything runs it."
            )
        elif command.stdin is not None:
            self.run(command.stdin, self.cwd, depth + 1)

    def _python(self, args: list[str], command: _Command, depth: int) -> None:
        index = 0
        while index < len(args) and args[index].startswith("-"):
            word = args[index]
            index += 1
            module = re.match(r"^-[A-Za-z]*?m(.*)$", word)
            if word in ("-W", "-X", "--check-hash-based-pycs"):
                index += 1
            elif word.startswith("-c") or word == "-":
                return
            elif module and not word.startswith(("--", "-W", "-X")):
                rest = args[index:]
                name = module.group(1) or (rest.pop(0) if rest else "")
                if name in ("pip", "pip.__main__", "pip._internal", "uv", "pipx"):
                    self._program(name.split(".")[0], rest, command, depth)
                return

    # Python tools

    def _pip(self, args: list[str], values: frozenset[str] = _PIP_VALUES) -> None:
        before, name, rest = _subcommand(
            args, values, _OTHER_SUBCOMMANDS | {"install", "inspect", "debug", "completion"}
        )
        if name in ("install", "download", "wheel"):
            rest = [self._clustered(word) for word in rest]
            rest = [part for word in rest for part in word]
            options, plain = _options(rest, values)
            self._python_install(before + options, plain)
        elif name == "sync":  # uv pip sync: every plain word is a requirement file
            options, plain = _options(rest, values)
            self._python_install(before + options + [("-r", word) for word in plain], [])

    @staticmethod
    def _clustered(word: str) -> list[str]:
        """Split ``-Ur file`` style clusters, so that the file is seen."""
        match = re.match(r"^-([UIqvn]+)r(.*)$", word)
        if not match:
            return [word]
        return ["-r", match.group(2)] if match.group(2) else ["-r"]

    def _python_install(self, options: _Options, plain: list[str], runner: str = "") -> None:
        self.found.installs += 1
        notes = len(self.found.notes)
        for name in _given(options, "-r", "--requirement", "--requirements", "--with-requirements"):
            self._requirement_file(name, self.cwd, set())
        for value in _given(options, "-e", "--editable", "--with-editable"):
            self._python_package(value, runner)
        for value in _given(options, "--with", "-w", "--with-executables-from"):
            for part in value.split(","):
                self._python_package(part, runner)
        self.indexes += _given(options, *_INDEX_OPTIONS)
        for word in plain:
            self._python_package(word, runner)
        if ("--no-deps", None) in options:
            self.found.notes[notes:] = [
                note for note in self.found.notes[notes:] if not note.startswith(_PROJECT_NOTE)
            ]

    def _project_note(self, name: str) -> None:
        self.found.notes.append(f"{_PROJECT_NOTE} in '{name}' are not checked")

    def _python_package(self, token: str, runner: str = "") -> None:
        token = token.strip()
        if not token or self._unknown(token):
            return
        direct = re.match(r"^[A-Za-z0-9_.\-]+(?:\[[^\]]*\])?\s*@\s*(\S*[:/].*)$", token)
        address = direct.group(1) if direct else token
        if _SOURCE_RE.match(address):
            self._add_source(address)
            return
        if address.lower().endswith(_ARCHIVE_SUFFIXES):
            return
        if address.startswith((".", "~", "file:")) or "/" in address:
            self._project_note(address)
            return
        at = _TOOL_AT_RE.match(token)
        if at:
            parsed: tuple[str, str | None] | None = (
                at.group(1),
                None if at.group(2) == "latest" else at.group(2),
            )
        else:
            parsed = _parse_requirement(token)
        if parsed is None:
            self.found.denials.append(f"'{token}' is not a package name that can be checked.")
            return
        if runner and _is_skill_installer(parsed[0]):
            self._deny_skill_installer()
            return
        self._add_package("python", *parsed, runner)

    def _requirement_text(self, name: str, cwd: str | None) -> tuple[str | None, str | None]:
        """Path and content of a requirement file, or a denial."""
        path = self._path(name, cwd)
        text = None
        endings = [p.lower() for p in (path, os.path.realpath(path))] if path else []
        if (
            path
            and not _is_dynamic(path)
            and "://" not in name
            and all(p.endswith(_REQUIREMENT_SUFFIXES) for p in endings)
        ):
            text = _read_text(path)
        if text is None:
            self.found.denials.append(
                f"The requirement file '{name}' cannot be read, so its packages are unchecked. "
                f"It must be a file with one of the endings {', '.join(_REQUIREMENT_SUFFIXES)}."
            )
        elif len(text) > MAX_REQUIREMENT_FILE_BYTES:
            raise _Refused(f"The requirement file '{name}' is too large to be checked.")
        return path, text

    def _requirement_file(self, name: str, cwd: str | None, seen: set[str]) -> None:
        """Read the packages in a requirement file.

        Nothing from the file is repeated in a message or looked up unless the
        whole file reads as requirements: the name could point at anything.
        """
        if os.path.basename(name) in ("pyproject.toml", "setup.py", "setup.cfg"):
            self._project_note(name)
            return
        path, text = self._requirement_text(name, cwd)
        if path is None or text is None or path in seen:
            return
        seen.add(path)
        packages: list[str] = []
        others: list[tuple[str, str]] = []
        joined = re.sub(r"\\\r?\n", lambda _: " \0", text)
        number = 1
        for line in joined.split("\n"):
            first, number = number, number + 1 + line.count("\0")
            line = re.sub(r"(?:^|\s)#.*$", "", " ".join(line.replace("\0", " ").split()))
            if not line:
                continue
            option = re.match(r"^(-[A-Za-z]|--[a-z-]+)(?:\s*=\s*|\s+|(?<=^-[A-Za-z]))(.*)$", line)
            if option:
                others.append((option.group(1), option.group(2).strip()))
                continue
            if line.startswith("--"):
                continue
            requirement = re.split(r"\s+--?[A-Za-z]", line, maxsplit=1)[0]
            if not _REQUIREMENT_LINE.match(requirement):
                self.found.denials.append(
                    f"Line {first} of '{name}' is not a requirement, so the file is not checked."
                )
                return
            packages.append(requirement)
        for word in packages:
            self._python_package(word)
        for option_name, value in others:
            if option_name in ("-r", "--requirement"):
                self._requirement_file(value, os.path.dirname(path), seen)
            elif option_name in ("-e", "--editable"):
                self._python_package(value)
            elif option_name in _INDEX_OPTIONS:
                self.indexes.append(value)

    def _uv(self, program: str, args: list[str], command: _Command, depth: int) -> None:
        if program == "uvx":
            self._uv_tool_run(args, command, depth)
            return
        known = _OTHER_SUBCOMMANDS | {"add", "pip", "tool", "run"}
        before, name, rest = _subcommand(args, _UV_VALUES, known)
        for folder in _given(before, "--directory"):
            self.cwd = self._path(folder)
        if name == "pip":
            self._pip(rest, _UV_VALUES)
        elif name == "add":
            options, plain = _options(rest, _UV_PROJECT_VALUES)
            self._python_install(before + options, plain)
        elif name == "tool":
            _, name, rest = _subcommand(rest, _UV_PROJECT_VALUES, _OTHER_SUBCOMMANDS | {"install"})
            if name == "run":
                self._uv_tool_run(rest, command, depth)
            elif name == "install":
                options, plain = _options(rest, _UV_PROJECT_VALUES)
                self._python_install(options, _given(options, "--from") or plain)
        elif name == "sync":
            if not {"--locked", "--frozen", "--check"} & set(rest):
                self._project_note(".")
        elif name == "run":
            options, rest = _options(rest, _UV_RUN_VALUES, stop=True)
            self._refuse_hidden_tool(options, _UV_FLAGS | {"--script"}, "uv run")
            for folder in _given(options, "--directory"):
                self.cwd = self._path(folder)
            if _given(options, "--with", "-w", "--with-requirements", "--with-editable"):
                self._python_install(options, [], "uv run")
            module = any(option in ("-m", "--module") for option, _ in options)
            self._command(["python", "-m", *rest] if module else rest, command, depth)

    def _uv_tool_run(self, args: list[str], command: _Command, depth: int) -> None:
        options, rest = _options(args, _UV_PROJECT_VALUES, stop=True)
        origin = _given(options, "--from")
        if not rest and not origin:
            return
        self._refuse_hidden_tool(options, _UV_FLAGS, "uvx")
        for folder in _given(options, "--directory"):
            self.cwd = self._path(folder)
        tool = rest[0] if rest else ""
        if not origin and _program_name(tool.split("@")[0]) == "python":
            self._python_install(options, [], "uvx")
            self._command(["python", *rest[1:]], command, depth)
            return
        if _is_skill_installer(tool) or any(_is_skill_installer(name) for name in origin):
            self._deny_skill_installer()
            return
        self._python_install(options, origin or [tool], "uvx")

    def _pipx(self, args: list[str]) -> None:
        known = _OTHER_SUBCOMMANDS | {"install", "inject", "run", "runpip", "ensurepath"}
        _, name, rest = _subcommand(args, _PIPX_VALUES, known)
        options, _ = _options(rest, _PIPX_VALUES, stop=name == "run")
        for text in _given(options, "--pip-args"):
            extra, plain = _options(text.split(), _PIP_VALUES)
            self._python_install(extra, plain)
        if name == "run":
            options, rest = _options(rest, _PIPX_VALUES, stop=True)
            origin = _given(options, "--spec") or rest[:1]
            self._refuse_hidden_tool(options, _OTHER_RUNNER_FLAGS, "pipx run")
            if origin and origin[0].endswith(".py") and "://" not in origin[0]:
                return
            if any(_is_skill_installer(word) for word in [*origin, *rest[:1]]):
                self._deny_skill_installer()
            elif origin:
                self._python_install(options, origin, "pipx run")
        elif name in ("install", "inject"):
            options, plain = _options(rest, _PIPX_VALUES)
            plain = plain[1:] if name == "inject" else _given(options, "--spec") or plain
            self._python_install(options, plain)
        elif name == "runpip":
            self._pip(rest[1:])

    # Conda

    def _conda(self, args: list[str], command: _Command, depth: int) -> None:
        known = _OTHER_SUBCOMMANDS | {"install", "create", "env", "activate", "deactivate"}
        before, name, rest = _subcommand(args, _CONDA_VALUES, known)
        if name == "run":
            _, rest = _options(rest, _CONDA_VALUES | {"--cwd"}, stop=True)
            self._command(rest, command, depth)
        elif name == "env":
            options, plain = _options(rest, _CONDA_VALUES | {"-f"})
            if plain[:1] in (["create"], ["update"]):
                files = _given(options, "-f", "--file") or ["environment.yml"]
                self.found.notes += [f"the packages listed in '{f}' are not checked" for f in files]
        elif name in ("install", "create"):
            options, plain = _options(rest, _CONDA_VALUES)
            self.found.installs += 1
            channels = [*self.channels]
            for value in _given(before + options, "-c", "--channel"):
                if "://" in value:
                    self.indexes.append(value)
                elif not value.startswith((".", "/", "~", "file:")) and not self._unknown(value):
                    channels.append(_conda_channel(value))
            files = _given(options, "--file")
            if plain or files:
                self.found.channels += [c for c in channels if c not in self.found.channels]
            for word in plain:
                if word.lower().endswith((".yml", ".yaml", ".txt", ".lock")):
                    files.append(word)
                else:
                    self._conda_package(word, channels)
            for file in files:
                self._conda_file(file, channels)

    def _conda_file(self, name: str, channels: list[str]) -> None:
        if name.lower().endswith((".yml", ".yaml")):
            self.found.notes.append(f"the packages listed in '{name}' are not checked")
            return
        _, text = self._requirement_text(name, self.cwd)
        lines = [" ".join(re.sub(r"#.*", "", line).split()) for line in (text or "").split("\n")]
        for number, line in enumerate(lines, 1):
            if line and not _CONDA_LINE.match(line):
                self.found.denials.append(
                    f"Line {number} of '{name}' is not a conda package, so the file is not checked."
                )
                return
        for line in filter(None, lines):
            self._conda_package(line, channels)

    def _conda_package(self, token: str, channels: list[str]) -> None:
        token = " ".join(token.split())
        if not token or self._unknown(token):
            return
        if "://" in token:
            self._add_source(token)
            return
        if token.endswith((".conda", ".tar.bz2")):
            return
        match = _CONDA_LINE.match(token)
        if match is None:
            self.found.denials.append(f"'{token}' is not a package name that can be checked.")
            return
        channel, name, version = match.groups()
        if channel:
            channels = [_conda_channel(channel)]
            self.found.channels += [c for c in channels if c not in self.found.channels]
        if name.lower() == "python":
            return  # The interpreter, as with "uv python install".
        exact = re.match(r"^==([\w.!+]+)$|^=([\w.!+]+)=[\w.*]+$", version)
        start = re.match(r"^=? ?([\w.!+]*\w)(?:\.?\*)?$", version)
        pinned = None
        if exact:
            pinned = exact.group(1) or exact.group(2)
        elif start:
            pinned = f"{start.group(1)}.*"
        self._add_package("conda", name, pinned, channels=tuple(dict.fromkeys(channels)))

    # Node tools

    def _node(self, program: str, args: list[str], depth: int) -> None:
        if program in _RUNNER_PROGRAMS:
            tool = _RUNNER_PROGRAMS[program]
            self._node_run(program, args, _NODE_VALUES[tool], depth)
            return
        values = _NODE_INSTALL_VALUES[program]
        known = _OTHER_SUBCOMMANDS | _NODE_INSTALL[program] | _NODE_RUN[program]
        known |= _NODE_CREATE[program] | ({"global", "workspace"} if program == "yarn" else set())
        before, name, rest = _subcommand(args, values, known)
        if program == "yarn" and name in ("global", "workspace"):
            _, name, rest = _subcommand(rest[name == "workspace" :], values, known)
        for folder in _given(before, "--prefix", "-C", "--cwd", "--dir"):
            self.cwd = self._path(folder)
        if name in _NODE_RUN[program]:
            packages: _Options = [("--package", p) for p in _given(before, "--package")]
            self._registries(before)
            self._node_run(f"{program} {name}", rest, _NODE_VALUES[program], depth, packages)
        elif name in _NODE_CREATE[program]:
            _, plain = _options(rest, values, stop=True)
            if plain and not plain[0].startswith("."):
                self.found.installs += 1
                self._node_package(_create_package(plain[0]), f"{program} {name}")
        elif name in _NODE_INSTALL[program]:
            options, plain = _options(rest, values)
            self.found.installs += 1
            self._registries(before + options)
            bare = any(option in (("--config", None), ("-c", None)) for option in options)
            for word in plain:
                if program == "bun" and bare and re.match(r"^[^./~].*\.toml$", word):
                    self.found.denials.append(
                        f"bun reads '{word}' as a package here. Write --config=<file> instead."
                    )
                else:
                    self._node_package(word)

    def _node_run(
        self,
        runner: str,
        args: list[str],
        values: frozenset[str],
        depth: int,
        given: _Options | None = None,
    ) -> None:
        options, rest = _options(args, values, stop=True)
        options = (given or []) + options
        packages = _given(options, "--package", "-p")
        if any(_is_skill_installer(word) for word in [*packages, *rest[:1]]):
            self._deny_skill_installer()
            return
        for text in _given(options, "--call", "-c"):
            self.run(text, self.cwd, depth + 1)
        tool = rest[0].partition("@")[0] if rest else ""
        if tool in _SCAFFOLDERS:
            self._writes(tool, [word for word in rest[1:] if word != "--"], _Command(()))
        packages = packages or rest[:1]
        if not packages or any(name in ("--no", "--no-install") for name, _ in options):
            return
        self.found.installs += 1
        self._registries(options)
        name = runner.split()[0]
        flags = _NODE_FLAGS[_RUNNER_PROGRAMS.get(name, name)]
        self._refuse_hidden_tool(options, flags, runner)
        for word in packages:
            self._node_package(word, runner)

    def _registries(self, options: _Options) -> None:
        self.indexes += [
            value
            for name, value in options
            if value and (name == "--registry" or name.endswith(":registry"))
        ]

    def _node_package(self, token: str, runner: str = "") -> None:
        token = token.strip()
        if not token or self._unknown(token):
            return
        if _is_skill_installer(token):
            self._deny_skill_installer()
            return
        at = token.find("@", 1)
        name, spec = (token, "") if at == -1 else (token[:at], token[at + 1 :])
        if _SOURCE_RE.match(token):
            self._add_source(token)
        elif re.match(r"^(?:\.|/|~/|file:|link:|workspace:|portal:)", token):
            return
        elif re.match(r"^npm:[\d^~=<>*]", spec):
            self._node_package(f"{name}@{spec[4:]}", runner)
        elif spec.startswith("npm:"):
            self._node_package(spec[4:], runner)
        elif re.match(r"^(?:\.|/|~/|file:|link:|workspace:|portal:|catalog:|patch:)", spec):
            return
        elif _SOURCE_RE.match(spec) or "/" in spec:
            self._add_source(spec)
        elif token.lower().endswith((".tgz", ".tar.gz")) and "/" not in token:
            return
        elif "/" in name and not name.startswith("@"):
            self._add_source(token)
        else:
            parsed = _parse_npm_spec(token)
            if parsed is None:
                self.found.denials.append(f"'{token}' is not a package name that can be checked.")
            else:
                self._add_package("node", *parsed, runner)

    # Other ecosystems

    def _other(self, program: str, args: list[str]) -> None:
        values = {"cargo": _CARGO_VALUES, "go": _GO_VALUES}.get(program, frozenset())
        verbs = {"cargo": {"add", "install"}, "go": {"get", "install"}, "brew": {"install"}}
        options, name, rest = _subcommand(args, values, _OTHER_SUBCOMMANDS | verbs[program])
        if name not in verbs[program]:
            return
        options, plain = _options(rest, values)
        self.found.installs += 1
        if program == "cargo" and _given(options, "--git"):
            for url in _given(options, "--git"):
                self._add_source(url)
            return
        ecosystem = {"cargo": "rust"}.get(program, program)
        for word in plain:
            if word.startswith((".", "/", "~")) or self._unknown(word, reminder=True):
                continue
            parsed = (word, None) if program != "cargo" else _parse_requirement(word)
            if parsed:
                self._add_package(ecosystem, *parsed)

    # Skill folders

    def _writes(self, program: str, args: list[str], command: _Command) -> None:
        targets: list[str | None] = []
        if program == "gh" and args[:2] == ["repo", "clone"]:
            program, args = "git", [word for word in args[1:] if word != "--"]
        if program == "git":
            before, name, rest = _subcommand(args, _GIT_VALUES, frozenset({"clone", "pull"}))
            cwd = self.cwd
            for folder in _given(before, "-C"):
                cwd = self._path(folder, cwd)
            if name == "clone":
                _, plain = _options(rest, _CLONE_VALUES)
                repository = plain[0].rstrip("/").removesuffix(".git") if plain else ""
                name = plain[1] if len(plain) > 1 else re.split(r"[/:]", repository)[-1]
                targets.append(self._path(name, cwd))
            elif name == "submodule" and "add" in rest:
                targets.append(self._path(rest[-1], cwd))
            elif name == "pull":
                folders = _given(before, "--git-dir", "--work-tree")
                folders += [f"${name}" for name in _GIT_VARIABLES if name in self.values]
                targets += [cwd, *(self._path(folder, cwd) for folder in folders)]
        elif program in _SCAFFOLDERS:
            _, plain = _options(args, frozenset({"-m", "--mode"}))
            targets = [self._path(plain[1]) if len(plain) > 1 else self.cwd] if plain else []
        elif program == "hg":
            before, name, rest = _subcommand(args, _HG_VALUES, frozenset({"clone", "pull"}))
            options, plain = _options(rest, _HG_VALUES)
            cwd = self.cwd
            for folder in _given(before + options, "--cwd"):
                cwd = self._path(folder, cwd)
            if name == "clone" and plain:
                target = plain[1] if len(plain) > 1 else plain[0].rstrip("/").split("/")[-1]
                targets.append(self._path(target, cwd))
            elif name == "pull":
                folders = _given(before + options, "-R", "--repository") or ["."]
                targets = [self._path(folder, cwd) for folder in folders]
        elif program == "svn":
            verbs = frozenset("checkout co export update up switch sw".split())
            _, name, rest = _subcommand(args, _SVN_VALUES, verbs)
            _, plain = _options(rest, _SVN_VALUES)
            if name in ("update", "up"):
                targets = [self._path(folder) for folder in plain or ["."]]
            elif name in verbs and plain:
                alone = len(plain) == 1 or "://" in plain[-1]
                folder = "." if alone else plain[-1]
                sources = plain if alone else plain[:-1]
                names = [re.sub(r"@[^/]*$", "", x).rstrip("/").split("/")[-1] for x in sources]
                targets = [self._path(folder), *(self._path(f"{folder}/{x}") for x in names)]
        elif program == "tee" and self.fed:
            _, plain = _options(args, frozenset())
            targets = [self._path(name) for name in plain]
        elif program in _COPIERS:
            targets = self._copy_targets(program, args)
        elif program == "curl":
            options, _ = _options(args, _CURL_VALUES)
            clusters = [w for w in args if re.fullmatch(r"-[A-Za-z]+o", w)]
            named = _given(options, "-o", "--output")
            named += [args[args.index(w) + 1] for w in clusters if args.index(w) + 1 < len(args)]
            attached = [re.match(r"^-[fsSLkgOJRi#]+o(.+)$", w) for w in args]
            named += [match.group(1) for match in attached if match]
            folders = [self._path(f) for f in _given(options, "--output-dir")] or [self.cwd]
            targets = [self._path(name, folder) for name in named for folder in folders]
            if any(
                re.fullmatch(r"-[A-Za-z]*[OJ][A-Za-z]*|--remote-name(?:-all)?", w) for w in args
            ):
                targets += folders
        elif program == "wget":
            options, _ = _options(args, _WGET_VALUES)
            named = _given(options, "-O", "--output-document", "-P", "--directory-prefix")
            for index, word in enumerate(args):
                cluster = re.match(r"^-[A-Za-z]+[OP](.*)$", word)
                if cluster:
                    named += [cluster.group(1)] if cluster.group(1) else args[index + 1 :][:1]
            targets = [self._path(name) for name in named] or [self.cwd]
        elif program in ("tar", "bsdtar", "unzip"):
            named = [
                args[i + 1] for i, w in enumerate(args[:-1]) if w in ("-C", "-d", "--directory")
            ]
            named += [w.partition("=")[2] for w in args if w.startswith("--directory=")]
            named += [w[2:] for w in args if w.startswith("-C") and len(w) > 2]
            lists = any(re.match(r"^-[A-Za-z]*[lptvZ]", w) for w in args)
            unpacks = (program == "unzip" and not lists) or any(
                re.match(r"^-?[A-Za-z]*x|^--(?:extract|get)$", w) for w in args
            )
            targets = [self._path(name) for name in named] or [self.cwd] if unpacks else []
        if program in ("curl", "wget"):
            targets += [self._path(name) for name in command.writes]
        self._deny_writes(f"'{program}'", targets)

    def _deny_writes(self, writer: str, targets: list[str | None]) -> None:
        if any(target and _in_skill_folder(target) for target in targets):
            self.found.denials.append(
                f"{writer} would write into an agent skill folder. {SKILL_INSTALLER_MESSAGE}"
            )

    def _copy_targets(self, program: str, args: list[str]) -> list[str | None]:
        options, plain = _options(args, _COPY_VALUES.get(program, frozenset()))
        named = _given(options, "-t", "--target-directory")
        sources = plain if named else plain[:-1]
        targets = named or plain[-1:]
        paths = [self._path(name) for name in sources]
        if paths and all(path and _in_skill_folder(path) for path in paths):
            return []  # The content is in a skill folder already.
        result: list[str | None] = []
        for name in targets:
            target = self._path(name)
            result.append(target)
            if target:
                result += [os.path.join(target, os.path.basename(p)) for p in paths if p]
        return result

    # Shared

    def _path(self, name: str, cwd: str | None = "") -> str | None:
        """Absolute path of *name*, or None if only the shell knows where it starts.

        Later parts that only the shell knows keep their "$": enough to see that
        the path is in a skill folder, too little to read a file.
        """
        base = self.cwd if cwd == "" else cwd
        name = self._expand(name)
        name = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)", lambda _: self.home, name)
        name = re.sub(r"^(?:\$PWD|\$\{PWD\})(?=/|$)", ".", name)
        if name.startswith("$") or name == "-":
            return None
        if not os.path.isabs(name):
            if base is None:
                return None
            name = os.path.join(base, name)
        return os.path.normpath(name)

    def _unknown(self, token: str, reminder: bool = False) -> bool:
        """True for a name that only the shell knows. xargs hides every name, so it is denied."""
        if not _is_dynamic(token) and "{}" not in token:
            return False
        if _PIPED in self._expand(token) and not reminder and not token.startswith((".", "/", "~")):
            self.found.denials.append(
                "The names of the packages come through xargs, so they cannot be checked. Write "
                "them in the command, or install from a requirement file. For a folder, write "
                "./{} so that it cannot be an address."
            )
            return True
        self.found.notes.append(f"'{token}' is known only when the command runs; not checked")
        return True

    def _add_package(
        self,
        ecosystem: str,
        name: str,
        version: str | None,
        runner: str = "",
        channels: tuple[str, ...] = (),
    ) -> None:
        cwd = "" if self.cwd is None or _is_dynamic(self.cwd) else self.cwd
        spec = PackageSpec(ecosystem, name, version, runner, cwd, channels)
        if spec not in self.known:
            self.known.add(spec)
            self.found.packages.append(spec)
        self._limit()

    def _limit(self) -> None:
        if len(self.found.packages) + len(self.found.sources) > MAX_PACKAGES:
            raise _Refused(f"More than {MAX_PACKAGES} packages in one command cannot be checked.")

    def _variable(self, word: str, before: dict[str, str | None] | None = None) -> None:
        """Note an assignment. *before* gets the value it replaces."""
        name, assigns, value = word.partition("=")
        if assigns and name.isidentifier() and name not in ("HOME", "PWD"):
            if before is not None:
                before.setdefault(name, self.values.get(name))
            self._set(name, value)
        if name == "CONDA_CHANNELS":
            self.channels = [_conda_channel(c) for c in value.split(",") if c]
        match = _INDEX_VARIABLES.match(word)
        if match:
            self.indexes += match.group(1).split()

    def _refuse_hidden_tool(self, options: _Options, flags: frozenset[str], runner: str) -> None:
        name = _may_hide_the_tool(options, flags)
        if name:
            self.found.installs += 1
            self.found.denials.append(
                f"The gate does not know the option '{name}' of {runner}, so it cannot tell "
                "which package would run. Write a long option with its value as --name=value, "
                "or put an option without a value before another one."
            )

    def _add_source(self, text: str) -> None:
        self.found.sources.append(_source(text))
        self._limit()

    def _deny_skill_installer(self) -> None:
        self.found.installs += 1
        if SKILL_INSTALLER_MESSAGE not in self.found.denials:
            self.found.denials.append(SKILL_INSTALLER_MESSAGE)


def _is_skill_installer(token: str) -> bool:
    """True for the skills command line tools, with any version or alias."""
    name = token.strip().lower()
    name = name.rpartition("npm:")[2] if "npm:" in name else name
    return re.split(r"[@=<>~!\[]", name, maxsplit=1)[0] in SKILL_INSTALLERS


def _conda_channel(name: str) -> str:
    """Channel without a platform. A label is kept: it holds other packages."""
    return name if "/label/" in name else name.split("/")[0]


def _create_package(token: str) -> str:
    """Name of the package that ``npm create <token>`` runs."""
    if _SOURCE_RE.match(token) or ("/" in token and not token.startswith("@")):
        return token
    at = token.find("@", 1)
    name, version = (token, "") if at == -1 else (token[:at], token[at:])
    if name.startswith("@"):
        scope, _, rest = name.partition("/")
        return f"{scope}/create{'-' + rest if rest else ''}{version}"
    return f"create-{name}{version}"


def _in_skill_folder(path: str) -> bool:
    # _expand leaves a "$" after each value: "$D/skills" is ".claude/$/skills".
    joined = re.sub(r"/(?:\$/)+", "/", path)
    return any(_SKILL_FOLDER.search(p) for p in (path, joined, os.path.realpath(joined)))


def inspect_command(command: str, cwd: str | None = None, home: str | None = None) -> Inspection:
    """Report what *command* would install if it ran in *cwd*."""
    inspector = _Inspector(home or os.path.expanduser("~"))
    try:
        inspector.run(command, cwd or None)
    except _Refused as refusal:
        inspector.found.denials.append(str(refusal))
    except RecursionError:
        inspector.found.denials.append("The command is nested too deeply to be checked.")
    found = inspector.found
    if found.installs:
        local = re.compile(r"^(?:\.|/|~|file:)|^[\w./-]+$")
        found.indexes = [url for url in dict.fromkeys(inspector.indexes) if not local.match(url)]
    found.notes = list(dict.fromkeys(found.notes))[:20]
    return found


def extract_packages(command: str) -> list[PackageSpec]:
    """Return the registry packages that a shell command would install or run.

    ``uv sync``, ``uv lock``, ``npm ci`` and an install without package names
    are out of scope: they follow a lock whose packages were checked when added.
    ``uv sync`` without ``--locked`` or ``--frozen`` gives a note.
    """
    return inspect_command(command).packages


# --- END GENERATED ---

# --- Configuration ---
# Customize these for your project.

QUARANTINE_DAYS = 7

# Licenses allowed without conditions (normalized to lowercase for comparison).
# Based on common permissive licenses. Edit to match your project's policy.
ALLOWED_LICENSES: frozenset[str] = frozenset(
    {
        "mit",
        "mit license",
        "apache-2.0",
        "apache 2.0",
        "apache license 2.0",
        "apache 2.0 license",
        "apache-2.0 license",
        "apache license, version 2.0",
        "apache license version 2.0",
        "apache software license",
        "apache software license 2.0",
        "bsd-2-clause",
        "bsd 2-clause",
        "bsd-3-clause",
        "bsd 3-clause",
        "bsd license",
        "isc",
        "isc license",
        "isc license (iscl)",
        "cc0-1.0",
        "cc0",
        "public domain",
        "unlicense",
        "the unlicense",
        "the unlicense (unlicense)",
        "0bsd",
        "psf-2.0",
        "python software foundation license",
        "python software foundation",
        "cnri-python",
        "zlib",
        "zlib license",
        "zlib/libpng",
    }
)

# Licenses allowed with conditions (still permitted, just flagged).
CONDITIONAL_LICENSES: frozenset[str] = frozenset(
    {
        "mpl-2.0",
        "mozilla public license 2.0",
        "mozilla public license 2.0 (mpl 2.0)",
        "bsl-1.0",
        "artistic-2.0",
        "artistic license 2.0",
        # Permissive, plus a duty to acknowledge the author.
        "bsd-4-clause",
        "bsd 4-clause",
        "apache-1.1",
        "apache 1.1",
        "apache license 1.1",
    }
)

# First-party packages that skip all checks, listed by exact registry name
# (PEP 503-normalized for Python, e.g. "my-package"). Matching is by name
# only: registry metadata such as project URLs is self-declared by whoever
# uploads a package and must never be used to grant an exemption.
FIRST_PARTY_PACKAGES: frozenset[str] = frozenset(
    {
        # "your-package-name",
    }
)

# Repositories that may be installed from directly, as "host/owner/name" in
# lower case, e.g. "github.com/your-org/your-repo". The whole name must match.
FIRST_PARTY_SOURCES: frozenset[str] = frozenset(
    {
        # "github.com/your-org/your-repo",
    }
)

# Package indexes a command may name. Add the host of a private index here.
ALLOWED_INDEX_HOSTS: frozenset[str] = frozenset(
    {
        "pypi.org",
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        # "download.pytorch.org",
    }
)

# Conda channels a command may name. Anyone can open a channel on anaconda.org, so
# add only those you trust, e.g. "bioconda". "defaults" stands for "main" and "r".
ALLOWED_CONDA_CHANNELS: frozenset[str] = frozenset(
    {
        "conda-forge",
        "defaults",
        "main",
        "r",
        # "bioconda",
    }
)

# CA bundles tried, in order, when the interpreter has no default trust
# store (e.g. python.org macOS builds before "Install Certificates" runs).
_FALLBACK_CA_BUNDLES: tuple[str, ...] = (
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
)

# Conda channels checked when a command names none. Which one conda would use is set
# in its configuration, so every channel here that has the package must pass.
CONDA_DEFAULT_CHANNELS: tuple[str, ...] = ("conda-forge", "main")

REGISTRY_TIMEOUT_SECONDS = 10
# anaconda.org needs about 6 seconds for the document of a large package.
CONDA_TIMEOUT_SECONDS = 30

# The largest reply seen is 79 MB (npm: renovate), most are below 40 MB.
MAX_REPLY_BYTES = 150_000_000

# All registry checks of one command together, and the whole run. Reaching either
# blocks the command.
CHECK_SECONDS = 40
TOTAL_SECONDS = 50

# Reading a deeply nested command needs more stack than a thread gets by default.
THREAD_STACK_BYTES = 64 * 1024 * 1024
PARALLEL_CHECKS = 8

# A tool that passed for uvx is not checked again for this long.
CACHE_SECONDS = 24 * 60 * 60

# npm exact version: 1.2.3 or 1.2.3-pre.1 (optionally with a leading "=").
_NPM_EXACT_RE = re.compile(r"^=?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?)$")

# Runners that use a tool from node_modules if it is there. The others
# (pnpm dlx, yarn dlx) always download.
_LOCAL_RUNNERS = frozenset({"npx", "bunx", "npm exec", "npm x", "bun x"})


def _normalize_name(pkg_name: str, ecosystem: str) -> str:
    if ecosystem == "python":
        return re.sub(r"[-_.]+", "-", pkg_name).lower()
    return pkg_name.lower()


def is_first_party(pkg_name: str, ecosystem: str) -> bool:
    """True if the package is listed by exact name in FIRST_PARTY_PACKAGES."""
    normalized = {_normalize_name(p, ecosystem) for p in FIRST_PARTY_PACKAGES}
    return _normalize_name(pkg_name, ecosystem) in normalized


def _ssl_context() -> ssl.SSLContext:
    """Default TLS context, with a CA fallback for interpreters lacking one.

    Verification is never disabled; when no trust store can be found the
    request fails and the gate denies the install.
    """
    ctx = ssl.create_default_context()
    if os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR"):
        return ctx
    if ctx.cert_store_stats().get("x509_ca", 0) > 0:
        return ctx
    try:
        import certifi  # type: ignore[import-not-found]

        ctx.load_verify_locations(certifi.where())
        return ctx
    except ImportError:
        pass
    for bundle in _FALLBACK_CA_BUNDLES:
        if os.path.isfile(bundle):
            ctx.load_verify_locations(bundle)
            break
    return ctx


def _fetch_json(url: str) -> Any:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    conda = url.startswith("https://api.anaconda.org/")
    timeout = CONDA_TIMEOUT_SECONDS if conda else REGISTRY_TIMEOUT_SECONDS
    with urllib.request.urlopen(  # noqa: S310 - fixed https registry URLs
        req, timeout=timeout, context=_ssl_context()
    ) as resp:
        reply = resp.read(MAX_REPLY_BYTES + 1)
    if len(reply) > MAX_REPLY_BYTES:
        raise OSError(f"the reply is larger than {MAX_REPLY_BYTES} bytes")
    return json.loads(reply)


def evaluate_license(expression: str | None) -> tuple[bool, bool]:
    """Evaluate a license string or SPDX expression against policy.

    Returns ``(allowed, conditional)``. Every term is compared by exact
    (case-insensitive) match against ALLOWED_LICENSES / CONDITIONAL_LICENSES;
    substring matching is deliberately avoided because it lets arbitrary
    strings (including the empty string) satisfy the check. ``A OR B``
    passes if any alternative passes; ``A AND B`` requires every term.
    Missing or unrecognized licenses are not allowed.
    """
    if not expression:
        return False, False
    text = expression.strip().lower()
    if not text or text in ("unknown", "none", "unlicensed", "see license", "see license file"):
        return False, False
    # Whole-string match first: classifier names contain parentheses,
    # e.g. "ISC License (ISCL)", which expression parsing would split.
    if text in ALLOWED_LICENSES:
        return True, False
    if text in CONDITIONAL_LICENSES:
        return True, True
    text = text.replace("(", " ").replace(")", " ")
    best: tuple[bool, bool] = (False, False)
    for alternative in re.split(r"\s+or\s+|\s*/\s*", text):
        terms = [t.strip() for t in re.split(r"\s+and\s+", alternative) if t.strip()]
        if not terms:
            continue
        conditional = False
        ok = True
        for term in terms:
            term = re.sub(r"\s+", " ", term)
            if term in ALLOWED_LICENSES:
                continue
            if term in CONDITIONAL_LICENSES:
                conditional = True
                continue
            ok = False
            break
        if ok:
            if not conditional:
                return True, False
            best = (True, True)
    return best


def _pypi_license(info: dict[str, Any]) -> str:
    """Pick the most authoritative license declaration from PyPI metadata."""
    expression = (info.get("license_expression") or "").strip()
    if expression:
        return expression
    classifiers = [
        c.split(" :: ")[-1]
        for c in (info.get("classifiers") or [])
        if c.startswith("License :: ") and c.count(" :: ") >= 2
    ]
    if classifiers:
        return " OR ".join(classifiers)
    raw = (info.get("license") or "").strip()
    # Some packages paste the full license text; its first line is the name.
    return raw.splitlines()[0].strip() if raw else ""


def check_pypi(pkg_name: str, pinned_version: str | None = None) -> dict[str, Any]:
    """Check a Python package against PyPI for license and publication date.

    Args:
        pkg_name: The package name to query.
        pinned_version: If set (from ``pkg==X.Y.Z`` in the install
            command), the quarantine check uses the upload_time of
            *that* version rather than PyPI's "latest". Range specs
            (``>=``, ``<=``, ``~=``, ``!=``) pass ``None`` — the check
            falls back to latest and accepts a small rate of false
            positives rather than mis-resolving the range.
    """
    result: dict[str, Any] = {
        "package": pkg_name,
        "ecosystem": "python",
        "license": None,
        "license_allowed": False,
        "license_conditional": False,
        "quarantine_ok": True,
        "publication_date": None,
        "checked_version": None,
        "error": None,
    }
    try:
        data = _fetch_json(f"https://pypi.org/pypi/{urllib.parse.quote(pkg_name)}/json")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result["error"] = f"Package '{pkg_name}' not found on PyPI."
        else:
            result["error"] = f"PyPI returned HTTP {e.code} for '{pkg_name}'."
        return result
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as e:
        result["error"] = f"Failed to reach PyPI: {e}"
        return result

    info = data.get("info", {})

    license_raw = _pypi_license(info)
    result["license"] = license_raw
    result["license_allowed"], result["license_conditional"] = evaluate_license(license_raw)

    # Quarantine check: prefer the exact pinned version when provided
    # (OWB-S133 AC-2), else fall back to the latest release on PyPI.
    releases = data.get("releases", {})
    target_version = pinned_version if pinned_version in releases else info.get("version", "")
    if pinned_version and pinned_version not in releases:
        # Operator asked for a version PyPI doesn't have — block loudly.
        result["error"] = (
            f"Package '{pkg_name}' has no release '{pinned_version}' on PyPI. "
            "Fix the pin or wait for publication."
        )
        return result
    result["checked_version"] = target_version
    version_files = releases.get(target_version, [])
    upload_times = [f.get("upload_time_iso_8601") for f in version_files]
    _apply_quarantine(result, [t for t in upload_times if t], pkg_name, target_version)
    return result


def _apply_quarantine(
    result: dict[str, Any], timestamps: list[str], pkg_name: str, version: str
) -> None:
    """Set quarantine fields from upload timestamps; fail closed if unknown.

    Uses the newest timestamp so a file added to an old release (a common
    way to slip in a malicious wheel) restarts the quarantine clock.
    """
    parsed: list[datetime] = []
    for ts in timestamps:
        try:
            parsed.append(datetime.fromisoformat(ts.replace("Z", "+00:00")))
        except (ValueError, TypeError):
            continue
    if not parsed:
        result["error"] = (
            f"Cannot determine publication date for '{pkg_name}' {version or '(latest)'}."
        )
        return
    newest = max(parsed)
    result["publication_date"] = newest.isoformat()
    if (datetime.now(timezone.utc) - newest).days < QUARANTINE_DAYS:
        result["quarantine_ok"] = False


def check_npm(pkg_name: str, spec: str | None = None) -> dict[str, Any]:
    """Check an npm package against the registry for license and publish time.

    ``spec`` may be an exact version, a dist-tag (``next``), a range, or
    None. Exact versions and dist-tags resolve precisely; ranges and None
    fall back to the ``latest`` dist-tag, matching check_pypi's behavior.
    """
    result: dict[str, Any] = {
        "package": pkg_name,
        "ecosystem": "node",
        "license": None,
        "license_allowed": False,
        "license_conditional": False,
        "quarantine_ok": True,
        "publication_date": None,
        "checked_version": None,
        "error": None,
    }
    try:
        data = _fetch_json(f"https://registry.npmjs.org/{urllib.parse.quote(pkg_name, safe='@')}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            result["error"] = f"Package '{pkg_name}' not found on the npm registry."
        else:
            result["error"] = f"npm registry returned HTTP {e.code} for '{pkg_name}'."
        return result
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as e:
        result["error"] = f"Failed to reach the npm registry: {e}"
        return result

    dist_tags = data.get("dist-tags") or {}
    versions = data.get("versions") or {}
    exact = _NPM_EXACT_RE.match(spec or "")
    if exact:
        target = exact.group(1)
        if target not in versions:
            result["error"] = f"Package '{pkg_name}' has no version '{target}' on npm."
            return result
    elif spec and spec in dist_tags:
        target = dist_tags[spec]
    else:
        target = dist_tags.get("latest", "")
    result["checked_version"] = target

    manifest = versions.get(target) or {}
    license_field = manifest.get("license", data.get("license"))
    if isinstance(license_field, dict):
        license_field = license_field.get("type")
    license_raw = license_field if isinstance(license_field, str) else ""
    result["license"] = license_raw
    result["license_allowed"], result["license_conditional"] = evaluate_license(license_raw)

    published = (data.get("time") or {}).get(target)
    _apply_quarantine(result, [published] if published else [], pkg_name, target)
    return result


def _check_conda_channel(channel: str, pkg_name: str, version: str | None) -> dict[str, Any] | None:
    """Check a package in one channel of anaconda.org. None if it is not there."""
    result: dict[str, Any] = {
        "package": pkg_name,
        "ecosystem": "conda",
        "license": None,
        "license_allowed": False,
        "license_conditional": False,
        "quarantine_ok": True,
        "publication_date": None,
        "checked_version": None,
        "error": None,
    }
    exact = version if version and not version.endswith(".*") else None
    where = "/".join(urllib.parse.quote(part, safe="") for part in (channel, pkg_name))
    url = f"https://api.anaconda.org/package/{where}"
    if exact:
        url = f"https://api.anaconda.org/release/{where}/{urllib.parse.quote(exact, safe='')}"
    try:
        data = _fetch_json(url)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        result["error"] = f"anaconda.org returned HTTP {e.code} for '{channel}::{pkg_name}'."
        return result
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as e:
        result["error"] = f"Failed to reach anaconda.org: {e}."
        if not exact:
            result["error"] += f" Naming the version ({pkg_name}==1.2.3) is much faster."
        return result

    files = data.get("distributions" if exact else "files") or []
    target = exact or data.get("latest_version") or ""
    if version and not exact:
        start = version[:-2]
        files = [f for f in files if f["version"] == start or f["version"].startswith(f"{start}.")]
        if not files:
            return None
        target = max(files, key=lambda f: f["upload_time"])["version"]
    files = [f for f in files if f["version"] == target]
    result["checked_version"] = target
    # The newest file decides, as for the age.
    newest = max(files, key=lambda f: f["upload_time"], default={})
    license_raw = (newest.get("attrs") or {}).get("license") if exact else data.get("license")
    result["license"] = license_raw
    result["license_allowed"], result["license_conditional"] = evaluate_license(license_raw)
    _apply_quarantine(result, [f["upload_time"] for f in files], pkg_name, target)
    return result


def check_conda(
    pkg_name: str, version: str | None = None, channels: tuple[str, ...] = ()
) -> dict[str, Any]:
    """Check a conda package in every channel that could provide it.

    The channels that the command names come first, then CONDA_DEFAULT_CHANNELS.
    Returns the first result that fails, or the first one if all pass.
    """
    named = [c for name in channels for c in (("main", "r") if name == "defaults" else (name,))]
    for group in (named, CONDA_DEFAULT_CHANNELS):
        if not group:
            continue
        pool = ThreadPoolExecutor(max_workers=PARALLEL_CHECKS)
        jobs = [pool.submit(_check_conda_channel, c, pkg_name, version) for c in group]
        results = [result for result in [job.result() for job in jobs] if result]
        pool.shutdown()
        if results:
            return next(
                (
                    r
                    for r in results
                    if r["error"] or not (r["license_allowed"] and r["quarantine_ok"])
                ),
                results[0],
            )
    searched = ", ".join(dict.fromkeys((*named, *CONDA_DEFAULT_CHANNELS)))
    wanted = f"{pkg_name} {version}" if version else pkg_name
    return {
        "package": pkg_name,
        "error": f"'{wanted}' was not found on anaconda.org in {searched}.",
    }


def deny(reason: str) -> dict[str, Any]:
    """Build a deny response."""
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def allow() -> dict[str, Any]:
    """Build an allow response."""
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
        }
    }


def _result_issue(result: dict[str, Any]) -> str | None:
    """Turn a registry check result into a deny reason, or None if it passes."""
    pkg_name = result["package"]
    if result["error"]:
        return (
            f"[{pkg_name}] {result['error']} "
            "Cannot verify license or quarantine. "
            "Install manually after verification."
        )
    if not result["license_allowed"]:
        license_display = result["license"] or "UNKNOWN"
        return (
            f"[{pkg_name}] License '{license_display}' is not in the "
            "allowed-licenses list. Options:\n"
            "  1. Find a permissively-licensed alternative\n"
            "  2. File an exception in the project's decisions/ folder\n"
            "  3. Add the license to ALLOWED_LICENSES if your policy permits it"
        )
    if result["license_conditional"]:
        print(
            f"dependency-gate: {pkg_name} — conditional license "
            f"({result['license']}). Check that you can meet its conditions.",
            file=sys.stderr,
        )
    if not result["quarantine_ok"]:
        return (
            f"[{pkg_name}] Published {result['publication_date']}. "
            f"Supply-chain quarantine requires packages to be >{QUARANTINE_DAYS} "
            "days old before installation. Wait or pin an older version."
        )
    return None


def _parents(folder: str) -> list[str]:
    """The folder and every folder above it."""
    found = []
    while folder and folder not in found:
        found.append(folder)
        folder = os.path.dirname(folder)
    return found


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as file:
            return file.read()
    except (OSError, UnicodeDecodeError):
        return ""


def _in_npm_lock(text: str, name: str, version: str) -> bool:
    try:
        entry = json.loads(text)["packages"][f"node_modules/{name}"]
        origin = entry.get("resolved", "")
        return entry["version"] == version and origin.startswith("https://registry.npmjs.org/")
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def _in_uv_lock(text: str, name: str, version: str) -> bool:
    entry = (
        f'name = "{_normalize_name(name, "python")}"\nversion = "{version}"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    return f"[[package]]\n{entry}" in text


def is_in_project(spec: PackageSpec) -> bool:
    """True if a runner would use a tool that the project already has.

    That is the exact program in ``node_modules/.bin``, or the exact name and
    version in ``package-lock.json`` or ``uv.lock``.
    """
    if not spec.runner or not spec.cwd:
        return False
    version = spec.pinned_version
    for folder in _parents(spec.cwd):
        if version is None:
            program = os.path.join(folder, "node_modules", ".bin", spec.name)
            if spec.runner in _LOCAL_RUNNERS and "/" not in spec.name and os.path.exists(program):
                return True
        elif spec.ecosystem == "node":
            if _in_npm_lock(
                _read(os.path.join(folder, "package-lock.json")), spec.name, version.lstrip("=")
            ):
                return True
        elif _in_uv_lock(_read(os.path.join(folder, "uv.lock")), spec.name, version):
            return True
    return False


def _cache_path() -> str:
    root = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(root, "dependency-gate", "passed.json")


def _cache_key(spec: PackageSpec) -> str:
    return f"{spec.ecosystem}:{_normalize_name(spec.name, spec.ecosystem)}:{spec.pinned_version}"


def _recent_passes() -> dict[str, float]:
    try:
        entries = json.loads(_read(_cache_path()))
    except ValueError:
        return {}
    now = time.time()
    if not isinstance(entries, dict):
        return {}
    return {
        key: checked
        for key, checked in entries.items()
        if isinstance(checked, (int, float)) and 0 <= now - checked < CACHE_SECONDS
    }


def _remember(specs: list[PackageSpec]) -> None:
    if not specs:
        return
    entries = {**_recent_passes(), **{_cache_key(spec): time.time() for spec in specs}}
    path = _cache_path()
    temporary = f"{path}.{os.getpid()}"
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(temporary, "w", encoding="utf-8") as file:
            json.dump(entries, file)
        os.replace(temporary, path)
    except OSError:
        pass  # The next run checks again.


def _note(text: str) -> None:
    print(f"dependency-gate: {text}", file=sys.stderr)


def _needs_check(spec: PackageSpec, passed: dict[str, float]) -> bool:
    if is_first_party(spec.name, spec.ecosystem):
        _note(f"{spec.name} — first-party exemption, skipping checks.")
        return False
    if spec.ecosystem not in ("python", "node", "conda"):
        # cargo/go/brew: no registry check implemented yet.
        _note(
            f"{spec.name} ({spec.ecosystem}) — automated license check not available "
            "for this ecosystem. Check manually before proceeding."
        )
        return False
    if is_in_project(spec):
        return False
    return not (spec.runner == "uvx" and _cache_key(spec) in passed)


def check_packages(specs: list[PackageSpec]) -> list[str]:
    """Check packages against their registry. Returns the reasons to block."""
    passed = _recent_passes() if any(spec.runner == "uvx" for spec in specs) else {}
    wanted = [spec for spec in specs if _needs_check(spec, passed)]
    if not wanted:
        return []

    def check(spec: PackageSpec) -> dict[str, Any]:
        if spec.ecosystem == "conda":
            return check_conda(spec.name, spec.pinned_version, spec.channels)
        registry = {"python": check_pypi, "node": check_npm}[spec.ecosystem]
        return registry(spec.name, spec.pinned_version)

    pool = ThreadPoolExecutor(max_workers=PARALLEL_CHECKS)
    jobs = {pool.submit(check, spec): spec for spec in wanted}
    finished, _ = wait(jobs, timeout=CHECK_SECONDS)
    pool.shutdown(wait=False, cancel_futures=True)
    issues: list[str] = []
    good: list[PackageSpec] = []
    for job, spec in jobs.items():
        if job not in finished:
            issues.append(
                f"[{spec.name}] The checks took longer than {CHECK_SECONDS} seconds. "
                "Try again, or install fewer packages at once."
            )
            continue
        failure = job.exception()
        issue = (
            f"[{spec.name}] The check failed: {failure}" if failure else _result_issue(job.result())
        )
        if issue:
            issues.append(issue)
        elif spec.runner == "uvx":
            good.append(spec)
    _remember(good)
    return issues


def source_issues(sources: list[SourceSpec]) -> list[str]:
    """Packages from a repository or URL are blocked unless first-party."""
    allowed = {name.lower() for name in FIRST_PARTY_SOURCES}
    return [
        f"[{source.text}] Comes from a repository or URL, so its license and age cannot be "
        "checked. Use the published package, or add the repository to FIRST_PARTY_SOURCES."
        for source in sources
        if source.location not in allowed
    ]


def index_issues(indexes: list[str]) -> list[str]:
    """The registry checks say nothing about a package from another index."""
    return [
        f"The command installs from another package index ({index_host(url) or 'not plain https'}), "
        "where the checked license and age do not apply. If you trust it, add its host to "
        "ALLOWED_INDEX_HOSTS."
        for url in indexes
        if index_host(url) not in ALLOWED_INDEX_HOSTS
    ]


def channel_issues(channels: list[str]) -> list[str]:
    """The conda channels that a command names must be listed, like a package index."""
    return [
        f"The command installs from the conda channel '{channel}', which is not listed. If you "
        "trust it, add it to ALLOWED_CONDA_CHANNELS."
        for channel in channels
        if channel not in ALLOWED_CONDA_CHANNELS
    ]


def _out_of_time(*_: object) -> None:
    raise TimeoutError(f"not finished after {TOTAL_SECONDS} seconds")


def find_issues(command: str, cwd: str) -> list[str]:
    """Reasons to block *command*, or an empty list."""
    found = inspect_command(command, cwd)
    for note in found.notes:
        _note(note)
    issues = [
        *found.denials,
        *index_issues(found.indexes),
        *channel_issues(found.channels),
        *source_issues(found.sources),
    ]
    # Nothing is sent to a registry for a command that is blocked anyway.
    return issues or check_packages(found.packages)


def _with_alarm(command: str, cwd: str) -> list[str]:
    try:
        signal.signal(signal.SIGALRM, _out_of_time)
        signal.alarm(TOTAL_SECONDS)
        return find_issues(command, cwd)
    finally:
        signal.alarm(0)


def _in_a_thread(command: str, cwd: str) -> list[str]:
    """The same limit for Windows, which has no alarm signal.

    A thread cannot be stopped, so one that is too slow is left behind. It ends
    with the process, which does not wait for it.
    """
    issues: list[list[str]] = []
    failures: list[BaseException] = []

    def work() -> None:
        try:
            issues.append(find_issues(command, cwd))
        except BaseException as error:  # noqa: BLE001 - raised again below
            failures.append(error)

    before = threading.stack_size(THREAD_STACK_BYTES)
    try:
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
    finally:
        threading.stack_size(before)
    worker.join(TOTAL_SECONDS)
    if failures:
        raise failures[0]
    if not issues:
        _out_of_time()
    return issues[0]


def _read_request() -> tuple[str, str] | None:
    """The command and its folder, or None if this is not a shell command."""
    payload = json.load(sys.stdin)
    if not isinstance(payload, dict):
        raise TypeError("the hook input is not an object")
    if payload.get("tool_name", "") != "Bash":
        return None
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        raise TypeError("the tool input is not an object")
    command = tool_input.get("command")
    if not command:
        return None
    if not isinstance(command, str):
        raise TypeError("the command is not text")
    return command, payload.get("cwd") or os.getcwd()


def main() -> int:
    limited = _with_alarm if hasattr(signal, "SIGALRM") else _in_a_thread
    try:
        request = _read_request()
        if request is None:
            return 0
        issues = limited(*request)
    except Exception as error:  # noqa: BLE001 - a crash would let the command through
        issues = [f"The gate failed on this command ({type(error).__name__}: {error})."]

    if issues:
        reason = "Dependency gate blocked this command:\n\n" + "\n\n".join(issues)
        json.dump(deny(reason), sys.stdout)
    return 0


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(code)  # Do not wait for checks that ran out of time.
