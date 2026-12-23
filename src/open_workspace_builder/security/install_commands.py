"""Find what a shell command would install, without running it.

``inspect_command`` reads a command the way a shell would: quotes, operators,
subshells, command substitutions, heredocs and redirections. It then looks at
the program each simple command starts, so ``echo pip install x`` is not an
install and ``true&&/usr/bin/pip -q install x`` is.

This module only reads the command and the requirement files it names. It does
no network access and knows nothing about any assistant. The dependency-gate
hook contains a copy of it, written by ``scripts/build_dependency_gate.py``.

Known limits: package names in variables, strings built for ``eval``, encoded
commands, aliases, scripts that install something themselves, text piped into a
shell, and files written by other means than a shell command.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_NESTING = 5
MAX_REQUIREMENT_FILE_BYTES = 1_000_000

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
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2")


@dataclass(frozen=True)
class PackageSpec:
    """A single package that a command would install or run.

    Attributes:
        ecosystem: "python", "node", "rust", "go", or "brew".
        name: Package name as it should be queried against the registry.
        pinned_version: Exact version for Python (``==X.Y.Z``), or ``None``
            for a range. For npm, whatever follows the ``@``.
        runner: The program that fetches and runs the package at once, such
            as "npx" or "uvx". Empty for an install.
        cwd: Folder the command runs in, or "" if that cannot be told.
    """

    ecosystem: str
    name: str
    pinned_version: str | None = None
    runner: str = ""
    cwd: str = ""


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
    """What a command would install. ``denials`` need no registry check."""

    packages: list[PackageSpec] = field(default_factory=list)
    sources: list[SourceSpec] = field(default_factory=list)
    denials: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    installs: int = 0


# --- Reading shell text ---


class _Unreadable(Exception):
    """The text ends inside a quote or a substitution."""


@dataclass
class _Command:
    """One simple command. ``scope`` names the subshell it runs in."""

    scope: tuple[int, ...]
    words: list[str] = field(default_factory=list)
    writes: list[str] = field(default_factory=list)
    stdin: str | None = None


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

    def _child_scope(self) -> tuple[int, ...]:
        self.counter[0] += 1
        return (*self.scope, self.counter[0])

    def _nested(self) -> None:
        """Read up to the closing bracket as a subshell."""
        outer, self.scope = self.scope, self._child_scope()
        try:
            self.read(nested=True)
        finally:
            self.scope = outer

    def read(self, nested: bool = False) -> None:
        text, end = self.text, len(self.text)
        command = _Command(self.scope)

        def finish() -> None:
            nonlocal command
            if command.words or command.writes:
                self.commands.append(command)
            command = _Command(self.scope)

        try:
            while self.pos < end:
                char = text[self.pos]
                if char in " \t\r":
                    self.pos += 1
                elif text.startswith("\\\n", self.pos):
                    self.pos += 2
                elif char == "\n":
                    self.pos += 1
                    finish()
                    self._read_heredocs()
                elif char == "#":
                    line_end = text.find("\n", self.pos)
                    self.pos = end if line_end < 0 else line_end
                elif char == ")":
                    self.pos += 1
                    finish()
                    if nested:
                        return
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
                    self.pos += 1
                    finish()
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
        if text.startswith(("<(", ">("), self.pos):
            self.pos += 2
            self._nested()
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
                inner._dollar()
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
                parts.append(self._dollar())
            elif char == "`":
                parts.append(self._backtick())
            else:
                parts.append(char)
                self.pos += 1
        raise _Unreadable

    def _dollar(self) -> str:
        text, start = self.text, self.pos
        following = text[start + 1 : start + 2]
        if following == "(":
            if text.startswith("((", start + 1):
                close = self._matching(start + 1, "(", ")")
                if text[close - 1] == ")":
                    self.pos = close + 1
                    return "$(())"
            self.pos = start + 2
            self._nested()
            return "$()"
        if following == "{":
            close = self._matching(start + 1, "{", "}")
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

    def _matching(self, start: int, opening: str, closing: str) -> int:
        depth = 0
        for match in re.compile(f"[{opening}{closing}]").finditer(self.text, start):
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

_PIP_VALUES = frozenset(
    "-c --constraint -i --index-url --extra-index-url -f --find-links -t --target --prefix --root "
    "--python --platform --python-version --implementation --abi --src --upgrade-strategy -C "
    "--config-settings --config-setting --global-option --no-binary --only-binary --report "
    "--progress-bar --root-user-action --group --log --proxy --retries --timeout --exists-action "
    "--trusted-host --cert --client-cert --cache-dir --keyring-provider --use-feature "
    "--use-deprecated -r --requirement --build-constraint --uploaded-prior-to".split()
)
_UV_VALUES = frozenset(
    "-p --python --index --default-index -i --index-url --extra-index-url -f --find-links --extra "
    "--group --package --rev --tag --branch --bounds --directory --project --cache-dir "
    "--config-file --color --prerelease --resolution --exclude-newer --exclude-newer-package "
    "--marker -m --module -P --upgrade-package --link-mode --index-strategy --keyring-provider "
    "--python-version --python-platform --torch-backend -t --target --prefix -c --constraint "
    "--constraints --override --overrides --build-constraint --build-constraints -b "
    "--reinstall-package --refresh-package --no-build-package --no-binary-package --no-binary "
    "--only-binary -C --config-setting --config-settings --allow-insecure-host --env-file -r "
    "--requirement --requirements --with -w --with-requirements --with-editable --from --only-group "
    "--no-group --no-extra --optional --script --excludes --fork-strategy".split()
)
_PIPX_VALUES = frozenset(
    "--spec -i --index-url --pip-args --python --suffix --backend --preinstall --with".split()
)
_NPM_VALUES = frozenset(
    "--prefix -C --registry --tag -w --workspace --userconfig --globalconfig --cache --omit "
    "--include --loglevel --otp --install-strategy --before --min-release-age --cpu --os --libc "
    "--script-shell --node-options --save-prefix --package -p --call -c --location".split()
)
_PNPM_VALUES = frozenset(
    "-C --dir --filter -F --filter-prod --store-dir --virtual-store-dir --registry --package "
    "--allow-build --loglevel --reporter --config-dir --lockfile-dir --modules-dir "
    "--save-prefix --network-concurrency --use-node-version --cpu --os --libc".split()
)
_YARN_VALUES = frozenset(
    "--cwd --registry --modules-folder --cache-folder --global-folder --prefix --tag -T "
    "--network-timeout --mutex --use-yarnrc -p --package --link-folder".split()
)
_BUN_VALUES = frozenset(
    "--cwd -c --config --registry --cache-dir --backend --cafile --ca -p --package --omit "
    "--minimum-release-age --linker --network-concurrency --concurrent-scripts --filter".split()
)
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
    "bun": _BUN_VALUES,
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
    "xargs": (frozenset("-I -n -P -L -d -s -E -a -J -R --max-args --max-procs".split()), 0),
    "corepack": (frozenset(), 0),
    "busybox": (frozenset(), 0),
}
_KEYWORDS = frozenset("! { } if then elif else while until do time coproc".split())
_PROJECT_RUNNERS = frozenset({"poetry", "pdm", "pipenv", "hatch", "rye"})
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
_CLONE_VALUES = frozenset(
    "-b --branch -o --origin -u --upload-pack --reference --reference-if-able --depth "
    "--shallow-since --shallow-exclude --separate-git-dir -j --jobs --template -c --config "
    "--filter --bundle-uri --server-option --revision".split()
)
_INDEX_OPTIONS = frozenset("--index-url -i --extra-index-url --index --default-index".split())

_Options = list[tuple[str, "str | None"]]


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
    return options, plain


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
    hosted = re.match(r"^(github|gitlab|bitbucket):(?!//)(.*)$", address, re.I)
    remote = re.match(r"^(?:[\w.-]+@)([\w.-]+):(?!//)(.*)$", address)
    if hosted:
        host, path = _HOSTED[hosted.group(1).lower()], hosted.group(2)
    elif remote:
        host, path = remote.group(1), remote.group(2)
    elif "://" in address:
        try:
            parts = urlsplit(address)
            host, path = parts.hostname or "", parts.path
        except ValueError:
            return SourceSpec(text, "")
    else:
        host, path = "github.com", address
    path = re.split(r"[#@?]", path, maxsplit=1)[0].strip("/").removesuffix(".git")
    plain = re.fullmatch(r"[\w-][\w.-]*/[\w-][\w.-]*", path)
    return SourceSpec(text, f"{host}/{path}".lower() if host and plain else "")


class _Inspector:
    def __init__(self, home: str) -> None:
        self.home = home
        self.found = Inspection()
        self.cwd: str | None = None

    # Reading

    def run(self, text: str, cwd: str | None, depth: int = 0) -> None:
        if depth > MAX_NESTING:
            self.found.denials.append("The command is nested too deeply to be checked.")
            return
        commands: list[_Command] = []
        readable = True
        try:
            _Reader(text, commands, (), [0]).read()
        except (_Unreadable, RecursionError):
            readable = False
        installs = self.found.installs
        folders: dict[tuple[int, ...], str | None] = {(): cwd}
        for command in commands:
            scope = command.scope
            while scope not in folders:
                scope = scope[:-1]
            self.cwd = folders[scope]
            self._command(command.words, command, depth)
            folders[command.scope] = self.cwd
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
        while words:
            if words[0] in _KEYWORDS or re.match(r"^[A-Za-z_]\w*\+?=", words[0]):
                words = words[1:]
                continue
            program, args = _program_name(words[0]), words[1:]
            if program not in _WRAPPERS:
                break
            values, skip = _WRAPPERS[program]
            options, rest = _options(args, values, stop=True)
            if program == "command" and any(name in ("-v", "-V") for name, _ in options):
                return
            if program == "env":
                split = _given(options, "-S", "--split-string")
                if split:
                    self.run(" ".join([*split, *rest]), self.cwd, depth + 1)
                    return
            words = rest[skip:]
        if not words:
            return
        self._program(program, args, command, depth)

    def _program(self, program: str, args: list[str], command: _Command, depth: int) -> None:
        if program in _SHELLS or program == "su":
            self._shell(args, command, depth)
        elif program == "eval":
            self.run(" ".join(args), self.cwd, depth + 1)
        elif program in ("cd", "pushd"):
            _, plain = _options(args, frozenset())
            self.cwd = self._path(plain[0] if plain else "~")
        elif program == "find":
            for index, word in enumerate(args):
                if word in ("-exec", "-execdir", "-ok", "-okdir"):
                    self._command(args[index + 1 :], command, depth)
        elif program == "python":
            self._python(args, command, depth)
        elif program == "pip":
            self._pip(args)
        elif program in ("uv", "uvx"):
            self._uv(program, args, command, depth)
        elif program == "pipx":
            self._pipx(args)
        elif program in _PROJECT_RUNNERS:
            _, name, rest = _subcommand(args, frozenset(), frozenset({"run"}))
            if name == "run":
                self._command(rest, command, depth)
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
                self.run(rest[0], self.cwd, depth + 1)
        elif command.stdin is not None and (not rest or rest[0] == "-" or "-s" in args[:index]):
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
        if name == "install":
            rest = [self._clustered(word) for word in rest]
            rest = [part for word in rest for part in word]
            options, plain = _options(rest, values)
            self._python_install(before + options, plain)

    @staticmethod
    def _clustered(word: str) -> list[str]:
        """Split ``-Ur file`` style clusters, so that the file is seen."""
        match = re.match(r"^-([UIqvn]+)r(.*)$", word)
        if not match:
            return [word]
        return ["-r", match.group(2)] if match.group(2) else ["-r"]

    def _python_install(self, options: _Options, plain: list[str], runner: str = "") -> None:
        self.found.installs += 1
        for name in _given(options, "-r", "--requirement", "--requirements", "--with-requirements"):
            self._requirement_file(name, self.cwd, set())
        for value in _given(options, "-e", "--editable", "--with-editable"):
            self._python_package(value, runner)
        for value in _given(options, "--with", "-w"):
            for part in value.split(","):
                self._python_package(part, runner)
        for url in _given(options, *_INDEX_OPTIONS):
            if not re.match(r"^(?:\w+=)?https://pypi\.org/", url):
                self.found.notes.append(f"packages may come from another index: {url}")
        for word in plain:
            self._python_package(word, runner)

    def _python_package(self, token: str, runner: str = "") -> None:
        token = token.strip()
        if not token or self._unknown(token):
            return
        direct = re.match(r"^[A-Za-z0-9_.\-]+(?:\[[^\]]*\])?\s*@\s*(\S*[:/].*)$", token)
        address = direct.group(1) if direct else token
        if _SOURCE_RE.match(address):
            self._add_source(address)
            return
        if address.startswith((".", "~", "file:")) or "/" in address:
            return
        if address.lower().endswith(_ARCHIVE_SUFFIXES):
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

    def _requirement_file(self, name: str, cwd: str | None, seen: set[str]) -> None:
        unreadable = f"The requirement file '{name}' cannot be read, so its packages are unchecked."
        path = self._path(name, cwd)
        if path is None or "://" in name or not os.path.isfile(path):
            self.found.denials.append(unreadable)
            return
        if path in seen:
            return
        seen.add(path)
        try:
            with open(path, encoding="utf-8-sig") as file:
                text = file.read(MAX_REQUIREMENT_FILE_BYTES + 1)
        except (OSError, UnicodeDecodeError):
            text = ""
            self.found.denials.append(unreadable)
        if len(text) > MAX_REQUIREMENT_FILE_BYTES:
            self.found.denials.append(f"The requirement file '{name}' is too large to check.")
            return
        for line in re.sub(r"\\\r?\n", " ", text).splitlines():
            line = re.sub(r"(?:^|\s)#.*$", "", line).strip()
            if not line:
                continue
            if line.startswith("-"):
                words = line.replace("=", " ", 1).split()
                if len(words) == 1 and words[0][:2] in ("-r", "-e") and words[0][1] != "-":
                    words = [words[0][:2], words[0][2:]]
                if words[0] in ("-r", "--requirement") and len(words) > 1:
                    self._requirement_file(words[1], os.path.dirname(path), seen)
                elif words[0] in ("-e", "--editable") and len(words) > 1:
                    self._python_package(words[1])
                elif words[0] in _INDEX_OPTIONS and len(words) > 1:
                    self._python_install([(words[0], words[1])], [])
                continue
            self._python_package(re.split(r"\s+--?[A-Za-z]", line, maxsplit=1)[0])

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
            options, plain = _options(rest, _UV_VALUES)
            self._python_install(before + options, plain)
        elif name == "tool":
            _, name, rest = _subcommand(rest, _UV_VALUES, _OTHER_SUBCOMMANDS | {"install"})
            if name == "run":
                self._uv_tool_run(rest, command, depth)
            elif name == "install":
                options, plain = _options(rest, _UV_VALUES)
                self._python_install(options, _given(options, "--from") or plain)
        elif name == "run":
            options, rest = _options(rest, _UV_VALUES, stop=True)
            if _given(options, "--with", "-w", "--with-requirements", "--with-editable"):
                self._python_install(options, [], "uv run")
            modules = _given(options, "-m", "--module")
            self._command(["python", "-m", *modules, *rest] if modules else rest, command, depth)

    def _uv_tool_run(self, args: list[str], command: _Command, depth: int) -> None:
        options, rest = _options(args, _UV_VALUES, stop=True)
        origin = _given(options, "--from")
        if not rest and not origin:
            return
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
        if name == "run":
            options, rest = _options(rest, _PIPX_VALUES, stop=True)
            origin = _given(options, "--spec") or rest[:1]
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

    # Node tools

    def _node(self, program: str, args: list[str], depth: int) -> None:
        if program in _RUNNER_PROGRAMS:
            tool = _RUNNER_PROGRAMS[program]
            self._node_run(program, args, _NODE_VALUES[tool], depth)
            return
        values = _NODE_VALUES[program]
        known = _OTHER_SUBCOMMANDS | _NODE_INSTALL[program] | _NODE_RUN[program]
        known |= _NODE_CREATE[program] | ({"global"} if program == "yarn" else set())
        # In front of a subcommand, npm's -p and -c still take a value.
        before, name, rest = _subcommand(args, values, known)
        if program == "yarn" and name == "global":
            _, name, rest = _subcommand(rest, values, known)
        for folder in _given(before, "--prefix", "-C", "--cwd", "--dir"):
            self.cwd = self._path(folder)
        if name in _NODE_RUN[program]:
            packages: _Options = [("--package", p) for p in _given(before, "--package", "-p")]
            self._node_run(f"{program} {name}", rest, values, depth, packages)
        elif name in _NODE_CREATE[program]:
            _, plain = _options(rest, values, stop=True)
            if plain and not plain[0].startswith("."):
                self.found.installs += 1
                self._node_package(_create_package(plain[0]), f"{program} {name}")
        elif name in _NODE_INSTALL[program]:
            options, plain = _options(rest, values)
            self.found.installs += 1
            for url in _given(before + options, "--registry"):
                if not url.startswith("https://registry.npmjs.org"):
                    self.found.notes.append(f"packages may come from another registry: {url}")
            for word in plain:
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
        packages = packages or rest[:1]
        if not packages or any(name in ("--no", "--no-install") for name, _ in options):
            return
        self.found.installs += 1
        for word in packages:
            self._node_package(word, runner)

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
        elif spec.startswith("npm:"):
            self._node_package(spec[4:], runner)
        elif re.match(r"^(?:\.|/|~/|file:|link:|workspace:|portal:|catalog:)", spec):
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
            if word.startswith((".", "/", "~")) or self._unknown(word):
                continue
            parsed = (word, None) if program != "cargo" else _parse_requirement(word)
            if parsed:
                self._add_package(ecosystem, *parsed)

    # Skill folders

    def _writes(self, program: str, args: list[str], command: _Command) -> None:
        targets: list[str | None] = []
        if program == "git":
            before, name, rest = _subcommand(args, _GIT_VALUES, frozenset({"clone"}))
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
        elif program in _COPIERS:
            targets = self._copy_targets(program, args)
        elif program == "curl":
            options, _ = _options(args, _CURL_VALUES)
            clusters = [w for w in args if re.fullmatch(r"-[A-Za-z]{2,}o", w)]
            named = _given(options, "-o", "--output")
            named += [args[args.index(w) + 1] for w in clusters if args.index(w) + 1 < len(args)]
            folders = [self._path(f) for f in _given(options, "--output-dir")] or [self.cwd]
            targets = [self._path(name, folder) for name in named for folder in folders]
            if any(
                re.fullmatch(r"-[A-Za-z]*[OJ][A-Za-z]*|--remote-name(?:-all)?", w) for w in args
            ):
                targets += folders
        elif program == "wget":
            options, _ = _options(args, _WGET_VALUES)
            named = _given(options, "-O", "--output-document")
            named += [
                args[i + 1]
                for i, w in enumerate(args[:-1])
                if re.fullmatch(r"-[A-Za-z]{2,}[OP]", w)
            ]
            named += _given(options, "-P", "--directory-prefix")
            targets = [self._path(name) for name in named] or [self.cwd]
        elif program in ("tar", "bsdtar", "unzip"):
            named = [args[i + 1] for i, w in enumerate(args[:-1]) if w in ("-C", "-d")]
            named += [w.partition("=")[2] for w in args if w.startswith("--directory=")]
            unpacks = program == "unzip" or any(
                re.match(r"^-?[A-Za-z]*x|^--(?:extract|get)$", w) for w in args
            )
            targets = [self._path(name) for name in named] or [self.cwd] if unpacks else []
        if program in ("curl", "wget"):
            targets += [self._path(name) for name in command.writes]
        if any(target and _in_skill_folder(target) for target in targets):
            self.found.denials.append(
                f"'{program}' would write into an agent skill folder. {SKILL_INSTALLER_MESSAGE}"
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
        """Absolute path of *name*, or None if only the shell knows it."""
        base = self.cwd if cwd == "" else cwd
        name = re.sub(r"^(?:~|\$HOME|\$\{HOME\})(?=/|$)", lambda _: self.home, name)
        if _is_dynamic(name) or name == "-":
            return None
        if not os.path.isabs(name):
            if base is None:
                return None
            name = os.path.join(base, name)
        return os.path.normpath(name)

    def _unknown(self, token: str) -> bool:
        if not _is_dynamic(token):
            return False
        self.found.notes.append(f"'{token}' is known only when the command runs; not checked")
        return True

    def _add_package(
        self, ecosystem: str, name: str, version: str | None, runner: str = ""
    ) -> None:
        spec = PackageSpec(ecosystem, name, version, runner, self.cwd or "")
        if spec not in self.found.packages:
            self.found.packages.append(spec)

    def _add_source(self, text: str) -> None:
        self.found.sources.append(_source(text))

    def _deny_skill_installer(self) -> None:
        self.found.installs += 1
        if SKILL_INSTALLER_MESSAGE not in self.found.denials:
            self.found.denials.append(SKILL_INSTALLER_MESSAGE)


def _is_skill_installer(token: str) -> bool:
    """True for the skills command line tools, with any version or alias."""
    name = token.strip().lower()
    name = name.rpartition("npm:")[2] if "npm:" in name else name
    return re.split(r"[@=<>~!\[]", name, maxsplit=1)[0] in SKILL_INSTALLERS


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
    return any(_SKILL_FOLDER.search(p) for p in (path, os.path.realpath(path)))


def inspect_command(command: str, cwd: str | None = None, home: str | None = None) -> Inspection:
    """Report what *command* would install if it ran in *cwd*."""
    inspector = _Inspector(home or os.path.expanduser("~"))
    inspector.run(command, cwd or None)
    return inspector.found


def extract_packages(command: str) -> list[PackageSpec]:
    """Return the registry packages that a shell command would install or run.

    ``uv sync``, ``uv lock``, ``npm ci`` and an install without package names
    are out of scope: they follow a lock whose packages were checked when added.
    """
    return inspect_command(command).packages
