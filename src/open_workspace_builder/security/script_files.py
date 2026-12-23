"""Find a file that a script downloads or decodes and then runs.

Shell lines are split into commands. ``script_powershell`` does the same for
PowerShell, and ``script_calls`` reads a Python or JavaScript call that starts a
program as such a command. The first pass collects
the files and variables that hold downloaded or decoded content, the second
looks for a command that runs one. Order is ignored, because a function may be
defined before or after it is used.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from open_workspace_builder.security.script_flow import SHELL_NAME

MAX_LINE = 4_000  # characters of one command line that are read
_MAX_NESTING = 3  # sh -c "sh -c ..."

_TOKEN = re.compile(
    r"(?P<comment>(?<!\S)#[^\n]*)"
    r"|(?P<fd>\d?>&[\d-]|&>>?)"
    r"|(?P<sep>;|&&|\|\||\|&?|&)"
    r"|(?P<word>(?:\$\([^()\n]*\)|`[^`\n]*`|[^\s;|&\"'\\]|\\.|\"(?:[^\"\\]|\\.)*\"|'[^']*')+)"
    r"|\S"
)
_PS_TOKEN = re.compile(
    r"(?P<comment>(?<!\S)#[^\n]*)|(?P<fd>\d>&\d)|(?P<sep>&&|\|\||[;|(){}])"
    r"|(?P<word>&|(?:[^\s;|&\"'(){}]|\"[^\"]*\"|'[^']*')+)|\S"
)
_CAPTURED = re.compile(r"\$\(([^()\n]{1,1000})\)|`([^`\n]{1,1000})`")
_ASSIGNED = re.compile(r"^\$?([A-Za-z_]\w{0,60})=(.*)$", re.DOTALL)
_VARIABLE = re.compile(r"\$(?:\{(\w{1,60})\}|(\w{1,60})|([@*]))")
_SHELL = re.compile(rf"^{SHELL_NAME}$")
INTERPRETER = re.compile(
    rf"^(?:{SHELL_NAME}|python[\d.]*|node|bun|deno|ruby|perl|php|pwsh|powershell)(?:\.exe)?$"
)
_KEYWORDS = frozenset(
    "then do else if elif while until ! { ( time sudo doas env nohup exec command busybox xargs "
    "timeout local export declare readonly & call start".split()
)
_DOWNLOADERS = frozenset({"curl", "wget", "aria2c", "curl.exe", "wget.exe"})
_CURL_OUTPUT = re.compile(r"^-[a-zA-Z#]{0,12}o$")
_CURL_OUTPUT_JOINED = re.compile(r"^-[fsSLkg#]{0,8}o(.+)$")
_CURL_NAMED_BY_URL = re.compile(r"^-[a-zA-Z#]{0,12}O[a-zA-Z#]{0,12}$")
_REDIRECT = re.compile(r"^[1&]?>{1,2}\|?(.*)$", re.DOTALL)
_FUNCTION = re.compile(
    r"^\s*(?:function\s+([\w-]{1,60})\s*(?:\(\s*\))?|([\w-]{1,60})\s*\(\s*\))\s*\{?"
)
_READS_FILE = re.compile(r"(?:\$\(|<\(|`)\s*(?:cat\s+|<\s*)([^\s()`]{1,300})\s*(?:\)|`)")
_READS_VALUE = re.compile(r"^(?:\$\(|<\(|`)\s*(?:echo|printf)\s")
_IGNORED = frozenset({"", "-", "/dev/null", "/dev/stdout", "/dev/stderr", "$null", "nul"})


@dataclass
class Command:
    words: list[str]
    piped_into: bool = False  # the command before it writes to this one


@dataclass
class _Helper:
    """What a shell function does with its arguments. 0 stands for all of them."""

    runs: set[int] = field(default_factory=set)
    writes: set[int] = field(default_factory=set)
    produces: bool = False


@dataclass
class _Line:
    number: int  # position or line number, whatever the caller reports
    commands: list[Command]
    function: str = ""
    captured: bool = False  # inside $(...), so its output goes to a variable or a word


def plain_word(word: str) -> str:
    """A word without quotes, in one spelling for ``$x``, ``./x`` and ``a//b``."""
    word = word.replace('"', "").replace("'", "").replace("\\", "/").strip()
    word = re.sub(r"\$\{(\w{1,60})\}", r"$\1", word)
    while word.startswith("./"):
        word = word[2:]
    return word


def split_commands(text: str, powershell: bool = False) -> list[Command]:
    commands = [Command([])]
    for match in (_PS_TOKEN if powershell else _TOKEN).finditer(text[:MAX_LINE]):
        if match.lastgroup == "comment":
            break
        if match.lastgroup == "sep":
            commands.append(Command([], piped_into=match.group() in ("|", "|&")))
        elif match.lastgroup == "word":
            commands[-1].words.append(match.group())
    return commands


def program_index(words: list[str]) -> int:
    """Index of the word that names the program; len(words) if there is none."""
    index, option = 0, False
    while index < len(words):
        word = words[index].lstrip("({!") if len(words[index]) > 1 else words[index]
        if word in ("-u", "-g") and option:
            index += 2
            continue
        if word in _KEYWORDS:
            option = True
        elif not (
            _ASSIGNED.match(word) or (option and (word.startswith("-") or word[:1].isdigit()))
        ):
            break
        index += 1
    return index


def program_name(word: str) -> str:
    return plain_word(word).lstrip("({!").rsplit("/", 1)[-1]


def operand_of(program: str, arguments: list[str]) -> tuple[str, str]:
    """What an interpreter runs: ("file" | "code" | "stdin" | "", the word)."""
    shell = bool(_SHELL.match(program))
    index = 0
    while index < len(arguments):
        word = arguments[index]
        bare = word.strip("\"'")
        following = arguments[index + 1] if index + 1 < len(arguments) else ""
        if bare.startswith("<<<"):
            return "code", bare[3:] or following
        if bare.startswith("<("):
            return "code", " ".join(arguments[index:])
        if bare.startswith("<"):
            return ("", "") if bare.startswith("<<") else ("file", bare[1:] or following)
        if _REDIRECT.match(bare) or re.match(r"^\d>", bare):
            index += 1 if len(bare.lstrip("12&>")) else 2
            continue
        if bare in ("-", "-s"):
            return "stdin", ""
        if bare in ("-c", "-e", "--eval", "-command") or (
            shell and re.match(r"^-[a-z]{1,5}c$", bare)
        ):
            return "code", following
        if bare in ("-file", "-f") and program.startswith(("pwsh", "powershell")):
            return "file", following
        if bare in ("-m", "-p", "-n", "-ne", "-pe"):
            return "", ""
        if bare in ("-o", "-W", "-X", "-executionpolicy", "-ep", "-ex", "-windowstyle", "-w"):
            index += 2
            continue
        if bare.startswith("-") or (bare == "run" and program in ("bun", "deno")):
            index += 1
            continue
        return "file", word
    return "stdin", ""


class Commands:
    """All commands of one script, and which of them run fetched content."""

    def __init__(self) -> None:
        self.lines: list[_Line] = []
        self.files: set[str] = set()
        self.values: set[str] = set()  # "$x" for each variable with fetched content
        self.made_executable: set[str] = set()
        self.known: dict[str, str] = {}  # "$x" to the text it was first given
        self.helpers: dict[str, _Helper] = {}
        self._bases: set[str] = set()

    # ── Collecting ──────────────────────────────────────────────────────

    def add_script(self, content: str) -> None:
        """Read the lines of a shell script."""
        text = re.sub(r"\\\r?\n", lambda m: " " * (len(m.group()) - 1) + "\r", content)
        function, number = "", 1
        for line in text.split("\n"):
            shown = line[:MAX_LINE].replace("\r", " ")
            header = _FUNCTION.match(shown)
            if header:
                function = header.group(1) or header.group(2)
                self.helpers.setdefault(function, _Helper())
                self._add(number, shown[header.end() :], function)
            else:
                self._add(number, shown, function)
            closing = shown.strip()
            if closing == "}" or (header and closing.endswith("}")):
                function = ""
            number += 1 + line.count("\r")

    def _add(self, number: int, text: str, function: str = "") -> None:
        if not text.strip():
            return
        self.lines.append(_Line(number, split_commands(text), function))
        for match in _CAPTURED.finditer(text):
            inner = match.group(1) or match.group(2)
            self.lines.append(_Line(number, split_commands(inner), function, True))

    def add_words(self, position: int, words: list[str]) -> None:
        """Add a program that Python or JavaScript starts."""
        if len(words) == 1:
            self._add(position, words[0])
        elif words:
            self.lines.append(_Line(position, [Command(words)]))

    def add_file(self, word: str) -> None:
        name = plain_word(word)
        if name.lower() not in _IGNORED and not name.startswith("&"):
            self.files.add(name)
            self._bases.add(name.rsplit("/", 1)[-1])

    # ── Shell: where fetched content goes ───────────────────────────────

    def forms(self, word: str, function: str = "") -> set[str]:
        """The word, and the same with a known variable filled in."""
        name = plain_word(word)
        forms = {name}
        for _ in range(2):
            variable = _VARIABLE.search(name)
            if variable is None:
                break
            key = f"${variable.group(1) or variable.group(2)}"
            known = self.known.get(f"{function}{key}", self.known.get(key))
            if known is None:
                break
            name = plain_word(name[: variable.start()] + known + name[variable.end() :])
            forms.add(name)
        return forms

    def is_fetched_file(self, word: str, function: str = "") -> bool:
        for form in self.forms(word, function):
            if form in self.files:
                return True
            base = form.rsplit("/", 1)[-1]
            if base in self._bases and not base.startswith("$"):
                if base == form or base in self.files:
                    return True
        return False

    def _is_source(self, command: Command) -> bool:
        """True if the command writes fetched content to its output."""
        index = program_index(command.words)
        if index == len(command.words):
            return False
        name, arguments = program_name(command.words[index]), command.words[index + 1 :]
        if name in _DOWNLOADERS:  # "curl --version" fetches nothing
            return any(not a.startswith(("-", ">", "2>")) for a in arguments)
        if name == "base64":
            return any(a in ("-d", "-D", "--decode", "-di") for a in arguments)
        if name == "xxd":
            return any(a.startswith("-r") for a in arguments)
        return name in self.helpers and self.helpers[name].produces

    def _written(self, command: Command) -> list[str]:
        """Files that a downloader is told to write."""
        index = program_index(command.words)
        name = program_name(command.words[index]) if index < len(command.words) else ""
        if name not in _DOWNLOADERS:
            return []
        wget = name.startswith("wget")
        words = [w.strip("\"'") for w in command.words[index + 1 :]]
        found: list[str] = []
        urls = [w for w in words if "://" in w]
        by_url = wget
        for word, following in zip(words, [*words[1:], ""]):
            if wget and re.match(r"^-[a-zA-Z]{0,8}O$", word):
                found.append(following)
            elif wget and re.match(r"^-[a-zA-Z]{0,8}O.", word):
                found.append(word.split("O", 1)[1])
            elif word.startswith(("--output=", "--output-document=")):
                found.append(word.split("=", 1)[1])
            elif word in ("--output", "--output-document"):
                found.append(following)
            elif not wget and _CURL_OUTPUT.match(word):
                found.append(following)
            elif not wget and _CURL_OUTPUT_JOINED.match(word):
                found.append(word.split("o", 1)[1])
            elif word == "--remote-name" or (not wget and _CURL_NAMED_BY_URL.match(word)):
                by_url = True
        if by_url and not found:
            found = [re.split(r"[?#]", u)[0].rstrip("/").rsplit("/", 1)[-1] for u in urls]
        return found

    @staticmethod
    def redirected(command: Command) -> list[str]:
        found = []
        for word, following in zip(command.words, [*command.words[1:], ""]):
            redirect = _REDIRECT.match(word)
            if redirect:
                found.append(redirect.group(1) or following)
        index = program_index(command.words)
        if index < len(command.words) and program_name(command.words[index]) == "tee":
            found += [w for w in command.words[index + 1 :] if not w.startswith(("-", ">"))][:4]
        return found

    def _record(self, word: str, function: str) -> None:
        """Note a file with fetched content; ``$2`` in a function is an argument."""
        if plain_word(word).lower() in _IGNORED:
            return
        for form in self.forms(word, function):
            number = re.fullmatch(r"\$(\d)", form)
            if number and function:
                self.helpers[function].writes.add(int(number.group(1)))
            else:
                self.add_file(form)

    def _assignments(self, line: _Line) -> Iterator[tuple[str, str]]:
        for command in line.commands:
            for word in command.words[:6]:
                given = _ASSIGNED.match(word)
                if given:
                    yield given.group(1), given.group(2)
                elif word not in _KEYWORDS and not word.startswith("-"):
                    break

    def _collect_shell(self) -> None:
        for line in self.lines:
            for name, value in self._assignments(line):
                plain = plain_word(value)
                if "$(" not in plain and "`" not in plain and plain != f"${name}":
                    argument = line.function and re.fullmatch(r"\$\d", plain)
                    self.known.setdefault(f"{line.function if argument else ''}${name}", plain)
        for _ in range(2):  # the second time, helpers are known
            for line in self.lines:
                self._collect_line(line)

    def _collect_line(self, line: _Line) -> None:
        fetched = False
        for index, command in enumerate(line.commands):
            if not command.piped_into:
                fetched = False
            for word in self._written(command):
                self._record(word, line.function)
            fetched = fetched or self._is_source(command)
            redirected = self.redirected(command) if fetched else []
            for word in redirected:
                self._record(word, line.function)
            last = index + 1 == len(line.commands) or not line.commands[index + 1].piped_into
            printed = last and not redirected and not self._written(command)
            if fetched and printed and line.function and not line.captured:
                self.helpers[line.function].produces = True
            self._collect_command(command, line.function)
        for name, value in self._assignments(line):
            if self._captures(value) or plain_word(value) in self.values:
                self.values.add(f"${name}")

    def _collect_command(self, command: Command, function: str) -> None:
        index = program_index(command.words)
        if index == len(command.words):
            return
        name, arguments = program_name(command.words[index]), command.words[index + 1 :]
        if name in ("mv", "cp") and len(arguments) >= 2:
            if any(self.is_fetched_file(a, function) for a in arguments[:-1]):
                self._record(arguments[-1], function)
        elif name == "chmod" and arguments and re.search(r"x|[1357]", arguments[0]):
            for word in arguments[1:]:
                self.made_executable |= self.forms(word, function)
        elif name in self.helpers:
            for number in self.helpers[name].writes:
                if number <= len(arguments):
                    self._record(arguments[number - 1], function)

    def _captures(self, value: str) -> bool:
        """True if ``$(...)`` in the value gives fetched content."""
        for match in _CAPTURED.finditer(value[:MAX_LINE]):
            commands = split_commands(match.group(1) or match.group(2))
            if any(self._is_source(c) for c in commands):
                return True
        return False

    # ── Shell: what is run ──────────────────────────────────────────────

    def _is_fetched_code(self, code: str, function: str, depth: int) -> bool:
        """True if this text, run as a script, runs fetched content."""
        text = code.strip().strip("\"'").strip()
        plain = plain_word(text)
        read = _READS_FILE.search(text[:MAX_LINE])
        if read and self.is_fetched_file(read.group(1), function):
            return True
        if text.startswith(("$(", "`", "<(")) and self._captures(text.replace("<(", "$(", 1)):
            return True
        first = plain.split(";")[0].split(" ")[0]
        if first in self.values or self.forms(first, function) & self.values:
            return True
        if _READS_VALUE.match(text) and any(v in self.values for v in self._variables(plain)):
            return True
        return depth < _MAX_NESTING and self._runs(split_commands(text), function, depth + 1)

    @staticmethod
    def _variables(text: str) -> list[str]:
        return [
            f"${m.group(1) or m.group(2) or m.group(3)}"
            for m in _VARIABLE.finditer(text[:MAX_LINE])
        ]

    def _argument_run(self, word: str, function: str) -> None:
        """Note that a function runs one of its arguments."""
        if not function or function not in self.helpers:
            return
        for form in self.forms(word, function):
            for variable in self._variables(form):
                if variable in ("$@", "$*"):
                    self.helpers[function].runs.add(0)
                elif re.fullmatch(r"\$\d", variable):
                    self.helpers[function].runs.add(int(variable[1:]))

    def _runs(self, commands: list[Command], function: str = "", depth: int = 0) -> bool:
        before: list[Command] = []
        for command in commands:
            before = before if command.piped_into else []
            if self._command_runs(command, before, function, depth):
                return True
            before = [*before[-4:], command]
        return False

    def _command_runs(
        self, command: Command, before: list[Command], function: str, depth: int
    ) -> bool:
        words = command.words
        index = program_index(words)
        if index == len(words):
            return False
        program, arguments = words[index].lstrip("({!") or words[index], words[index + 1 :]
        arguments = [a.rstrip(")") if "(" not in a else a for a in arguments]
        name = program_name(program)
        if name in (".", "source"):
            if not arguments:
                return False
            self._argument_run(arguments[0], function)
            code = " ".join(arguments)
            return self.is_fetched_file(arguments[0], function) or (
                code.startswith("<(") and self._is_fetched_code(code, function, depth)
            )
        if name == "eval":
            code = " ".join(arguments)
            self._argument_run(code, function)
            return self._is_fetched_code(code, function, depth)
        if INTERPRETER.match(name):
            kind, operand = operand_of(name, arguments)
            if kind in ("file", "code"):
                self._argument_run(operand, function)
            if kind == "file":
                return self.is_fetched_file(operand, function)
            if kind == "code":
                shell = bool(_SHELL.match(name)) or operand.startswith(("$", '"$', "<("))
                return shell and self._is_fetched_code(operand, function, depth)
            return kind == "stdin" and self._gives_fetched(before, function)
        if name in self.helpers and name != function:
            runs = self.helpers[name].runs
            return any(
                self.is_fetched_file(word, function) or self._is_fetched_value(word)
                for number, word in enumerate(arguments, start=1)
                if number in runs or 0 in runs
            )
        plain = plain_word(program)
        if plain in self.values:
            return True
        self._argument_run(program, function)
        if "/" in plain_word(program) or program.strip("\"'").startswith(("./", "$")):
            return self.is_fetched_file(program, function)
        return self.is_fetched_file(program, function) and any(
            name == made.rsplit("/", 1)[-1] for made in self.made_executable
        )

    def _is_fetched_value(self, word: str) -> bool:
        return plain_word(word) in self.values or self._captures(word)

    def _gives_fetched(self, before: list[Command], function: str) -> bool:
        """True if the commands in front of a pipe print fetched content."""
        for command in before:
            index = program_index(command.words)
            if index == len(command.words):
                continue
            name, arguments = program_name(command.words[index]), command.words[index + 1 :]
            if name == "cat" and any(self.is_fetched_file(a, function) for a in arguments):
                return True
            if name in ("echo", "printf") and any(
                v in self.values for a in arguments for v in self._variables(a)
            ):
                return True
            if name in self.helpers and self.helpers[name].produces:
                return True
        return False

    def find_shell(self) -> int | None:
        """The first line that runs fetched content."""
        self._collect_shell()
        for _ in range(2):  # the first time also learns what the helpers run
            for line in self.lines:
                if self._runs(line.commands, line.function):
                    return line.number
        return None


def shell_runs_file(content: str) -> int | None:
    """Number of the line that runs downloaded or decoded content."""
    if not re.search(r"\b(?:curl|wget|aria2c|base64|xxd)\b", content):
        return None
    commands = Commands()
    commands.add_script(content)
    return commands.find_shell()
