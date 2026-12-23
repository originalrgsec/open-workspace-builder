"""Find a file that a PowerShell script downloads or decodes and then runs."""

from __future__ import annotations

import re

from open_workspace_builder.security.script_files import (
    INTERPRETER,
    MAX_LINE,
    Command,
    Commands,
    operand_of,
    plain_word,
    program_name,
    split_commands,
)
from open_workspace_builder.security.script_flow import Taint

_PS_DOWNLOADERS = frozenset(
    {"iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "curl", "wget"}
    | {"curl.exe", "wget.exe"}
)
_PS_OUTPUT = re.compile(r"^-(?:o|out|outf\w*|destination|dest|-output)(?::(.+))?$")
_PS_WRITERS = frozenset({"out-file", "set-content", "add-content", "sc", "tee-object"})
_PS_READERS = frozenset({"get-content", "gc", "cat", "type"})
_PS_STARTERS = frozenset({"start-process", "saps", "start", "invoke-item", "ii", "import-module"})
_PS_DOWNLOAD_FILE = re.compile(r"\.downloadfile\w{0,12}\(([^\n]{0,400}?)\)(?=\s*(?:;|$|\}|\)|\|))")
_PS_JOIN = re.compile(
    r"\(?\bjoin-path\s{1,4}(?:-path\s{1,4})?([^\s()]{1,200})\s{1,4}(?:-childpath\s{1,4})?"
    r"([^\s()]{1,200})\s{0,4}\)?"
)
_PS_WRITE_ALL = re.compile(
    r"\[(?:system\.)?io\.file\]::writeall\w{4,5}\(([^,\n]{1,300}),([^\n]{1,400})"
)
_PS_READ_ALL = re.compile(r"\[(?:system\.)?io\.file\]::readall\w{4,5}\(([^()\n]{1,300})\)")
_PS_RUNS_TEXT = re.compile(r"(?<![\w-])(?:iex|invoke-expression)(?![\w-])|\[scriptblock\]::create")


def powershell_runs_file(text: str, taints: list[Taint]) -> int | None:
    """Position of the command that runs a downloaded or decoded file."""
    state = Commands()
    position = 0
    lines: list[tuple[int, str, list[Command]]] = []
    for line in text.split("\n"):
        shown = _PS_JOIN.sub(
            lambda m: f"{m.group(1)}/{m.group(2)}".replace('"', "").replace("'", ""),
            line[:MAX_LINE],
        )
        if shown.strip():
            lines.append((position, shown, split_commands(shown, True)))
        position += len(line) + 1
    for position, line, commands in lines:
        given = re.match(
            r"\s*\$([a-z_]\w{0,60})\s{0,4}=\s{0,4}([^\s;(]{1,300}|\"[^\"\n]{1,300}\")\s*;?\s*$",
            line,
        )
        if given:
            state.known.setdefault(f"${given.group(1)}", plain_word(given.group(2)))
    for position, line, commands in lines:
        _collect_powershell(state, position, line, commands, taints)
    if not state.files:
        return None
    for position, line, commands in lines:
        if any(_powershell_runs(state, c) for c in commands):
            return position
        if _PS_RUNS_TEXT.search(line):
            read = [m.group(1) for m in _PS_READ_ALL.finditer(line)]
            for command in commands:
                if command.words and command.words[0] in _PS_READERS:
                    read += [w for w in command.words[1:] if not w.startswith("-")]
            if any(state.is_fetched_file(w) for w in read):
                return position
    return None


def _collect_powershell(
    state: Commands, position: int, line: str, commands: list[Command], taints: list[Taint]
) -> None:
    for match in _PS_DOWNLOAD_FILE.finditer(line):
        state.add_file(match.group(1).rsplit(",", 1)[-1])
    for match in _PS_WRITE_ALL.finditer(line):
        start, end = position + match.start(2), position + match.end(2)
        if any(t.holds(start, end) for t in taints):
            state.add_file(match.group(1))
    fetched = False
    for command in commands:
        words = command.words[2:] if command.words[1:2] == ["="] else command.words
        if not words:
            continue
        fetched = fetched or words[0] in _PS_DOWNLOADERS
        fetched = fetched or any(
            t.holds(position, position + min(len(line), 400)) for t in taints if len(commands) > 1
        )
        for word, following in zip(words[1:], [*words[2:], ""]):
            output = _PS_OUTPUT.match(word)
            if output and words[0] in _PS_DOWNLOADERS:
                state.add_file(output.group(1) or following)
        if fetched and command.piped_into and words[0] in _PS_WRITERS:
            plain = [w for w in words[1:] if not w.startswith("-")]
            if plain:
                state.add_file(plain[0])
        if fetched:
            for word in Commands.redirected(Command(words)):
                state.add_file(word)


def _powershell_runs(state: Commands, command: Command) -> bool:
    words = command.words[2:] if command.words[1:2] == ["="] else command.words
    if not words:
        return False
    if words[0] in ("&", "."):
        words = words[1:]
        if words and state.is_fetched_file(words[0]):
            return True
    if not words:
        return False
    name = program_name(words[0])
    if name in _PS_STARTERS:
        plain = [w for w in words[1:] if not w.startswith("-")]
        if plain and state.is_fetched_file(plain[0]):
            return True
        words = [w.strip("\"'") for w in " ".join(words[1:]).replace(",", " ").split()]
        words = [w for w in words if w not in ("-argumentlist", "-args", "-filepath")]
        name = program_name(words[0]) if words else ""
    if name in ("cmd", "cmd.exe", "wscript", "cscript"):
        plain = [w for w in words[1:] if not w.startswith(("-", "/"))]
        return bool(plain) and state.is_fetched_file(plain[0])
    if INTERPRETER.match(name):
        kind, operand = operand_of(name, words[1:])
        if kind == "code":
            return state.is_fetched_file(operand.split()[0] if operand.split() else "")
        return kind == "file" and state.is_fetched_file(operand)
    path = words[0].startswith((".\\", "./")) or "/" in plain_word(words[0])
    return path and state.is_fetched_file(words[0])
