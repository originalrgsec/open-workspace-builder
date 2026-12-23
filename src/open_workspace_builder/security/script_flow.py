"""Follow values through a script: into functions, out of them, and into a program.

``script_checks`` finds a decoded value that is executed directly or by name.
This module adds the longer ways round: a helper function that decodes or
executes, a value written to a program's input, a PowerShell pipeline, and a
downloaded value that is executed on another line.

It reads text, not a syntax tree, because scripts come in many languages and may
be hostile. Every step is counted, so the cost has a ceiling. Reaching it raises
``TooMuchWork``, which the caller must report.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field

MAX_STEPS = 3_000_000

SHELL_NAME = r"(?:ba|z|da|k|fi|a|c|tc)?sh"
_NAME = re.compile(r"[A-Za-z_]\w*")
_BRACKET = re.compile(r"[()\[\]{},]")
_OPENING = {")": "(", "]": "[", "}": "{"}
_SKIPPED_TEXT = re.compile(r'"""[\s\S]*?"""|' + r"'''[\s\S]*?'''")
_DEF = re.compile(
    r"^([ \t]{0,200})(?:async[ \t]{1,4})?def[ \t]{1,4}(?:self\.)?(\w{1,60})[ \t]{0,4}(\()?",
    re.MULTILINE,
)
_FUNCTION = re.compile(
    r"\b(?:function|sub)\b\s{0,4}\*?\s{0,4}(?:\w{1,20}:)?([\w-]{0,60})\s{0,4}([({])"
)
_ARROW = re.compile(
    r"\b([A-Za-z_]\w{0,60})\s{0,4}[=:]\s{0,4}(?:async\s{0,4})?(?:(\()|([A-Za-z_]\w{0,60})\s{0,4}=>)"
)
_LAMBDA = re.compile(r"\b([A-Za-z_]\w{0,60})\s{0,4}=\s{0,4}lambda\b([^:\n]{0,200}):")
_METHOD = re.compile(
    r"(?:^|[{};])[ \t]{0,80}(?:(?:public|private|protected|static|async)[ \t]{1,4}){0,3}(\w{1,60})[ \t]{0,4}\(",
    re.MULTILINE,
)
_NOT_A_METHOD = frozenset({"if", "for", "while", "switch", "catch", "with", "function", "return"})
_BODY = re.compile(r"[^{};\n]{0,100}\{")
_ARROW_BODY = re.compile(r"\s{0,4}(?::[^=\n]{0,60})?=>\s{0,20}(\{)?")
_NAMED_BEFORE = re.compile(r"([A-Za-z_]\w{0,60})\s{0,4}[=:]\s{0,4}(?:async\s{0,4})?$")
_PS_PARAM = re.compile(r"\{\s{0,200}(?:\[cmdletbinding\(\)\]\s{0,200})?param\s{0,4}\(")
_ASSIGNMENT = re.compile(
    r"(?:^|[\s;({,$])([A-Za-z_]\w{0,60})\s{0,4}(?::\s?\w{1,30}\s?)?=(?![=>])([^;\n]+)",
    re.MULTILINE,
)
_LOOP = re.compile(
    r"\b(?:for|foreach)\s{0,4}\(?\s{0,4}(?:const\s|let\s|var\s)?\s{0,4}\$?([A-Za-z_]\w{0,60})"
    r"\s{1,4}(?:in|of)\s([^;\n]+)"
)
_WITH = re.compile(r"\)\s{1,4}as\s{1,4}([A-Za-z_]\w{0,60})")
_DECLARED = re.compile(r"\b(?:const|let|var)\s{1,4}$")
_RETURN = re.compile(r"\breturn\b([^;\n]+)")
_PS_OUTPUT = re.compile(r"(?:^|[{;])[ \t]{0,80}((?:\[|\$|\()[^;\n]+)", re.MULTILINE)
_CALL = re.compile(r"(?<![\w$])([A-Za-z_]\w{0,60})\s{0,4}\(")
_PS_CALL = re.compile(r"(?<![\w$.-])([a-z_][\w-]{0,60})[ \t]{1,4}(?=([^\n;|]{1,400}))")
_PS_MORE = re.compile(r"[^\n;|]")
_LEADING = re.compile(
    r"\s{0,4}(?:(?:await|String|str|bytes)\b[\s(]{0,4})?(?:-join\s{1,4})?(?:\[[\w.]{1,40}(?:\[\])?\]\s{0,4})?"
    r"(?:[\"'(]{0,3}\$\{?)?([A-Za-z_]\w{0,60})"
)
_CONVERTED = re.compile(
    r"(?:\b(?:getstring|GetString|decompress|gzinflate|gzuncompress|(?:un)?escape|bytearray|bytes|"
    r"(?:inflate|gunzip|inflateRaw|brotliDecompress)Sync|decodeURIComponent|str_rot13|String|str)|"
    r"\bcodecs\.decode|\bmarshal\.loads|\bTextDecoder\([^()\n]{0,20}\)\.decode)"
    r"\s{0,4}\(\s{0,4}\$?([A-Za-z_]\w{0,60})"
)
# "len(x)" and "x == y" say something about x and do not pass it on.
_MEASURED = re.compile(
    r"\b(?:len|hash|md5|sha\d{1,3}|isinstance|bool|int|float|type|size|count|exists|print|log)"
    r"\s{0,2}\(\s{0,2}$"
)
_COMPARED = re.compile(
    r"\s{0,2}(?:[=!]==?|[<>]|is\b|in\b|\.(?:length|size|count|startswith|endswith|includes)\b)"
)
_AS_DATA = re.compile(r"\b(?:input|env)\s*[=:][^,]*$")
_MAX_DATA_CHARS = 200
_MAX_SHOWN = 2_000  # characters of one call that are searched for an interpreter

DECODED = re.compile(
    r"\batob\(|\bBuffer\.from\((?:(?!Buffer\.from\()[^;\n])*['\"](?:base64|hex)|b64decode\(|"
    r"\bbytes\.fromhex\(|unhexlify\(|FromBase64String\(|Base64\.decode64\(|\bbase64_decode\("
)
DOWNLOADED = re.compile(
    r"\brequests\.(?:get|post)\(|\bhttpx\.(?:get|post)\(|\burlopen\(|(?<![\w.])fetch\(|"
    r"\.DownloadString\(|\b(?:requests\.[Ss]ession|httpx\.Client)\(\)\.(?:get|post)\("
)
_SESSION = re.compile(
    r"\b([A-Za-z_]\w{0,60})\s{0,4}=\s{0,4}(?:requests\.[Ss]ession|httpx\.Client)\(|"
    r"\b(?:requests\.[Ss]ession|httpx\.Client)\([^()\n]{0,200}\)\s{1,4}as\s{1,4}([A-Za-z_]\w{0,60})"
)
_SESSION_CALL = re.compile(r"(?<![\w.])([A-Za-z_]\w{0,60})\.(?:get|post)\(")
_IMPORTS_GET = re.compile(r"\bfrom\s{1,4}(?:requests|httpx)\s{1,4}import\b([^\n;]+)")
_GET_AS = re.compile(r"\b(?:get|post)\b(?:\s{1,4}as\s{1,4}([A-Za-z_]\w{0,60}))?")
_PLAIN_CALL = re.compile(r"(?<![\w.])([A-Za-z_]\w{0,60})\(")
# PowerShell text is searched in lower case.
DOWNLOADED_POWERSHELL = re.compile(
    r"\.download(?:string|data)\w{0,20}\(|"
    r"(?<![\w-])(?:iwr|irm|invoke-webrequest|invoke-restmethod)(?![\w-])"
)

# A word that evaluates code, or one that starts a program.
_BEFORE = r"(?:(?<![\w.])|(?<=\)\.)|(?<=rocess\.)|(?<=\bcp\.)|(?<=\bos\.)|(?<=\bvm\.)|(?<=\s\.))"
_SINK = re.compile(
    _BEFORE + r"(eval|exec|system|iex|invoke-expression|Invoke-Expression|execSync|execFile|"
    r"execFileSync|spawn|spawnSync|Function|popen|Popen|run|call|check_call|check_output|"
    r"runInThisContext|runInNewContext)(?:\s{0,4}(\()|(?<=iex)[ \t]|(?<=-expression)[ \t])"
)
_PS_SINK = re.compile(r"\[scriptblock\]::(create)(\()")
_PS_PIPE = re.compile(r"\|\s{0,20}[&.]?\s{0,4}(?:iex|invoke-expression)\b")
_FEED = re.compile(r"\.(?:communicate|stdin\.(?:write|end))\s{0,4}(\()")
_STARTS = re.compile(r"\b(?:Popen|popen|spawn)\s{0,4}$")
_EVALUATES = frozenset(
    {
        "eval",
        "iex",
        "invoke-expression",
        "Function",
        "runInThisContext",
        "runInNewContext",
        "create",
    }
)
_INTERPRETER = re.compile(
    rf"(?<![\w.-]){SHELL_NAME}\b(?!\.)|\b(?:python|node|ruby|perl|php|pwsh|powershell)|"
    r"\bsys\.executable\b|\bprocess\.execPath\b"
)
# An interpreter that is given a script reads its input as data.
_RUNS_A_FILE = re.compile(
    r",\s{0,4}[rf]?[\"'][^-\"'][^\"'\n]{0,200}[\"']|\s[\w./-]{1,100}\.\w{1,4}\b"
)
_CODE_OPTION = re.compile(r"[\"'\s]-(?:c|e)[\"'\s]")
_OWN_CODE_OPTION = re.compile(r"([\"'])-(?:c|e)\1\s{0,20},")
# One string with no value filled in. The names in it are words, not variables.
_PLAIN_STRING = re.compile(r"""\s{0,20}(["'])(?:(?!\1)[^\\\n$#]|\\.)*\1\s{0,20};?\s{0,20}""")
# Code that may run its own arguments, such as "eval" or a shell's "$1".
_RUNS_ARGUMENTS = re.compile(
    r"(?<![.\w])(?:eval|exec|Function|system)\b|\$[\d@*]|\|\s{0,4}(?:ba|z)?sh\b"
)
_RENAMED = re.compile(r"\bimport\s[^\n;]{0,200}?\bsubprocess\s{1,4}as\s{1,4}([A-Za-z_]\w{0,60})")
_IMPORTS_RUN = re.compile(r"\bfrom\s{1,4}subprocess\s{1,4}import\b")


class TooMuchWork(Exception):
    """The script needs more steps than one file is given."""


class Budget:
    """Counts the steps spent on one script, and notes if part of it was not read.

    ``spend`` stops the work at once. ``dropped`` lets it go on, so that a finding in
    the part that was read still counts, but the caller must report it.
    """

    def __init__(self) -> None:
        self._steps = 0
        self.dropped = False

    def spend(self, steps: int = 1) -> None:
        self._steps += steps
        if self._steps > MAX_STEPS:
            raise TooMuchWork

    def cut(self, text: str, limit: int) -> str:
        """The text up to the limit; a longer one is noted."""
        if len(text) > limit:
            self.dropped = True
        return text[:limit]


def decoded_at(text: str) -> list[int]:
    """Where the script decodes something."""
    return [m.start() for m in DECODED.finditer(text)]


def downloaded_at(text: str, powershell: bool = False) -> list[int]:
    """Where the script downloads something, also through an imported or renamed ``get``."""
    pattern = DOWNLOADED_POWERSHELL if powershell else DOWNLOADED
    found = {m.start() for m in pattern.finditer(text)}
    if not powershell and ("requests" in text or "httpx" in text):
        sessions = {m.group(1) or m.group(2) for m in _SESSION.finditer(text)}
        if sessions:
            found |= {m.start() for m in _SESSION_CALL.finditer(text) if m.group(1) in sessions}
        names = {
            m.group(1) or m.group()
            for line in _IMPORTS_GET.finditer(text)
            for m in _GET_AS.finditer(line.group(1))
        }
        if names:
            found |= {m.start() for m in _PLAIN_CALL.finditer(text) if m.group(1) in names}
    return sorted(found)


@dataclass
class Function:
    """One function in the script, and what it does with its parameters."""

    name: str
    params: list[str]
    start: int
    end: int
    expression: int | None = None  # where the body starts, if it is only a value
    parent: int | None = None
    depth: int = 0
    names: set[str] = field(default_factory=set)
    executes: set[int] = field(default_factory=set)
    passes: set[int] = field(default_factory=set)


@dataclass(frozen=True)
class Sink:
    """A place where a value given in ``start:end`` is executed."""

    at: int
    start: int
    end: int
    word: str
    interpreter: bool = False
    feeds: bool = False  # the value is a program's input


@dataclass(frozen=True)
class Call:
    name: str
    start: int
    end: int
    opened: int | None  # None: PowerShell, where arguments have no brackets
    targets: tuple[int, ...]  # the functions this name can mean here


Key = tuple[int | None, str]


def _params(text: str) -> list[str]:
    """Parameter names from the text between the brackets."""
    names: list[str] = []
    depth, piece = 0, ""
    for char in text + ",":
        depth += (char in "([{") - (char in ")]}")
        if char == "," and depth <= 0:
            piece = re.sub(r"\[[^\]]{0,100}\]", " ", piece.split("=", 1)[0])
            found = re.search(r"\$(\w{1,60})", piece) or _NAME.search(piece)
            if found:
                names.append(found.group(found.lastindex or 0))
            piece = ""
        else:
            piece += char
    return names[1:] if names[:1] in (["self"], ["cls"]) else names


class Script:
    """The functions, names and calls of one script."""

    def __init__(self, joined: str, *, powershell: bool = False, javascript: bool = False) -> None:
        self.text = joined
        self.powershell = powershell
        self._javascript = javascript
        self.budget = Budget()
        self.spend = self.budget.spend
        self.closes: dict[int, int] = {}
        self.opens: dict[int, int] = {}
        self.commas: dict[int, list[int]] = {}
        self._read_brackets()
        self._line_ends = [m.start() for m in re.finditer("\n", joined)]
        self.functions: list[Function] = []
        self._starts: list[int] = []
        self._place(self._find_functions())
        self._names = [(m.start(), m.group()) for m in _NAME.finditer(joined)]
        self.assignments = self._find_assignments()
        self._scope_names()
        self.by_name: dict[str, list[int]] = {}
        self._by_parent: dict[str, dict[int | None, tuple[int, ...]]] = {}
        for index, function in enumerate(self.functions):
            if function.name:
                self.by_name.setdefault(function.name, []).append(index)
        self.calls = self._find_calls()
        self._call_starts = [c.start for c in self.calls]
        self._data: dict[int, int] = {}
        self._runs_arguments: bool | None = None  # not looked at yet
        self.sinks = self._find_sinks()

    # ── Reading the text ────────────────────────────────────────────────

    def _read_brackets(self) -> None:
        stack: list[tuple[str, int]] = []
        counts = {"(": 0, "[": 0, "{": 0}
        for match in _BRACKET.finditer(self.text):
            char, position = match.group(), match.start()
            if char == ",":
                if stack:
                    self.commas.setdefault(stack[-1][1], []).append(position)
            elif char in counts:
                stack.append((char, position))
                counts[char] += 1
            elif counts[_OPENING[char]]:
                closed = ""
                opened = position
                while closed != _OPENING[char]:
                    closed, opened = stack.pop()
                    counts[closed] -= 1
                self.closes[opened] = position
                self.opens[position] = opened

    def line_start(self, position: int) -> int:
        index = bisect_left(self._line_ends, position)
        return self._line_ends[index - 1] + 1 if index else 0

    def line_end(self, position: int) -> int:
        index = bisect_left(self._line_ends, position)
        return self._line_ends[index] if index < len(self._line_ends) else len(self.text)

    def _after_brackets(self, opened: int) -> int:
        """Where a bracket ends; an unclosed one ends with its line."""
        return self.closes.get(opened, self.line_end(opened))

    def _parameters_in(self, start: int, end: int) -> list[str]:
        text = self.budget.cut(self.text[start:end], 4_000)
        self.spend(1 + len(text) // 10)
        return _params(text)

    def _find_functions(self) -> list[Function]:
        text = self.text
        found: list[Function] = []
        if "def " in text:
            found += self._indented_functions()
        for match in _FUNCTION.finditer(text):
            self.spend()
            brace: int = match.start(2)
            params: list[str] = []
            if match.group(2) == "(":
                closed = self.closes.get(match.start(2))
                body = _BODY.match(text, closed + 1) if closed is not None else None
                if closed is None or body is None:
                    continue
                params, brace = self._parameters_in(match.end(), closed), body.end() - 1
            else:
                param = _PS_PARAM.match(text, brace)
                if param:
                    end = self._after_brackets(param.end() - 1)
                    params = self._parameters_in(param.end(), end)
            name = match.group(1)
            if not name:
                before = _NAMED_BEFORE.search(text, max(0, match.start() - 80), match.start())
                name = before.group(1) if before else ""
            found.append(Function(name, params, match.start(), self._after_brackets(brace)))
        for match in _ARROW.finditer(text):
            self.spend()
            if match.group(2):
                closed = self.closes.get(match.start(2))
                arrow = _ARROW_BODY.match(text, closed + 1) if closed is not None else None
                if closed is None or arrow is None:
                    continue
                params = self._parameters_in(match.end(), closed)
            else:
                arrow = _ARROW_BODY.match(text, match.end() - 2)
                params = [match.group(3)]
                if arrow is None:
                    continue
            if arrow.group(1):
                end, expression = self._after_brackets(arrow.end() - 1), None
            else:
                end, expression = self._value_end(arrow.end()), arrow.end()
            found.append(Function(match.group(1), params, match.start(), end, expression))
        for match in _LAMBDA.finditer(text):
            self.spend()
            end = self._value_end(match.end())
            found.append(
                Function(match.group(1), _params(match.group(2)), match.start(), end, match.end())
            )
        if self._javascript:
            for match in _METHOD.finditer(text):
                self.spend()
                closed = self.closes.get(match.end() - 1)
                if closed is None or match.group(1) in _NOT_A_METHOD:
                    continue
                body = _BODY.match(text, closed + 1)
                if body:
                    params = self._parameters_in(match.end(), closed)
                    end = self._after_brackets(body.end() - 1)
                    found.append(Function(match.group(1), params, match.start(), end))
        return found

    def _value_end(self, start: int) -> int:
        end = self.line_end(start)
        semicolon = self.text.find(";", start, end)
        return semicolon if semicolon >= 0 else end

    def _indented_functions(self) -> list[Function]:
        """Python and Ruby: the body is what is indented further than ``def``."""

        def blank(match: re.Match[str]) -> str:
            return re.sub(r"[^\n]", "#", match.group())

        text = _SKIPPED_TEXT.sub(blank, self.text)
        found = {}
        for match in _DEF.finditer(text):
            params: list[str] = []
            if match.group(3):
                params = self._parameters_in(match.end(), self._after_brackets(match.start(3)))
            found[match.start()] = Function(match.group(2), params, match.start(), 0)
        functions: list[Function] = []
        open_functions: list[tuple[int, Function]] = []
        position = 0
        for line in text.split("\n"):
            stripped = line.lstrip()
            if stripped and stripped[0] not in "#)]}":
                indent = len(line) - len(stripped)
                while open_functions and indent <= open_functions[-1][0]:
                    open_functions.pop()[1].end = position
                if position in found:
                    open_functions.append((indent, found[position]))
                    functions.append(found[position])
            position += len(line) + 1
        for _, function in open_functions:
            function.end = len(text)
        return functions

    def _place(self, found: list[Function]) -> None:
        """Order the functions and note which one contains which."""
        found.sort(key=lambda f: (f.start, -f.end))
        stack: list[int] = []
        for function in found:
            while stack and self.functions[stack[-1]].end <= function.start:
                stack.pop()
            function.parent = stack[-1] if stack else None
            function.names.update(function.params)
            stack.append(len(self.functions))
            self.functions.append(function)
        self._starts = [f.start for f in self.functions]

    def enclosing(self, position: int) -> Iterator[int]:
        """The functions around a position, innermost first."""
        index: int | None = bisect_right(self._starts, position) - 1
        if index == -1:
            index = None
        while index is not None:
            self.spend()
            function = self.functions[index]
            if function.end > position:
                yield index
            index = function.parent

    def _find_assignments(self) -> list[tuple[int, str, int, int]]:
        """(position of the name, name, start of the value, end of the value)"""
        found = [
            (m.start(1), m.group(1), m.start(2), m.end(2))
            for pattern in (_ASSIGNMENT, _LOOP)
            for m in pattern.finditer(self.text)
        ]
        for match in _WITH.finditer(self.text):
            opened = self.opens.get(match.start())
            if opened is None:
                continue
            before = self.text[max(self.line_start(opened), opened - 200) : opened]
            word = max(before.rfind(" "), before.rfind(",")) + 1
            found.append(
                (match.start(1), match.group(1), opened - len(before) + word, match.start() + 1)
            )
        return sorted(found)

    def _scope_names(self) -> None:
        for position, name, _, _ in self.assignments:
            if self._javascript and not _DECLARED.search(
                self.text, max(0, position - 10), position
            ):
                continue
            for index in self.enclosing(position):
                self.functions[index].names.add(name)
                break

    def key(self, name: str, position: int) -> Key:
        """Which variable a name stands for at this place."""
        for index in self.enclosing(position):
            if name in self.functions[index].names:
                return index, name
        return None, name

    def _find_calls(self) -> list[Call]:
        calls: list[Call] = []
        if not self.by_name:
            return calls
        for match in _CALL.finditer(self.text):
            targets = self._targets(match.group(1), match.start())
            if targets:
                opened = match.end() - 1
                end = self._after_brackets(opened)
                calls.append(Call(match.group(1), match.end(), end, opened, targets))
        if self.powershell:
            for match in _PS_CALL.finditer(self.text):
                targets = self._targets(match.group(1), match.start())
                if targets:
                    start, end = match.span(2)
                    if end - start == 400 and _PS_MORE.match(self.text, end):
                        self.budget.dropped = True
                    calls.append(Call(match.group(1), start, end, None, targets))
        return sorted(calls, key=lambda c: c.start)

    def _targets(self, name: str, position: int) -> tuple[int, ...]:
        """The functions of this name in the closest scope around a call."""
        named = self.by_name.get(name, [])
        if len(named) == 1 and self.functions[named[0]].parent is None:
            return tuple(named)
        if not named:
            return ()
        by_parent = self._by_parent.get(name)
        if by_parent is None:
            groups: dict[int | None, list[int]] = {}
            for index in named:
                groups.setdefault(self.functions[index].parent, []).append(index)
            by_parent = self._by_parent[name] = {k: tuple(v) for k, v in groups.items()}
        for scope in self.enclosing(position):
            if scope in by_parent:
                return by_parent[scope]
        return by_parent.get(None, ())

    def _find_sinks(self) -> list[Sink]:
        sinks: list[Sink] = []
        text = self.text
        imports_run = bool(_IMPORTS_RUN.search(text))
        patterns = [_SINK, _PS_SINK] if self.powershell else [_SINK]
        renamed = _RENAMED.search(text)
        if renamed:  # import subprocess as sp
            started = r"\.(run|call|Popen|check_call|check_output)\s{0,4}(\()"
            patterns.append(re.compile(rf"\b(?<!\.){renamed.group(1)}{started}"))
        for match in (m for pattern in patterns for m in pattern.finditer(text)):
            self.spend()
            word, start = match.group(1), match.end()
            if not match.group(2) and not self.powershell:
                continue
            before = text[max(0, match.start() - 60) : match.start()]
            if word in ("run", "call") and not (
                before.endswith("rocess.") or imports_run or match.re not in (_SINK, _PS_SINK)
            ):
                continue  # An ordinary function that happens to have this name.
            if word == "exec" and before.endswith(").") and "child_process" not in before:
                continue  # A regular expression in JavaScript.
            if match.group(2):
                end = min(self.line_end(start), self._after_brackets(start - 1))
            else:
                end = self.line_end(start)
            interprets = self._interpreter_in(start, end) is not None
            sinks.append(Sink(match.start(), start, end, word, interprets))
        processes: dict[Key, bool] | None = None
        for match in _FEED.finditer(text):
            self.spend()
            if processes is None:
                processes = {
                    self.key(name, at): self._reads_code(start, end)
                    for at, name, start, end in self.assignments
                    if re.search(
                        r"\b(?:[Pp]open|spawn)\s{0,4}\(", text[start : min(end, start + 80)]
                    )
                }
            interpreter: bool | None = None
            if text[match.start() - 1] == ")":
                opened = self.opens.get(match.start() - 1)
                if opened is not None and _STARTS.search(text, max(0, opened - 20), opened):
                    interpreter = self._reads_code(opened, match.start())
            else:
                name = re.search(
                    r"([A-Za-z_]\w{0,60})$", text[max(0, match.start() - 61) : match.start()]
                )
                if name:
                    interpreter = processes.get(self.key(name.group(1), match.start()))
            if interpreter is not None:
                end = self._after_brackets(match.start(1))
                sinks.append(Sink(match.start(), match.end(), end, "input", interpreter, True))
        return sinks

    def _reads_code(self, start: int, end: int) -> bool:
        """True if the program started here runs what it is given as input."""
        program = self._interpreter_in(start, end)
        return program is not None and not _RUNS_A_FILE.search(program.string, program.end())

    def _interpreter_in(self, start: int, end: int) -> re.Match[str] | None:
        """The first word that names an interpreter in a call."""
        program = _INTERPRETER.search(self.text[start : min(end, start + _MAX_DATA_CHARS)])
        if program is None and end - start > _MAX_DATA_CHARS:
            shown = self.text[start : min(end, start + _MAX_SHOWN)]
            self.spend(1 + len(shown) // 10)
            program = _INTERPRETER.search(shown)
            if program is None and end - start > _MAX_SHOWN:
                self.budget.dropped = True
        return program

    # ── Asking what happens to a value ──────────────────────────────────

    def names_in(self, start: int, end: int) -> Iterator[tuple[int, str]]:
        first = bisect_left(self._names, (start, ""))
        for index in range(first, len(self._names)):
            position, name = self._names[index]
            if position >= end:
                return
            self.spend()
            yield position, name

    def calls_in(self, start: int, end: int) -> Iterator[Call]:
        first = bisect_left(self._call_starts, start)
        for index in range(first, len(self.calls)):
            call = self.calls[index]
            if call.start >= end:
                return
            self.spend(1 + len(call.targets))
            yield call

    def argument(self, call: Call, position: int) -> int | None:
        """Which argument of the call a position is in; None if that is not known."""
        if call.opened is None:
            return None
        return bisect_left(self.commas.get(call.opened, []), position)

    def parameter(self, function: Function, call: Call, position: int) -> int | None:
        """Which parameter the value at ``position`` becomes."""
        index = self.argument(call, position)
        if index is None or call.opened is None:
            return None
        commas = self.commas.get(call.opened, [])
        start = commas[index - 1] + 1 if index else call.start
        keyword = re.compile(r"\s{0,20}([A-Za-z_]\w{0,60})\s{0,4}=(?!=)").match(self.text, start)
        if keyword and keyword.group(1) in function.params and keyword.end() <= position:
            return function.params.index(keyword.group(1))
        return index

    def _reaches(self, call: Call, position: int, kind: str) -> bool:
        """True if the called function executes, or passes on, this argument."""
        self.spend(len(call.targets))
        for index in call.targets:
            function = self.functions[index]
            wanted = function.executes if kind == "executes" else function.passes
            if wanted and call.opened is None:
                return True
            if wanted and self.parameter(function, call, position) in wanted:
                return True
        return False

    def _is_data(self, start: int, position: int) -> bool:
        if position not in self._data:
            offset = max(0, position - _MAX_DATA_CHARS)
            given = _AS_DATA.search(self.text[offset:position])
            self._data[position] = offset + given.start() if given else -1
        return self._data[position] >= start

    def _first(self, start: int, position: int) -> bool:
        """True if nothing but quotes and wrappers comes before the value."""
        between = self.text[start:position] if position - start < 40 else "x"
        return (
            re.fullmatch(r"[\s\[(\"'$&{`]*(?:f[\"']\{|(?:str|String|bytes)\()?", between)
            is not None
        )

    def _is_argument_of_code(self, start: int, position: int) -> bool:
        """True for ``x`` in ``["-e", CODE, x]``, when nothing here runs its arguments."""
        shown = self.text[start : min(position, start + _MAX_SHOWN)]
        self.spend(1 + len(shown) // 10)
        option = _OWN_CODE_OPTION.search(shown)
        if option is None or len(shown) < position - start:
            return False
        depth, quote, skip = 0, "", False
        for char in shown[option.end() :]:
            if skip:
                skip = False
            elif char == "\\":
                skip = True
            elif quote:
                quote = "" if char == quote else quote
            elif char in "\"'`":
                quote = char
            elif char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
                if depth < 0:
                    return False
            elif char == "," and depth == 0:
                if self._runs_arguments is None:
                    self._runs_arguments = _RUNS_ARGUMENTS.search(self.text) is not None
                return not self._runs_arguments
        return False

    def executed(self, sink: Sink, position: int, downloaded: bool = False) -> bool:
        """True if the sink runs this value, and does not only hand it over."""
        if sink.feeds:
            return sink.interpreter
        evaluates = sink.word in _EVALUATES or (sink.word == "exec" and not self._javascript)
        if evaluates:
            return True
        if self._first(sink.start, position):
            return True
        if self._is_argument_of_code(sink.start, position):
            return False
        if self._is_data(sink.start, position):
            return sink.interpreter and self._reads_code(sink.start, sink.end)
        if downloaded or self.text[sink.start : sink.start + 20].lstrip().startswith("["):
            if not sink.interpreter:
                return False
            shown = self.text[sink.start : min(position, sink.start + _MAX_SHOWN)]
            self.spend(1 + len(shown) // 10)
            found = bool(_CODE_OPTION.search(shown))
            if not found and position - sink.start > _MAX_SHOWN:
                self.budget.dropped = True
            return found
        return True


class Taint:
    """Where values of one origin, decoded or downloaded, end up."""

    def __init__(self, script: Script, origins: list[int], *, downloaded: bool = False) -> None:
        self.script = script
        self.downloaded = downloaded
        self._origins = origins  # sorted
        self.keys: set[Key] = set()
        self._producers: set[int] = set()
        if self._origins:
            self._follow()

    def _follow(self) -> None:
        script = self.script
        returned = _returned(script)
        _learn_parameters(script, returned)
        while True:  # until nothing new is found
            before = len(self.keys), len(self._producers)
            for position, name, start, end in script.assignments:
                if self.holds(start, end):
                    self.keys.add(script.key(name, position))
            for index, start, end in returned:
                if self.holds(start, end):
                    self._producers.add(index)
            if before == (len(self.keys), len(self._producers)):
                break

    def _named(self, name: str, position: int) -> bool:
        return bool(self.keys) and self.script.key(name, position) in self.keys

    def _origin_in(self, start: int, end: int) -> int | None:
        first = bisect_left(self._origins, start)
        return (
            self._origins[first]
            if first < len(self._origins) and self._origins[first] < end
            else None
        )

    def holds(self, start: int, end: int) -> bool:
        """True if the expression in ``start:end`` has a value of this origin."""
        script = self.script
        script.spend()
        if self._origin_in(start, end) is not None:
            return True
        script.spend((end - start) // 50)
        if _PLAIN_STRING.fullmatch(script.text, start, end) and not _RUNS_ARGUMENTS.search(
            script.text, start, end
        ):
            return False
        leading = _LEADING.match(script.text, start, end)
        if leading and self._named(leading.group(1), leading.start(1)):
            return True
        for call in script.calls_in(start, end):
            if self._producers.intersection(call.targets):
                return True
            for position in self.uses(call.start, call.end, calls=False):
                if script._reaches(call, position, "passes"):
                    return True
        if self.keys:
            script.spend((end - start) // 50)
            for converted in _CONVERTED.finditer(script.text, start, end):
                script.spend()
                if self._named(converted.group(1), converted.start(1)):
                    return True
        return False

    def uses(self, start: int, end: int, *, calls: bool = True) -> Iterator[int]:
        """Positions in ``start:end`` where a value of this origin is used."""
        script = self.script
        first = bisect_left(self._origins, start)
        for index in range(first, len(self._origins)):
            if self._origins[index] >= end:
                break
            script.spend()
            yield self._origins[index]
        if self.keys:
            for position, name in script.names_in(start, end):
                if self._named(name, position):
                    yield position
        if calls and self._producers:
            for call in script.calls_in(start, end):
                if self._producers.intersection(call.targets):
                    yield call.start - 1 - len(call.name)

    def find_executed(self) -> tuple[int, bool] | None:
        """Where a value is executed. The second part is False if it is only passed on."""
        if not self._origins:
            return None
        script = self.script
        passed: int | None = None
        for sink in script.sinks:
            for position in self.uses(sink.start, sink.end):
                if script.executed(sink, position, self.downloaded):
                    return sink.at, True
                if sink.feeds and not self.downloaded:
                    passed = sink.at if passed is None else passed
        for call in script.calls:
            script.spend(len(call.targets))
            if not any(script.functions[i].executes for i in call.targets):
                continue
            for position in self.uses(call.start, call.end):
                if script._reaches(call, position, "executes"):
                    return call.start, True
        if script.powershell:
            for match in _PS_PIPE.finditer(script.text):
                start = _pipeline_start(script, match.start())
                if next(self.uses(start, match.start()), None) is not None:
                    return match.start(), True
        return (passed, False) if passed is not None else None


def _pipeline_start(script: Script, pipe: int) -> int:
    """Where the PowerShell command in front of ``| iex`` begins."""
    line, nearest = script.line_start(pipe), pipe - 2_000
    script.spend(10)
    semicolon = script.text.rfind(";", max(line, nearest), pipe)
    if semicolon >= 0:
        return semicolon + 1
    if line < nearest:
        script.budget.dropped = True
    return max(line, nearest)


def _returned(script: Script) -> list[tuple[int, int, int]]:
    """(function, start, end) of each value that a function gives back."""
    if not script.functions:
        return []
    spans = [(m.start(1), m.end(1)) for m in _RETURN.finditer(script.text)]
    if script.powershell:
        spans += [(m.start(1), m.end(1)) for m in _PS_OUTPUT.finditer(script.text)]
    found = []
    for start, end in spans:
        for index in script.enclosing(start):
            found.append((index, start, min(end, script.functions[index].end)))
            break
    found += [(i, f.expression, f.end) for i, f in enumerate(script.functions) if f.expression]
    return found


def _learn_parameters(script: Script, returned: list[tuple[int, int, int]]) -> None:
    """Find out which parameters each function executes or gives back."""
    if not script.functions or any(f.executes or f.passes for f in script.functions):
        return
    origin: dict[Key, set[int]] = {}
    for index, function in enumerate(script.functions):
        for number, name in enumerate(function.params):
            origin.setdefault((index, name), set()).add(number)

    def parameters(start: int, end: int) -> Iterator[tuple[int, int, set[int]]]:
        """(position, function, parameters) for each name that carries one."""
        for position, name in script.names_in(start, end):
            key = script.key(name, position)
            if key[0] is not None and key in origin:
                script.spend(len(origin[key]))
                yield position, key[0], origin[key]

    def given_on(start: int, end: int) -> Iterator[tuple[int, set[int]]]:
        for position, index, numbers in parameters(start, end):
            measured = _MEASURED.search(script.text, max(start, position - 20), position)
            name = _NAME.match(script.text, position)
            if name and not measured and not _COMPARED.match(script.text, name.end()):
                yield index, numbers

    for position, name, start, end in script.assignments:
        key = script.key(name, position)
        if key[0] is None:
            continue
        for index, numbers in given_on(start, end):
            if index == key[0]:
                origin.setdefault(key, set()).update(numbers)
    for index, start, end in returned:
        for owner, numbers in given_on(start, end):
            if owner == index:
                script.functions[index].passes |= numbers
    for sink in script.sinks:
        for position, index, numbers in parameters(sink.start, sink.end):
            if script.executed(sink, position):
                script.functions[index].executes |= numbers
    if script.powershell:
        for match in _PS_PIPE.finditer(script.text):
            start = _pipeline_start(script, match.start())
            for _, index, numbers in parameters(start, match.start()):
                script.functions[index].executes |= numbers
    while True:  # helpers that call helpers, until nothing new is found
        before = sum(len(f.executes) for f in script.functions)
        for call in script.calls:
            script.spend(len(call.targets))
            if not any(script.functions[i].executes for i in call.targets):
                continue
            for position, index, numbers in parameters(call.start, call.end):
                if script._reaches(call, position, "executes"):
                    script.functions[index].executes |= numbers
        if before == sum(len(f.executes) for f in script.functions):
            break
