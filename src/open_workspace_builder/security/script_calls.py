"""Find a file that a Python or JavaScript program downloads or decodes and then runs."""

from __future__ import annotations

import re

from open_workspace_builder.security.script_files import (
    INTERPRETER,
    MAX_LINE,
    Commands,
    operand_of,
    program_index,
    program_name,
)
from open_workspace_builder.security.script_flow import Call, Key, Script, Taint

_WRITE = re.compile(
    r"(\bPath\([^()\n]{1,200}\)|\b[A-Za-z_]\w{0,60})\.write_(?:bytes|text)\s{0,4}(\()"
)
_TEMPORARY = re.compile(r"\bNamedTemporaryFile\s{0,4}(\()")
_OPEN = re.compile(r"(?<![\w.])open\s{0,4}(\()")
_WRITE_MODE = re.compile(r"[\"'][rbt]{0,2}[wax][+bt]{0,2}[\"']")
_BOUND_AFTER = re.compile(r"\s{1,4}as\s{1,4}([A-Za-z_]\w{0,60})")
_BOUND_BEFORE = re.compile(r"([A-Za-z_]\w{0,60})\s{0,4}=\s{0,4}$")
_FILE_WRITE = re.compile(r"\b([A-Za-z_]\w{0,60})\.write\s{0,4}(\()")
_COPY = re.compile(r"\bcopyfileobj\s{0,4}(\()")
_RETRIEVE = re.compile(r"\burlretrieve\s{0,4}(\()")
_WRITE_SYNC = re.compile(r"\bwriteFileSync\s{0,4}(\()")
_RUN_PATH = re.compile(r"\b(?:runpy\.run_path|os\.startfile|os\.exec[lv]\w{0,2})\s{0,4}(\()")
_EXECUTE_FILE = re.compile(r"(?:open|Path)\s{0,4}\(([^()\n]{1,200})\)\.read")
_LITERAL = re.compile(r"^[rbfuRBFU]{0,2}([\"'`])(.*)\1$", re.DOTALL)
_WRAPPED = re.compile(
    r"^(?:str|Path|pathlib\.Path|os\.fspath|(?:shlex\.)?split)\((.*)\)$", re.DOTALL
)
_FORMAT = re.compile(r"^[rbuRBU]{0,2}([\"'])(.*)\1\.format\((.*)\)$", re.DOTALL)
_PLACE = re.compile(r"\{(\w{0,60})\}")
_UNPACKED = re.compile(  # name, _ = urlretrieve(...)
    r"(?<![\w.])([A-Za-z_]\w{0,60})\s{0,4},\s{0,4}\w{1,60}\s{0,4}\)?\s{0,4}=\s{0,4}(?:[\w.]{1,80}\.)?$"
)
_SPACE = re.compile(r"\s*")
_ATTRIBUTE = re.compile(r"^([A-Za-z_]\w{0,60})((?:\.\w{1,60}){1,3})$")
_PLAIN_NAME = re.compile(r"^[A-Za-z_]\w{0,60}$")
_JOINED_NAME = re.compile(r"[\"']\s{0,4}[+%]\s{0,4}\(?\s{0,4}(?:str\()?([A-Za-z_]\w{0,60})\)?")
_FORMATTED = re.compile(r"\$?\{([A-Za-z_]\w{0,60})\}")


class _Calls:
    """Reads the calls of one script that write or run a file."""

    def __init__(self, script: Script, taints: list[Taint]) -> None:
        self.script = script
        self.taints = taints
        self.state = Commands(script.text, script.budget)
        self.lists: dict[Key, list[int]] = {}  # cmd = ["sh", x]: where each list opens
        self.written: dict[int, set[int]] = {}  # function: parameters that name a file
        self.started: dict[int, set[int]] = {}

    def word(self, start: int, end: int) -> str:
        """An expression as a command would show it: text, or ``$name__scope``."""
        text = self.script.budget.cut(self.script.text[start:end], MAX_LINE)
        self.script.spend(5 + len(text) // 50)
        start += len(text) - len(text.lstrip())
        text = text.strip()
        keyword = re.match(r"[A-Za-z_]\w{0,60}\s{0,4}=\s{0,4}(?!=)", text)
        if keyword:
            start, text = start + keyword.end(), text[keyword.end() :]
        wrapped = _WRAPPED.match(text)
        if wrapped:
            start, text = start + wrapped.start(1), wrapped.group(1).strip()
        if text in ("sys.executable", "process.execPath"):
            return "python3"
        if _PLAIN_NAME.match(text):
            return self._variable(text, start)
        attribute = _ATTRIBUTE.match(text)
        if attribute:
            return self._variable(attribute.group(1), start) + attribute.group(2)

        def named(match: re.Match[str]) -> str:
            return self._variable(match.group(1), start)

        formatted = _FORMAT.match(text)
        if formatted:
            return self._format(formatted, start)
        added = _JOINED_NAME.search(text)
        if added:  # "sh " + p, or "sh %s" % p
            before = text[: added.start()].lstrip("rbfuRBFU").strip("\"'")
            value = named(added)
            return before.replace("%s", value) if "%s" in before else before + value
        literal = _LITERAL.match(text)
        if literal:
            inner = literal.group(2)
            return _FORMATTED.sub(named, inner) if text[0] in "fF`" else inner
        return "?"

    def _format(self, match: re.Match[str], start: int) -> str:
        """``"sh {}".format(p)``; an argument that is not a name or text becomes ``?``."""
        given = [a.strip() for a in match.group(3).split(",")]
        named = dict(a.split("=", 1) for a in given if re.match(r"\w+=(?!=)", a))
        order = iter(given)

        def filled(place: re.Match[str]) -> str:
            key = place.group(1)
            if key.isdigit():
                value = given[int(key)] if len(key) < 4 and int(key) < len(given) else "?"
            else:
                value = named.get(key, "?") if key else next(order, "?")
            value = value.strip()
            if _PLAIN_NAME.match(value):
                return self._variable(value, start)
            text = _LITERAL.match(value)
            return text.group(2) if text else "?"

        return _PLACE.sub(filled, match.group(2))

    def _variable(self, name: str, position: int) -> str:
        scope, name = self.script.key(name, position)
        return f"${name}" if scope is None else f"${name}__{scope}"

    def _arguments(self, opened: int) -> list[tuple[int, int]]:
        end = self.script.closes.get(opened)
        if end is None:
            return []
        starts = [opened + 1, *(c + 1 for c in self.script.commas.get(opened, []))]
        ends = [s - 1 for s in starts[1:]] + [end]
        self.script.spend(len(starts))
        if len(starts) > 1 and not self.script.text[starts[-1] : end].strip():
            starts, ends = starts[:-1], ends[:-1]  # a comma after the last one
        return list(zip(starts, ends))

    def _keyword(self, opened: int, name: str, index: int) -> tuple[int, int] | None:
        arguments = self._arguments(opened)
        for start, end in arguments:
            if re.match(rf"\s{{0,20}}{name}\s{{0,4}}=", self.script.text[start : start + 60]):
                return start, end
        return arguments[index] if index < len(arguments) else None

    def _fetched(self, start: int, end: int) -> bool:
        return any(next(t.uses(start, end), None) is not None for t in self.taints)

    def _note(self, table: dict[int, set[int]], word: str) -> None:
        """If the word is a parameter, note it for the function."""
        scoped = re.fullmatch(r"\$(\w+)__(\d+)", word)
        if scoped:
            index = int(scoped.group(2))
            params = self.script.functions[index].params
            if scoped.group(1) in params:
                table.setdefault(index, set()).add(params.index(scoped.group(1)))

    def _write(self, span: tuple[int, int] | None) -> None:
        if span is None:
            return
        word = self.word(*span)
        if word != "?":
            for form in self.state.forms(word):
                self.state.add_file(form)
            self._note(self.written, word)

    def collect(self) -> None:
        script, text = self.script, self.script.text
        for position, name, start, end in script.assignments:
            opened = self._space(start)
            if text[opened : opened + 1] in ("[", "("):
                self.lists.setdefault(script.key(name, position), []).append(opened)
            if end - start > MAX_LINE:
                continue  # text this long is no file name or command
            word = self.word(start, end)
            if word != "?":
                self.state.known.setdefault(self._variable(name, position), word)
        for match in _RETRIEVE.finditer(text):
            self._write(self._keyword(match.start(1), "filename", 1))
            unpacked = _UNPACKED.search(text, max(0, match.start() - 220), match.start())
            if unpacked:
                self.state.add_file(self._variable(unpacked.group(1), unpacked.start(1)))
        for match in _WRITE.finditer(text):
            if self._fetched(match.end(), script._after_brackets(match.start(2))):
                self._write((match.start(1), match.end(1)))
        for match in _WRITE_SYNC.finditer(text):
            arguments = self._arguments(match.start(1))
            if len(arguments) > 1 and self._fetched(*arguments[1]):
                self._write(arguments[0])
        self._collect_open_files()
        before = -1
        while before != sum(map(len, self.written.values())):  # helpers that call helpers
            before = sum(map(len, self.written.values()))
            for call in script.calls:
                numbers = self._numbers(self.written, call)
                if numbers and call.opened is not None:
                    function = script.functions[call.targets[0]]
                    for span in self._arguments(call.opened):
                        if script.parameter(function, call, span[1]) in numbers:
                            self._write(span)

    def _numbers(self, table: dict[int, set[int]], call: Call) -> set[int]:
        found: set[int] = set()
        for index in call.targets:
            self.script.spend(1 + len(table.get(index, ())))
            found |= table.get(index, set())
        return found

    def _space(self, start: int) -> int:
        """The first position from here that is not white space."""
        space = _SPACE.match(self.script.text, start)
        return space.end() if space else start

    def _collect_open_files(self) -> None:
        script, text = self.script, self.script.text
        handles: dict[tuple[int | None, str], list[tuple[int, int]]] = {}
        for match in _OPEN.finditer(text):
            arguments = self._arguments(match.start(1))
            closed = script.closes.get(match.start(1))
            if len(arguments) < 2 or closed is None:
                continue
            if not _WRITE_MODE.search(text[arguments[1][0] : arguments[1][1]][:60]):
                continue
            bound = _BOUND_AFTER.match(text, closed + 1) or _BOUND_BEFORE.search(
                text, max(0, match.start() - 70), match.start()
            )
            if bound:
                key = script.key(bound.group(1), bound.start(1))
                handles.setdefault(key, []).append(arguments[0])
            elif text.startswith(".write(", closed + 1):
                if self._fetched(closed + 8, script._after_brackets(closed + 7)):
                    self._write(arguments[0])
        temporary: dict[tuple[int | None, str], str] = {}
        for match in _TEMPORARY.finditer(text):
            closed = script.closes.get(match.start(1))
            bound = _BOUND_BEFORE.search(text, max(0, match.start() - 90), match.start())
            bound = bound or (_BOUND_AFTER.match(text, closed + 1) if closed is not None else None)
            if bound:
                key = script.key(bound.group(1), bound.start(1))
                temporary[key] = self._variable(bound.group(1), bound.start(1)) + ".name"
        if not handles and not temporary:
            return
        for match in _FILE_WRITE.finditer(text):
            key = script.key(match.group(1), match.start(1))
            spans = handles.get(key, [])
            if (spans or key in temporary) and self._fetched(
                match.end(), script._after_brackets(match.start(2))
            ):
                if key in temporary:
                    self.state.add_file(temporary[key])
                for span in spans:
                    self._write(span)
        for match in _COPY.finditer(text):
            arguments = self._arguments(match.start(1))
            if len(arguments) > 1 and self._fetched(*arguments[0]):
                target = text[arguments[1][0] : arguments[1][1]].strip()
                for span in handles.get(script.key(target, arguments[1][0] + 1), []):
                    self._write(span)

    def _words(self, start: int) -> list[list[str]]:
        """The commands that a call can start: several if a name was given several lists."""
        script = self.script
        opened = start - 1
        arguments = self._arguments(opened)
        if not arguments:
            return []
        bracket = self._space(arguments[0][0])
        keyword = re.compile(r"args\s{0,4}=\s{0,4}(?!=)").match(script.text, bracket)
        bracket = keyword.end() if keyword else bracket
        if script.text[bracket : bracket + 1] in ("[", "("):
            return [[self.word(*span) for span in self._arguments(bracket)]]
        words = [self.word(*arguments[0])]
        name = script.text[bracket : arguments[0][1]].strip() if words[0][:1] == "$" else ""
        found = []
        for opened in self.lists.get(script.key(name, bracket), []) if name else []:
            found.append([self.word(*span) for span in self._arguments(opened)])
        if " " in self.state.known.get(words[0], ""):  # cmd = "sh x"
            found.append([self.state.known[words[0]]])
        if found:
            return found
        if len(arguments) > 1:  # spawn('sh', ['x'])
            second = self._space(arguments[1][0])
            if script.text[second : second + 1] == "[":
                words += [self.word(*span) for span in self._arguments(second)]
        return [words]

    def find(self) -> int | None:
        script = self.script
        self.collect()
        for sink in script.sinks:
            if sink.feeds:
                continue
            script.spend(1 + min(sink.end - sink.start, 2_000) // 20)
            read = _EXECUTE_FILE.search(script.text, sink.start, min(sink.end, sink.start + 2_000))
            if sink.word in ("exec", "eval") and read:
                self.state.add_words(sink.at, [".", self.word(*read.span(1))])
            for words in self._words(sink.start):
                self.state.add_words(sink.at, words)
                self._note_started(words)
        for match in _RUN_PATH.finditer(script.text):
            arguments = self._arguments(match.start(1))
            if arguments:
                self.state.add_words(match.start(), [".", self.word(*arguments[0])])
        for call in script.calls:
            numbers = self._numbers(self.started, call)
            if numbers and call.opened is not None:
                function = script.functions[call.targets[0]]
                for span in self._arguments(call.opened):
                    if script.parameter(function, call, span[1]) in numbers:
                        self.state.add_words(call.start, [".", self.word(*span)])
        return self.state.find_shell()

    def _note_started(self, words: list[str]) -> None:
        index = program_index(words)
        if index < len(words) and INTERPRETER.match(program_name(words[index])):
            kind, operand = operand_of(program_name(words[index]), words[index + 1 :])
            if kind == "file":
                self._note(self.started, operand)
        elif index < len(words):
            self._note(self.started, words[index])


_WRITES_FILES = re.compile(
    r"\burlretrieve\b|\bcurl\b|\bwget\b|\.write|\bcopyfileobj\b|\bwriteFileSync\b"
)


def calls_run_file(script: Script, taints: list[Taint]) -> int | None:
    """Position of the call that runs a downloaded or decoded file."""
    if not _WRITES_FILES.search(script.text):
        return None
    return _Calls(script, taints).find()
