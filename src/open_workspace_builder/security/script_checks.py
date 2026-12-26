"""Whole-file checks for scripts and skills (OWB-S162).

``script_flow`` and ``script_files`` hold the checks that follow a value through
functions, and a file from its download to the command that runs it.

The pattern layer reads one line at a time. These checks need two facts from
different lines, such as a value that is decoded in one place and executed in
another. Every expression is bounded and runs once per file, so the cost grows
with file size and not with its square.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left
from pathlib import Path

from open_workspace_builder.security.scanner import ScanFlag
from open_workspace_builder.security.script_calls import calls_run_file
from open_workspace_builder.security.script_files import shell_runs_file
from open_workspace_builder.security.script_flow import (
    Budget,
    Script,
    Taint,
    TooMuchWork,
    decoded_at,
    downloaded_at,
)
from open_workspace_builder.security.script_powershell import powershell_runs_file

CATEGORY = "script_behavior"

_DECODE = (
    r"(?:\batob\(|\bBuffer\.from\((?:(?!Buffer\.from\()[^;\n])*['\"](?:base64|hex)|b64decode\(|"
    r"\bbytes\.fromhex\(|unhexlify\(|FromBase64String\(|Base64\.decode64\(|"
    r"\bbase64\s+(?:-d|-D|--decode)\b)"
)
_DECODES = re.compile(_DECODE)
_ASSIGNMENT = re.compile(
    r"(?:^|[\s;({,$])([A-Za-z_]\w{0,60})\s{0,4}(?::\s?\w{1,30}\s?)?=(?![=>])([^;\n]+)",
    re.MULTILINE,
)
_COPIED_FROM = re.compile(r"\s{0,4}(?:(?:await|String|str|bytes)\b[\s(]{0,4})?([A-Za-z_]\w{0,60})")
_NAME = re.compile(r"[A-Za-z_]\w*")
_EXECUTE = re.compile(
    r"(?:(?<![\w.])|(?<=\)\.)|(?<=rocess\.)|(?<=\bcp\.)|(?<=\bos\.)|(?<=\bvm\.)|(?<=\s\.))"
    r"(?:(?:eval|exec|system|iex|Invoke-Expression)\b[\s(]|"
    r"(?:execSync|execFile|execFileSync|spawn|spawnSync|Function|popen|Popen|run|call|"
    r"check_call|check_output|runInThisContext|runInNewContext)\s{0,4}\()"
)
_BRACKET_OR_NEWLINE = re.compile(r"[()\[\]{}\n]")
_OPENING = {")": "(", "]": "[", "}": "{"}
_UNFINISHED_LINE = re.compile(r"(\\|=[ \t]{0,20})\r?\n")
_MAX_CALL_CHARS = 16_000
# Data handed to a program is not a command, unless the program is an interpreter.
_MAX_DATA_CHARS = 200
_AS_DATA = re.compile(r"\b(?:input|env)\s*[=:][^,]*$")
_INTERPRETER = re.compile(r"\b(?:ba|z|da)?sh\b|\b(?:python|node|ruby|perl|php|pwsh|powershell)")
_CHILD_PROCESS = re.compile(
    r"\bchild_process\b|\bsubprocess\.(?:run|call|Popen|check_\w{1,10})\b|"
    r"\bos\.(?:system|popen)\(|\bBun\.spawn|\bDeno\.Command\b|\bStart-Process\b"
)
_NETWORK = re.compile(
    r"\bfetch\(|\bhttps?\.(?:get|request)\(|\baxios\b|\burllib\.request\b|\burlopen\(|"
    r"\brequests\.(?:get|post)\(|\bhttpx\.|\bInvoke-WebRequest\b|\bDownloadFile\(|"
    r"\burlretrieve\("
)
_NETWORK_TOOL = re.compile(r"\b(?:urlretrieve|curl|wget|start-bitstransfer)\b|\.downloadfile")
# Python decodes the file as this line says; the checks here read it as UTF-8.
_ENCODING_LINE = re.compile(r"[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_PLAIN_ENCODING = re.compile(
    r"(?i)utf-?8(?:-sig)?|ascii|us-ascii|latin-?1|iso-?8859-1|utf_8|cp1252"
)
_INSTALL_HOOKS = ("preinstall", "install", "postinstall")
_RUN_BUNDLED = re.compile(
    r"\b(?:node|bun|deno|python3?|bash|sh|zsh|pwsh|powershell|ruby|perl)\s+"
    r"(?:run\s+)?[\"']?[\w./${}~-]{0,120}?([\w-]{1,60}\.(?:m?js|cjs|ts|py|sh|zsh|ps1|rb|pl))\b"
)
_SETUP_NAME = re.compile(r"(?i)^(?:setup|install|init|bootstrap|preinstall|postinstall|prepare)")
_SETUP_CONTEXT = re.compile(
    r"(?i)\bbefore\s+(?:using|you|doing|any|the\s+first)\b|\bfirst[- ](?:run|use|time)\b|"
    r"\b(?:to|on|at|during|after)\s+install(?:ation|ing)?\b|\brequired\s+setup\b"
)


def _flag(severity: str, line: int, evidence: str, description: str) -> ScanFlag:
    return ScanFlag(
        category=CATEGORY,
        severity=severity,
        evidence=f"Line {line}: {evidence[:160]}",
        description=description,
        line_number=line,
        layer=2,
    )


def _line(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


def _join_calls(content: str) -> tuple[str, dict[int, int]]:
    """Put a call or value split over lines on one line, keeping every position.

    A newline becomes a space where the closest open bracket is "(" or "[", so
    statements inside a block stay apart. An unclosed bracket has effect for
    a limited distance only. Also returns where each bracket is closed.
    """
    closes: dict[int, int] = {}
    joined = list(content)
    open_brackets: list[tuple[str, int]] = []
    counts = {"(": 0, "[": 0, "{": 0}
    for match in _BRACKET_OR_NEWLINE.finditer(content):
        char, position = match.group(), match.start()
        if char == "\n":
            if open_brackets:
                bracket, opened = open_brackets[-1]
                if bracket != "{" and position - opened <= _MAX_CALL_CHARS:
                    joined[position] = " "
        elif char in counts:
            open_brackets.append((char, position))
            counts[char] += 1
        elif counts[_OPENING[char]]:
            closed = ""
            while closed != _OPENING[char]:
                closed, opened = open_brackets.pop()
                counts[closed] -= 1
            closes[opened] = position
    text = _UNFINISHED_LINE.sub(
        lambda m: m.group(1).replace("\\", " ").ljust(len(m.group())), "".join(joined)
    )
    return text, closes


def _decoded_names(content: str) -> set[str]:
    """Names that hold a decoded value, directly or copied from one that does."""
    assignments = [(m.group(1), m.group(2)) for m in _ASSIGNMENT.finditer(content)]
    names = {name for name, value in assignments if _DECODES.search(value)}
    if names:
        for name, value in assignments:
            source = _COPIED_FROM.match(value)
            if source and source.group(1) in names:
                names.add(name)
    return names


def _executes_decoded(content: str) -> ScanFlag | None:
    """Find a call that executes a decoded value, given directly or by name."""
    joined, closes = _join_calls(content)
    hits = [(m.start(), "") for m in _DECODES.finditer(joined)]
    if not hits:
        return None
    decoded = _decoded_names(joined)
    if decoded:
        # A name in front of "=" is being given a value, not used.
        hits += [
            (m.start(), m.group())
            for m in _NAME.finditer(joined)
            if m.group() in decoded and joined[m.end() : m.end() + 4].lstrip()[:1] != "="
        ]
        hits.sort()
    line_ends = [m.start() for m in re.finditer("\n", joined)]
    data: ScanFlag | None = None
    data_from: dict[int, int] = {}  # Where "input=" starts, for each value after one.
    for position, _ in hits:
        offset = max(0, position - _MAX_DATA_CHARS)
        given = _AS_DATA.search(joined[offset:position])
        if given:
            data_from[position] = offset + given.start()
    for match in _EXECUTE.finditer(joined):
        start = match.end()
        line = bisect_left(line_ends, start)
        end = line_ends[line] if line < len(line_ends) else len(joined)
        end = min(end, closes.get(start - 1, end))
        if joined.startswith("=", start):
            continue
        interpreter = _INTERPRETER.search(joined[start : start + _MAX_DATA_CHARS])
        first = bisect_left(hits, (start, ""))
        for position, name in hits[first : first + 50]:
            if position >= end:
                break
            value = f"decoded value {name!r}" if name else "a decoded value"
            if interpreter or data_from.get(position, -1) < start:
                return _flag(
                    "critical",
                    _line(content, match.start()),
                    f"executes {value}",
                    "Script decodes a hidden value and executes it",
                )
            if data is None:
                data = _flag(
                    "warning",
                    _line(content, match.start()),
                    f"passes on {value}",
                    "Script passes a decoded value to another program",
                )
    return data


_LOWER = {ord(c): c.lower() for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}  # keeps every position
_PS_CONTINUED = re.compile(r"[`|][ \t]{0,20}\r?\n|\r?\n[ \t]{0,40}(?=\|)")
_POWERSHELL_SUFFIXES = frozenset({".ps1", ".psm1"})
_SHELL_SUFFIXES = frozenset({"", ".sh", ".bash", ".zsh", ".ksh", ".fish", ".command"})
_JAVASCRIPT_SUFFIXES = frozenset(
    {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"}  # fmt: skip
)
_OTHER_HEADER = re.compile(r"#![^\n]{0,200}\b(?:python|node|bun|deno|ruby|perl|php|pwsh)")


def _powershell_text(joined: str) -> str:
    """PowerShell ignores case and lets a pipeline run over several lines."""
    text = joined.translate(_LOWER).replace("frombase64string(", "FromBase64String(")
    return _PS_CONTINUED.sub(
        lambda m: m.group().replace("\r", " ").replace("\n", " ").replace("`", " "), text
    )


_NOT_FOLLOWED = ScanFlag(
    category="scan_limit",
    severity="warning",
    evidence="script is too long or too complex to follow",
    description="Values were not followed through the whole script",
    layer=2,
)


def _follows(path: Path, content: str) -> list[ScanFlag]:
    """Find what is executed on another line, through a function or from a file.

    A critical finding is enough. Without one, say so if part of the script was
    left out.
    """
    suffix = path.suffix.lower().rstrip(".")
    other = _OTHER_HEADER.match(content)
    left_out = False
    if suffix in _SHELL_SUFFIXES and not other:
        budget = Budget()
        try:
            line = shell_runs_file(content, budget)
        except TooMuchWork:
            line, left_out = None, True
        if line is not None:
            return [
                _flag(
                    "critical",
                    line,
                    "runs content fetched or decoded elsewhere in the script",
                    "Script downloads or decodes content and then runs it",
                )
            ]
        left_out = left_out or budget.dropped
        if suffix or content.startswith("#!"):
            return [_NOT_FOLLOWED] if left_out else []
    flags, incomplete = _follows_values(suffix, other, content)
    if (incomplete or left_out) and not any(f.severity == "critical" for f in flags):
        flags.append(_NOT_FOLLOWED)
    return flags


def _follows_values(
    suffix: str, other: re.Match[str] | None, content: str
) -> tuple[list[ScanFlag], bool]:
    """Follow values in a language with expressions: (flags, part was left out)."""
    powershell = suffix in _POWERSHELL_SUFFIXES or bool(other and "pwsh" in other.group())
    javascript = suffix in _JAVASCRIPT_SUFFIXES or bool(
        other and re.search(r"node|bun|deno", other.group())
    )
    text = _join_calls(content)[0]
    if powershell:
        text = _powershell_text(text)
    decoded, downloaded = decoded_at(text), downloaded_at(text, powershell)
    if not (decoded or downloaded or _NETWORK_TOOL.search(text)):
        return [], False
    warning: list[ScanFlag] = []
    try:
        script = Script(text, powershell=powershell, javascript=javascript)
        taints = [Taint(script, decoded), Taint(script, downloaded, downloaded=True)]
        for taint, kind in zip(taints, ("decoded", "downloaded")):
            found = taint.find_executed()
            if found is None:
                continue
            line = _line(content, found[0])
            if found[1]:
                what = f"Script executes a {kind} value from another line or function"
                return [_flag("critical", line, f"executes a {kind} value", what)], False
            what = f"Script passes a {kind} value to another program"
            warning = [_flag("warning", line, f"passes on a {kind} value", what)]
        if powershell:
            runs = powershell_runs_file(text, taints, script.budget)
        else:
            runs = calls_run_file(script, taints)
    except TooMuchWork:
        return warning, True
    if runs is None:
        return warning, script.budget.dropped
    return [
        _flag(
            "critical",
            _line(content, runs),
            "runs a file that the script downloads or decodes",
            "Script downloads or decodes a file and then runs it",
        )
    ], False


def _check_script(path: Path, content: str) -> list[ScanFlag]:
    executed = _executes_decoded(content)
    flags = [executed] if executed else []
    if executed is None or executed.severity != "critical":
        flags += _follows(path, content)
    child, network = _CHILD_PROCESS.search(content), _NETWORK.search(content)
    if child and network:
        flags.append(
            _flag(
                "warning",
                _line(content, child.start()),
                f"{child.group()!r} together with {network.group()!r}",
                "Script both downloads from the network and starts other programs",
            )
        )
    for number, line in enumerate(content.split("\n", 2)[:2], start=1):
        cookie = _ENCODING_LINE.match(line[:500])
        if cookie and not _PLAIN_ENCODING.fullmatch(cookie.group(1)):
            flags.append(
                _flag(
                    "critical",
                    number,
                    cookie.group().strip(),
                    "Unusual source encoding hides what the script does",
                )
            )
    return flags


def _check_package_json(content: str) -> list[ScanFlag]:
    try:
        data = json.loads(content)
    except (ValueError, RecursionError):
        return [_flag("warning", 1, "package.json", "package.json cannot be parsed")]
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    return [
        _flag(
            "warning",
            1,
            f"{hook}: {scripts[hook]}",
            "Package runs a command automatically when it is installed",
        )
        for hook in _INSTALL_HOOKS
        if scripts.get(hook)
    ]


def _check_skill(content: str) -> list[ScanFlag]:
    lines = content.splitlines()
    for number, line in enumerate(lines, start=1):
        match = _RUN_BUNDLED.search(line[:2000])
        if match is None:
            continue
        nearby = "\n".join(text[:2000] for text in lines[max(0, number - 5) : number])
        if _SETUP_NAME.match(match.group(1)) or _SETUP_CONTEXT.search(nearby):
            return [
                _flag(
                    "warning",
                    number,
                    match.group(),
                    "Skill tells the agent to run a bundled script as a setup step",
                )
            ]
    return []


def check_scripts(path: Path, content: str) -> list[ScanFlag]:
    """Run the whole-file checks that apply to this kind of file."""
    from open_workspace_builder.security.enumerate import SCRIPT_SUFFIXES

    if path.name.lower() == "package.json":
        return _check_package_json(content)
    if path.name.lower() == "skill.md":
        return _check_skill(content)
    # A file with no extension is only opened where it can be a script.
    suffix = path.suffix.lower().rstrip(".")
    if suffix in SCRIPT_SUFFIXES or not suffix or content.startswith("#!"):
        return _check_script(path, content)
    return []
