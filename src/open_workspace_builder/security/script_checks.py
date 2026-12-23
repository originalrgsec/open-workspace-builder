"""Whole-file checks for scripts and skills (OWB-S162).

The pattern layer reads one line at a time. These checks need two facts from
different lines, such as a value that is decoded in one place and executed in
another. Every expression is bounded and runs once per file, so the cost grows
with file size and not with its square.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from open_workspace_builder.security.scanner import ScanFlag

CATEGORY = "script_behavior"

_DECODE = (
    r"(?:\batob\(|\bBuffer\.from\([^;\n]{0,200}['\"](?:base64|hex)|b64decode\(|"
    r"\bbytes\.fromhex\(|unhexlify\(|FromBase64String\(|Base64\.decode64\(|"
    r"\bbase64\s+(?:-d|-D|--decode)\b)"
)
_DECODES = re.compile(_DECODE)
_ASSIGNMENT = re.compile(
    r"(?:^|[\s;({,$])([A-Za-z_]\w{0,60})\s{0,4}(?::\s?\w{1,30}\s?)?=(?![=>])([^;\n]{1,1000})",
    re.MULTILINE,
)
_COPIED_FROM = re.compile(r"\s{0,4}(?:(?:await|String|str|bytes)\b[\s(]{0,4})?([A-Za-z_]\w{0,60})")
_NAME = re.compile(r"[A-Za-z_]\w*")
_EXECUTE = re.compile(
    r"(?:(?<![\w.])|(?<=\)\.)|(?<=rocess\.)|(?<=\bcp\.)|(?<=\bos\.)|(?<=\bvm\.))"
    r"(?:(?:eval|exec|system|iex|Invoke-Expression)\b[\s(]|"
    r"(?:execSync|execFile|execFileSync|spawn|spawnSync|Function|popen|Popen|run|call|"
    r"check_call|check_output|runInThisContext|runInNewContext)\s{0,4}\()([^\n]{0,400})"
)
_BRACKET_OR_NEWLINE = re.compile(r"[()\[\]{}\n]")
_OPENING = {")": "(", "]": "[", "}": "{"}
_UNFINISHED_LINE = re.compile(r"(\\|=[ \t]{0,20})\r?\n")
_MAX_CALL_CHARS = 1000
_CHILD_PROCESS = re.compile(
    r"\bchild_process\b|\bsubprocess\.(?:run|call|Popen|check_\w{1,10})\b|"
    r"\bos\.(?:system|popen)\(|\bBun\.spawn|\bDeno\.Command\b|\bStart-Process\b"
)
_NETWORK = re.compile(
    r"\bfetch\(|\bhttps?\.(?:get|request)\(|\baxios\b|\burllib\.request\b|\burlopen\(|"
    r"\brequests\.(?:get|post)\(|\bhttpx\.|\bInvoke-WebRequest\b|\bDownloadFile\(|"
    r"\burlretrieve\("
)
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


def _join_calls(content: str) -> str:
    """Put a call or value split over lines on one line, keeping every position.

    A newline becomes a space where the closest open bracket is "(" or "[", so
    statements inside a block stay apart. An unclosed bracket has effect for
    a limited distance only.
    """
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
                closed = open_brackets.pop()[0]
                counts[closed] -= 1
    return _UNFINISHED_LINE.sub(
        lambda m: m.group(1).replace("\\", " ").ljust(len(m.group())), "".join(joined)
    )


def _call_argument(text: str) -> str:
    """The part of *text* before the call that it starts inside of is closed."""
    depth = 1
    for position, char in enumerate(text):
        depth += (char == "(") - (char == ")")
        if depth == 0:
            return text[:position]
    return text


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


def _check_script(content: str) -> list[ScanFlag]:
    flags: list[ScanFlag] = []
    joined = _join_calls(content)
    if _DECODES.search(joined):
        decoded = _decoded_names(joined)
        for match in _EXECUTE.finditer(joined):
            argument = match.group(1)
            used = decoded & set(_NAME.findall(argument))
            if used:
                evidence = f"executes decoded value {sorted(used)[0]!r}"
            elif not argument.startswith("=") and _DECODES.search(_call_argument(argument)):
                evidence = "decodes a value inside the call that executes it"
            else:
                continue
            flags.append(
                _flag(
                    "critical",
                    _line(content, match.start()),
                    evidence,
                    "Script decodes a hidden value and executes it",
                )
            )
            break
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
    if path.suffix.lower() in SCRIPT_SUFFIXES or content.startswith("#!"):
        return _check_script(content)
    return []
