"""TDB-17 S163: the option tables for yarn, pnpm, bun and pipx agree with the real tools.

A switch that a table lists as an option with a value hides the package after
it. CI installs the tools from the lock files in ``option_tools`` and compares.
To run this on your own machine:

    npm ci --ignore-scripts --prefix tests/hooks/option_tools
    uv sync --locked --project tests/hooks/option_tools
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from open_workspace_builder.security import install_commands as tables

TOOLS = Path(__file__).parent / "option_tools"
MODULES = TOOLS / "node_modules"
PACKAGE_OPTIONS = {"-p", "--package"}
# A closed port: the tools say which package they wanted, and get nothing.
NO_REGISTRY = "http://127.0.0.1:9/"


def _installed(*patterns: str) -> list[Path]:
    found = [path for pattern in patterns for path in sorted(TOOLS.glob(pattern))]
    if not found and os.environ.get("OWB_LIVE_REGISTRY"):
        pytest.fail(f"{patterns[0]} is not installed; see the top of this file")
    return found or pytest.skip(f"{patterns[0]} is not installed; see the top of this file")


def _run(command: list[str], folder: Path) -> str:
    env = {**os.environ, "HOME": str(folder), "COLUMNS": "200", "NO_COLOR": "1"}
    env |= {"XDG_CACHE_HOME": str(folder / "cache"), "BUN_INSTALL_CACHE_DIR": str(folder / "bun")}
    done = subprocess.run(
        command, cwd=folder, env=env, capture_output=True, text=True, timeout=60, check=False
    )
    return done.stdout + done.stderr


def _native(pattern: str, folder: Path) -> str:
    """The one binary that runs here; npm may install those of several C libraries."""
    for path in _installed(pattern):
        try:
            if re.match(r"\d+\.\d+", _run([str(path), "--version"], folder)):
                return str(path)
        except OSError:
            continue
    return pytest.fail(f"no {pattern} runs on this machine")


def _command(tool: str, folder: Path) -> list[str]:
    if tool == "pnpm":
        return [_native("node_modules/@pnpm/exe.*/pnpm", folder)]
    if tool == "bun":
        return [_native("node_modules/@oven/bun-*/bin/bun", folder)]
    if tool == "pipx":
        return [str(_installed(".venv/bin/pipx")[0])]
    script = {"yarn": "yarn/bin/yarn.js", "berry": "@yarnpkg/cli-dist/bin/yarn.js"}[tool]
    return ["node", str(_installed(f"node_modules/{script}")[0])]


# One option in a help text: its spellings, then what stands for its value.
# "[prod]" and "[=<COLOR>]" are optional values, which only "=" can give.
_OPTION = re.compile(
    r"^\s{1,8}(?P<names>-{1,2}[A-Za-z][\w-]*(?:(?: [A-Z_]+| file)?, ?-{1,2}[A-Za-z][\w-]*)*)"
    r"(?P<value> <| #\d| [A-Z][A-Z_]+(?=\s|$|,)| file(?=\s|$|,))?"
)


def read_help(text: str) -> tuple[set[str], set[str]]:
    """The switches and the options with a value that a help text lists."""
    switches: set[str] = set()
    values: set[str] = set()
    for line in text.splitlines():
        option = _OPTION.match(line)
        if option:
            names = re.findall(r"(?<![\w-])-{1,2}[A-Za-z][\w-]*", option.group("names"))
            (values if option.group("value") else switches).update(names)
    return switches - values, values


def disagreements(
    table: frozenset[str], flags: frozenset[str] | None, switches: set[str], values: set[str]
) -> list[str]:
    """What the gate would read otherwise than the tool. *flags* is for runners only."""
    wrong = [f"{name} takes no value" for name in sorted(table & switches)]
    if flags is not None:
        for name in sorted(values - table):
            if not tables._may_hide_the_tool([(name, None)], flags):
                wrong.append(f"{name} takes a value")
    return wrong


HELP = [
    ("yarn", "add", tables._YARN_INSTALL_VALUES, None),
    ("berry", "add", tables._YARN_INSTALL_VALUES, None),
    ("berry", "dlx", tables._NODE_VALUES["yarn"], tables._NODE_FLAGS["yarn"]),
    ("pnpm", "add", tables._NODE_INSTALL_VALUES["pnpm"], None),
    ("pnpm", "install", tables._NODE_INSTALL_VALUES["pnpm"], None),
    ("pnpm", "dlx", tables._NODE_VALUES["pnpm"], tables._NODE_FLAGS["pnpm"]),
    ("pipx", "install", tables._PIPX_VALUES, None),
    ("pipx", "inject", tables._PIPX_VALUES, None),
    ("pipx", "run", tables._PIPX_VALUES, tables._OTHER_RUNNER_FLAGS),
]


@pytest.mark.parametrize(("tool", "verb", "table", "flags"), HELP)
def test_option_table_matches_the_help(tool, verb, table, flags, tmp_path: Path) -> None:
    switches, values = read_help(_run([*_command(tool, tmp_path), verb, "--help"], tmp_path))
    least = (1, 1) if tool == "berry" else (5, 4)
    assert len(switches) >= least[0] and len(values) >= least[1], (switches, values)
    # Yarn 4 shares a table with Yarn 1, and its "add" has none of those options.
    assert table & values or (tool, verb) == ("berry", "add")
    assert disagreements(table, flags, switches, values) == []

    # The comparison has to fail for every switch in the table and, for a
    # runner, for every option with a value among the switches.
    for name in switches:
        assert disagreements(table | {name}, flags, switches, values), name
    if flags is not None:
        for name in values:
            assert disagreements(table - {name}, flags | {name}, switches, values), name


# bun's help writes "--config=<val>" also for an option that does not take the
# next word, so bun is asked what it would install.


def _bun_wants(command: list[str], option: str, folder: Path) -> set[str]:
    text = _run([*command, f"--registry={NO_REGISTRY}", option, "owb-first", "owb-second"], folder)
    return set(re.findall(r"package manifest (owb-\w+)", text))


@pytest.fixture
def bun(tmp_path: Path) -> list[str]:
    (tmp_path / "package.json").write_text('{"name": "owb-empty", "version": "1.0.0"}')
    return _command("bun", tmp_path)


@pytest.mark.parametrize(
    ("verb", "table", "planted"),
    [
        (["add", "--dry-run"], tables._NODE_INSTALL_VALUES["bun"], ["--config", "-c", "-p", "-E"]),
        (["x"], tables._NODE_VALUES["bun"], ["-c", "--bun", "--silent"]),
    ],
)
def test_option_table_matches_what_bun_installs(
    bun: list[str], tmp_path: Path, verb: list[str], table: frozenset[str], planted: list[str]
) -> None:
    def hides_a_package(options: list[str]) -> list[str]:
        """Options after which bun installs the word that the gate would skip."""
        with ThreadPoolExecutor(max_workers=8) as pool:
            wants = pool.map(lambda o: _bun_wants([*bun, *verb], o, tmp_path), options)
            return [o for o, names in zip(options, wants, strict=True) if "owb-first" in names]

    assert _bun_wants([*bun, *verb], "--cwd=.", tmp_path), "bun does not say what it wants"
    assert _bun_wants([*bun, *verb], "--env-file", tmp_path) == {"owb-second"}
    assert hides_a_package(sorted(table - PACKAGE_OPTIONS)) == []
    # The same check on entries that would be wrong.
    assert not table & set(planted)
    assert hides_a_package(planted) == planted


def test_option_tables_reader_and_comparison() -> None:
    """The proof that a wrong entry fails, without any of the tools."""
    switches, values = read_help(
        "  -p, --production      Skip some\n"
        "      --color[=<COLOR>]  Force\n"
        "    --prod, --production2 [prod]  Skip\n"
        "    --cwd <cwd>          Folder\n"
        "  -C, --dir <DIR>\n"
        "  -p,--package #0       Package\n"
        "  --index-url INDEX_URL, -i INDEX_URL\n"
        "  -r file, --requirement file\n"
        "  --quiet, -q           Give LESS\n"
        "  --python PYTHON       Python to use\n"
        "                        --not-an-option <x>\n"
    )
    assert values == set(
        "--cwd -C --dir -p --package --index-url -i -r --requirement --python".split()
    )
    assert switches == set("--production --color --prod --production2 --quiet -q".split())
    right = frozenset({"--cwd", "--dir"})
    assert disagreements(right, None, switches, values) == []
    assert disagreements(right | {"--quiet"}, None, switches, values) == ["--quiet takes no value"]
    flags = frozenset({"--quiet"})
    assert disagreements(right, flags, switches, values) == []
    assert disagreements(right, flags | {"--python"}, switches, values) == [
        "--python takes a value"
    ]
    assert disagreements(right, flags, switches, {"--no-proxy"}) == []
    assert disagreements(right, flags, switches, {"--no-other"}) == ["--no-other takes a value"]


def test_option_tables_are_compared_with_locked_tools() -> None:
    wanted = json.loads((TOOLS / "package.json").read_text())["dependencies"]
    packages = json.loads((TOOLS / "package-lock.json").read_text())["packages"]
    assert packages.pop("")["dependencies"] == wanted
    assert {"yarn", "@yarnpkg/cli-dist", "pnpm", "bun"} == set(wanted)
    for name, entry in packages.items():
        assert entry["resolved"].startswith("https://registry.npmjs.org/"), name
        assert entry["integrity"].startswith("sha512-"), name
    for name, version in wanted.items():
        assert packages[f"node_modules/{name}"]["version"] == version
    assert '"pipx==' in (TOOLS / "pyproject.toml").read_text()
    assert "exclude-newer" in (TOOLS / "pyproject.toml").read_text()
    assert (TOOLS / ".npmrc").read_text() == "min-release-age=7\n"
