"""OWB-S157 and OWB-S163: what the dependency gate sees in a command.

Every name, address and command here is made up or harmless; nothing is run.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from open_workspace_builder.security import install_commands
from open_workspace_builder.security.install_commands import Inspection, inspect_command

ROOT = Path(__file__).resolve().parents[2]
HOOK = ROOT / "src/open_workspace_builder/vendor/ecc/hooks/dependency-gate.py"
HOME = "/home/someone"
SKILLS = f"{HOME}/.claude/skills"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def gate():
    return _load("dependency_gate_commands", HOOK)


def _look(command: str, cwd: str = "/work") -> Inspection:
    return inspect_command(command, cwd, HOME)


def _names(command: str) -> list[str]:
    return [p.name for p in _look(command).packages]


# --- S157 AC-1 ---


@pytest.mark.parametrize(
    "command",
    [
        "true&&pip install x",
        "true;pip install x",
        "true|pip install x",
        "true &pip install x",
        "true\npip install x",
        "/usr/bin/pip install x",
        "PIP install x",
        "\\pip install x",
        "'pip' in''stall x",
        "$'pip' install x",
        "$'\\x70ip' install x",
        "pip --quiet install x",
        "pip --log out.txt install x",
        "pip --unknown-option value install x",
        "pip install \\\n  x",
        "pip3.12 install x",
        "npm --prefix d install x",
        "npm --prefix=d install x",
        "npm install -f x",
        "npm install -g x",
        "npm in x",
        "npm isntall x",
        "npm i x",
        "sudo pip install x",
        "sudo -H -u root pip install x",
        "env X=1 pip install x",
        "env -u Y X=1 pip install x",
        "env -S 'pip install x'",
        "X=1 Y='a b' pip install x",
        "nohup nice -n 5 pip install x",
        "timeout 60 pip install x",
        "time pip install x",
        "command pip install x",
        "xargs -n1 pip install x",
        "bash -c 'pip install x'",
        "bash -lc 'pip install x'",
        "bash -euo pipefail -c 'pip install x'",
        """bash -c "sh -c 'pip install x'" """,
        "eval 'pip install x'",
        "su someone -c 'pip install x'",
        "bash <<'EOF'\npip install x\nEOF",
        "bash <<< 'pip install x'",
        "echo $(pip install x)",
        'echo "$(pip install x)"',
        "echo `pip install x`",
        "echo ${A:-$(pip install x)}",
        "cat <<EOF\n$(pip install x)\nEOF",
        "cat <(pip install x)",
        "(pip install x)",
        "{ pip install x; }",
        "if true; then pip install x; fi",
        "for i in 1 2; do pip install x; done",
        "f() { pip install x; }",
        "! pip install x",
        "find . -name a -exec pip install x \\;",
        "2>/dev/null pip install x",
        "pip install x>out.txt",
        "pip install x # because",
        "echo $((1 << 2)); pip install x",
        "pnpm install x",
        "pnpm add -w x",
        "pnpm --filter app add x",
        "yarn global add x",
        "yarn --cwd d add x",
        "bun install x",
        "bun add x",
        "corepack pnpm add x",
        "python3.12 -m pip install x",
        "python -I -m pip install x",
        "python -mpip install x",
        "python -Im pip install x",
        "python -W ignore -m pip install x",
        "uv pip install -p 3.12 x",
        "uv --quiet add x",
        "uv add --group dev x",
        "uv tool install x",
        "uv run pip install x",
        "uv run -m pip install x",
        "poetry run pip install x",
        "pipx install x",
        "pipx inject app x",
        "cargo install x",
        "go install x",
        "brew install --cask x",
        "time -p pip install x",
        "npm install --color x",
        "npm install --browser x",
        "npm install --description x",
        "npm install -p x",
        "npm install --to x",
        "npm install --patches-dir x",
        "npm -p install x",
        "npm install -D true x",
        "yarn add -T x",
        "yarn add -p x",
        "bun add -p x",
        "bun add -c x",
        "uv add --no-binary x",
        "uv tool install --no-binary x",
        "pipx install --pip-args='--pre' x",
        "pipx run --pip-args=x ./local",
        "py -m pip install x",
        "(( a = 1 << 2 ))\npip install x",
        "for ((i=1; i<8; i<<=1)); do :; done\npip install x",
        "if (( 1 << 2 )); then :; fi\npip install x",
        "(( a = $(pip install x) ))",
        "echo ${a:-'}'}; pip install x",
        'echo "${a:-it\'s}"; pip install x',
        "function f { pip install x; }; f",
        "env A=1 -- pip install x",
        "poetry add x",
        "pdm add -G dev x",
        "pip download x",
        "yarn workspace app add x",
        "npm install --yes true x",
        "npm install x@npm:^1.0.0",
    ],
)
def test_install_is_recognized(command: str) -> None:
    assert _names(command) == ["x"]


# --- S157 AC-2 ---


@pytest.mark.parametrize(
    "command",
    [
        "echo pip install x",
        "rg 'npm install'",
        "grep -r 'pip install x' docs | sort",
        "git commit -m 'docs: say pip install x'",
        "git commit -m \"$(cat <<'EOF'\nfix: it's now pip install x\npip install x\nEOF\n)\"",
        "cat > notes.md <<'EOF'\npip install x\nnpx skills add a/b\nEOF",
        "cat <<EOF >> notes.md\nRun:\n\npip install x\nEOF\necho done",
        "python3 - <<'PY'\nprint('pip install x')\nPY",
        "a=(pip install x)",
        "# pip install x",
        "command -v pip install",
        "which pip install",
        "pip list",
        "pip help install",
        "pip --version",
        "npm run install",
        "npm install",
        "npm ci",
        "yarn install",
        "pnpm install --frozen-lockfile",
        "bun install",
        "uv sync --locked",
        "uv lock",
        "uv run pytest -k install",
        "python -c 'import pip' install x",
        "python script.py -m pip install x",
        "pip install -e .",
        "pip install ./dist/x-1.0-py3-none-any.whl",
        "npm install ./local",
        "npx --no-install eslint .",
        "echo 'unbalanced",
    ],
)
def test_harmless_command_is_not_an_install(command: str) -> None:
    found = _look(command)
    assert (found.packages, found.sources, found.denials) == ([], [], [])


def test_line_after_an_install_is_not_read_as_packages() -> None:
    assert _names("pip install x\necho y z") == ["x"]
    assert _names("uv add x &&\n  ls y") == ["x"]


# --- S157 AC-3 ---


def test_requirement_files_are_read(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "more.txt").write_text("deep\n-r ../all.txt\n")
    (tmp_path / "all.txt").write_text(
        "# comment\nalpha==1.0 --hash=sha256:00 \\\n  --hash=sha256:11\n"
        "beta[extra]>=2 ; python_version < '4'  # why\n-r sub/more.txt\n-c limits.txt\n"
        "-e git+https://github.com/a/b\nurl @ https://files.example.invalid/u.whl\n./local\n"
    )
    for command in (
        "pip install -r all.txt",
        "pip install -rall.txt",
        "pip install --requirement=all.txt",
        "pip install -Ur all.txt",
        f"cd {tmp_path} && uv pip install -r all.txt",
        "uv add -r all.txt",
    ):
        found = _look(command, str(tmp_path))
        versions = [(p.name, p.pinned_version) for p in found.packages]
        assert versions == [("alpha", "1.0"), ("beta", None), ("deep", None)], command
        assert [s.location for s in found.sources] == ["", "github.com/a/b"]
        assert found.denials == []


@pytest.mark.parametrize(
    "command",
    [
        "pip install -r missing.txt",
        "pip install -r https://files.example.invalid/r.txt",
        "pip install -r -",
        "pip install -r /dev/stdin",
        'pip install -r "$FILE"',
        'cd "$X" && pip install -r all.txt',
    ],
)
def test_unreadable_requirement_file_is_denied(command: str) -> None:
    assert "cannot be read" in _look(command).denials[0]


def test_folder_change_in_a_subshell_ends_with_it(tmp_path: Path) -> None:
    (tmp_path / "good").mkdir()
    (tmp_path / "good" / "r.txt").write_text("good\n")
    (tmp_path / "r.txt").write_text("other\n")
    command = "(cd good && true); pip install -r r.txt"
    assert [p.name for p in _look(command, str(tmp_path)).packages] == ["other"]


# --- S157 AC-4 ---


@pytest.mark.parametrize("command", ["pip install 'x", 'npx x "a', "true && pip install $(echo x"])
def test_unreadable_install_is_denied(command: str) -> None:
    assert _look(command).denials


@pytest.mark.parametrize("command", ["echo 'pip install x", 'git commit -m "pip install x'])
def test_other_unreadable_command_passes_with_a_note(command: str) -> None:
    found = _look(command)
    assert not found.denials
    assert "could not be read" in found.notes[0]


@pytest.mark.parametrize(
    "command",
    [
        "echo " + "$(echo " * 300 + "hi" + ")" * 300 + "; npm i x",
        "(" * 500 + ":" + ")" * 500 + "; npm i x",
        "find . " + "-exec find . " * 50 + "-exec pip install x \\;",
        "pip install " + " ".join(f"p{n}" for n in range(12_000)),
        "npm i " + " ".join(f"a/b{n}" for n in range(12_000)),
    ],
)
def test_oversized_command_is_denied_quickly(command: str) -> None:
    start = time.monotonic()
    found = _look(command)
    assert time.monotonic() - start < 3
    assert found.denials or [p.name for p in found.packages] == ["x"]


@pytest.mark.parametrize(
    "line", ["a" + "!" * 5000, "a " + " " * 200_000 + "?", "a" + "==1," * 20_000 + "?", "a-" * 9000]
)
def test_hostile_requirement_line_is_denied_quickly(tmp_path: Path, line: str) -> None:
    (tmp_path / "r.txt").write_text(line)
    start = time.monotonic()
    assert "Line 1 of" in _look("pip install -r r.txt", str(tmp_path)).denials[0]
    assert time.monotonic() - start < 2


def test_usual_requirement_lines_are_read(tmp_path: Path) -> None:
    lines = [
        "a==1.0",
        "b >= 1.0, < 2.0",
        "c (>=1.0,!=1.5)",
        "d[x, y]~=1.4 ; python_version < '3.12'",
        "e @ https://files.pythonhosted.org/e.whl",
        "f==1!2.0  # why",
        "g===1.0",
        "h==1.0 \\\n    --hash=sha256:00 \\\n    --hash=sha256:11",
        "i>1,",
        "j==1.*",
    ]
    (tmp_path / "r.txt").write_text("\n".join(lines))
    found = _look("pip install -r r.txt", str(tmp_path))
    assert found.denials == []
    assert [p.name for p in found.packages] == list("abcdfghij")
    assert _look("uv pip sync r.txt", str(tmp_path)).packages == found.packages


def test_large_requirement_file_is_denied_quickly(tmp_path: Path) -> None:
    (tmp_path / "r.txt").write_text("\n".join(f"p{n}" for n in range(30_000)))
    start = time.monotonic()
    assert "More than" in _look("pip install -r r.txt", str(tmp_path)).denials[0]
    assert time.monotonic() - start < 3


@pytest.mark.parametrize(
    "line", ['{"token": "not-a-secret"}', "[default]", "Bearer not-a-secret", "key = not-a-secret"]
)
def test_other_files_are_not_repeated_or_looked_up(tmp_path: Path, line: str) -> None:
    (tmp_path / "notes.txt").write_text(f"first\n{line}\n")
    (tmp_path / "config").write_text("first\n")
    found = _look("pip install -r notes.txt", str(tmp_path))
    assert found.packages == [] and found.sources == []
    assert found.denials == [
        "Line 2 of 'notes.txt' is not a requirement, so the file is not checked."
    ]
    found = _look("pip install -r config", str(tmp_path))
    assert found.packages == [] and "cannot be read" in found.denials[0]


def test_link_to_another_kind_of_file_is_not_read(tmp_path: Path) -> None:
    (tmp_path / "secret").write_text("not-a-secret\n")
    (tmp_path / "r.txt").symlink_to(tmp_path / "secret")
    found = _look("pip install -r r.txt", str(tmp_path))
    assert found.packages == [] and "cannot be read" in found.denials[0]


def test_browser_option_is_refused_for_a_runner() -> None:
    assert "--browser" in _look("npx --browser x y").denials[0]


_NPM_TYPES = """
const path = require("path"), fs = require("fs");
const bin = fs.realpathSync(process.argv[1]);
const at = path.join(path.dirname(bin), "../node_modules/@npmcli/config/lib/definitions");
const { definitions } = require(at);
const kinds = (d) => [].concat(d.type);
const names = Object.entries(definitions);
console.log(JSON.stringify({
  switches: names.filter(([, d]) => kinds(d).includes(Boolean)).map(([n]) => "--" + n),
  values: names.filter(([, d]) => !kinds(d).includes(Boolean)).map(([n]) => "--" + n),
}));
"""


def _tool(name: str) -> str:
    found = shutil.which(name)
    if not found and os.environ.get("OWB_LIVE_REGISTRY"):
        pytest.fail(f"{name} is not installed")
    return found or pytest.skip(f"{name} is not installed")


def test_option_tables_match_npm() -> None:
    script = [_tool("node"), "-e", _NPM_TYPES, _tool("npm")]
    real = json.loads(subprocess.run(script, capture_output=True, text=True, check=True).stdout)
    assert len(real["switches"]) > 30 and len(real["values"]) > 50
    assert not install_commands._NPM_VALUES & set(real["switches"])
    assert not install_commands._NPM_FLAGS & set(real["values"])


@pytest.mark.parametrize(
    ("words", "table"),
    [
        ("pip install", "_UV_VALUES"),
        ("pip sync", "_UV_VALUES"),
        ("add", "_UV_PROJECT_VALUES"),
        ("tool install", "_UV_PROJECT_VALUES"),
        ("tool run", "_UV_PROJECT_VALUES"),
        ("run", "_UV_RUN_VALUES"),
    ],
)
def test_option_tables_match_uv(words: str, table: str) -> None:
    command = [_tool("uv"), *words.split(), "--help"]
    text = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    switches: set[str] = set()
    values: set[str] = set()
    for line in text.splitlines():
        option = re.match(r"^\s+((?:-\w, )?--[\w-]+|-\w)( \[?<)?", line)
        if option:
            (values if option.group(2) else switches).update(option.group(1).split(", "))
    assert len(switches) > 20 and len(values) > 20
    assert not getattr(install_commands, table) & (switches - values)
    if words.endswith("run"):  # The switches are used for runners only.
        assert not install_commands._UV_FLAGS & values


def test_password_in_an_address_is_not_repeated() -> None:
    found = _look("pip install git+https://user:not-a-secret@files.example.invalid/a/b")
    assert "not-a-secret" not in found.sources[0].text


@pytest.mark.parametrize(
    "command",
    [
        "uvx --unknown-option system x",
        "npx --unknown-option x",
        "npx --unknown-option 3 x",
        "pnpm dlx --unknown-option 3 x",
        "pipx run --unknown-option 3 x",
        "uv run --unknown-option managed --with x a.py",
    ],
)
def test_option_that_may_hide_the_tool_is_denied(command: str) -> None:
    assert "--unknown-option" in _look(command).denials[0]


def test_deep_nesting_is_denied() -> None:
    command = "pip install x"
    for _ in range(8):
        command = f"eval {command}"
    assert "nested too deeply" in _look(command).denials[0]


def test_name_in_a_variable_is_noted() -> None:
    found = _look('pip install "$NAME"')
    assert not found.packages and "not checked" in found.notes[0]


# --- S163 AC-1, AC-3, AC-4 ---


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("npx x --flag y", ["x"]),
        ("npx -y x@1.2.3 y", ["x"]),
        ("npx -p a -p b tool y", ["a", "b"]),
        ("npx --package=a -c 'npm install b'", ["b", "a"]),
        ("npx --color always x y", ["x"]),
        ("npx --color x y", ["x"]),
        ("npm exec --color x y", ["x"]),
        ("npx --yes null x y", ["x"]),
        ("npx --yes always y", ["always"]),
        ("npx --force null y", ["null"]),
        ("uv run -m --with x y", ["x"]),
        ("uvx --no-binary x", ["x"]),
        ("pnpm dlx -c x", ["x"]),
        ("pipx run --python-args=-I x", ["x"]),
        ("npx --fetch-retries 3 x y", ["x"]),
        ("npx --yes --audit-level high x y", ["x"]),
        ("npx --yes true x y", ["x"]),
        ("npx -yq x y", ["x"]),
        ("uvx --python-preference system x y", ["x"]),
        ("uv run --python-preference managed --with a b.py", ["a"]),
        ("uv run --no-sync --all-extras pytest", []),
        ("uv tool install x --with-executables-from a", ["a", "x"]),
        ("pipx run tool.py", []),
        ("npx @scope/x y", ["@scope/x"]),
        ("bunx --bun x y", ["x"]),
        ("bun x x y", ["x"]),
        ("npm exec x -- --flag y", ["x"]),
        ("npm exec --package=a -- tool y", ["a"]),
        ("pnpm dlx x y", ["x"]),
        ("pnpm --package=a dlx tool", ["a"]),
        ("pnpx x y", ["x"]),
        ("yarn dlx -p a tool y", ["a"]),
        ("npm create x@latest app", ["create-x"]),
        ("npm init @scope app", ["@scope/create"]),
        ("yarn create @scope/x app", ["@scope/create-x"]),
        ("npm install a@npm:b@1.0.0", ["b"]),
        ("uvx x --flag y", ["x"]),
        ("uvx --from a tool y", ["a"]),
        ("uvx --with b,c x y", ["b", "c", "x"]),
        ("uvx -p 3.12 x@1.0 y", ["x"]),
        ("uv tool run x y", ["x"]),
        ("uvx python -m pip install x", ["x"]),
        ("uv run --with a script.py y", ["a"]),
        ("uv run --with a -- pip install x", ["a", "x"]),
        ("pipx run x y", ["x"]),
        ("pipx run --spec a tool y", ["a"]),
    ],
)
def test_runner_packages(command: str, expected: list[str]) -> None:
    assert _names(command) == expected


@pytest.mark.parametrize(
    "command",
    [
        "npx skills add a/b",
        "npx -y skills@latest add a/b",
        "npx --package=skills skills add a/b",
        "bunx skills add a/b",
        "bun x skills add a/b",
        "npm exec skills -- add a/b",
        "npm exec --package=skills -- skills add a/b",
        "pnpm dlx skills add a/b",
        "yarn dlx skills add a/b",
        "bun add skills",
        "bun install skills",
        "npm install -g skills",
        "npm install x@npm:skills@1.0.0",
        "npx x@npm:skills",
        "npx add-skill a/b",
        "uvx skills add a/b",
        "uvx --from skills tool",
        "uv tool run skills add a/b",
        "uv run --with skills tool",
        "pipx run skills add a/b",
        "skills add a/b",
        "bash -c 'npx skills add a/b'",
    ],
)
def test_skill_installer_is_denied_with_the_steps(command: str) -> None:
    denials = _look(command).denials
    assert len(denials) == 1
    for step in ("pinned commit", "owb security scan", "every script", "their own terminal"):
        assert step in denials[0]


@pytest.mark.parametrize(
    ("command", "location"),
    [
        ("npm install git+https://github.com/A/b.git#main", "github.com/a/b"),
        ("npm install a/b", "github.com/a/b"),
        ("npm install a/b#main", "github.com/a/b"),
        ("npm install github:a/b", "github.com/a/b"),
        ("npm install gitlab:a/b", "gitlab.com/a/b"),
        ("npm install x@github:a/b", "github.com/a/b"),
        ("npm install x@a/b", "github.com/a/b"),
        ("npm install git@github.com:a/b.git", "github.com/a/b"),
        ("npm install https://files.example.invalid/x.tgz", ""),
        ("npx a/b", "github.com/a/b"),
        ("npx github:a/b", "github.com/a/b"),
        ("uvx git+https://github.com/a/b", "github.com/a/b"),
        ("uvx --from git+https://github.com/a/b@v1 tool", "github.com/a/b"),
        ("pip install git+ssh://git@github.com/a/b.git@v1#egg=x", "github.com/a/b"),
        ("pip install 'x @ git+https://github.com/a/b'", "github.com/a/b"),
        ("pip install -e git+https://github.com/a/b", "github.com/a/b"),
        ("pip install --editable=git+https://github.com/a/b", "github.com/a/b"),
        ("pip install https://github.com/a/b/archive/main.zip", ""),
        (
            "pip install git+https://github.com@files.example.invalid/a/b",
            "files.example.invalid/a/b",
        ),
        ("pip install git+https://github.com/a/b/../../c/d", ""),
        ("cargo install --git https://github.com/a/b", "github.com/a/b"),
        ("npm install 'https://files.example.invalid\\@github.com/a/b'", ""),
        ("npm install git+https://github.com:8443/a/b", ""),
        ("npm install git+http://github.com/a/b", ""),
        ("npm install git+https://github.com/a/\u212ab", ""),
    ],
)
def test_repository_and_url_sources_are_reported(command: str, location: str) -> None:
    found = _look(command)
    assert [s.location for s in found.sources] == [location]
    assert found.packages == []


def test_only_listed_sources_pass(gate, monkeypatch: pytest.MonkeyPatch) -> None:
    sources = gate.inspect_command("npm install a/b github:a/bc c/d").sources
    assert len(gate.source_issues(sources)) == 3
    monkeypatch.setattr(gate, "FIRST_PARTY_SOURCES", frozenset({"github.com/A/b"}))
    assert [i.split("]")[0] for i in gate.source_issues(sources)] == ["[github:a/bc", "[c/d"]


# --- S163 AC-5 ---


@pytest.mark.parametrize("folder", [".claude", ".codex", ".cursor", ".gemini", ".agents"])
@pytest.mark.parametrize(
    "command",
    [
        "git clone https://github.com/a/b ~/{f}/skills/b",
        "git clone --depth 1 https://github.com/a/b $HOME/{f}/skills",
        "cd ~/{f}/skills && git clone https://github.com/a/b",
        "git -C ~/{f}/skills clone https://github.com/a/b.git",
        "curl -o ~/{f}/skills/a/SKILL.md https://files.example.invalid/a",
        "curl -fsSLo ~/{f}/skills/a/SKILL.md https://files.example.invalid/a",
        "curl https://files.example.invalid/a > ~/{f}/skills/a/SKILL.md",
        "cd ~/{f}/skills/a; curl -O https://files.example.invalid/SKILL.md",
        "wget -O ~/{f}/skills/a/SKILL.md https://files.example.invalid/a",
        "wget -P ~/{f}/skills/a https://files.example.invalid/a",
        "gh repo clone a/b ~/{f}/skills/b",
        "cd ~/{f}/skills && gh repo clone a/b -- --depth 1",
        "curl -Lo ~/{f}/skills/a https://files.example.invalid/a",
        "curl -so ~/{f}/skills/a https://files.example.invalid/a",
        "curl -sLo$HOME/{f}/skills/a https://files.example.invalid/a",
        "wget -qO ~/{f}/skills/a https://files.example.invalid/a",
        "wget -qP ~/{f}/skills https://files.example.invalid/a",
        "tar xf /tmp/a.tar --directory ~/{f}/skills",
        "cp -r /tmp/a ~/{f}/skills/",
        "cp -r /tmp/skills ~/{f}",
        "cp -t ~/{f}/skills /tmp/a",
        "mv /tmp/a ~/{f}/skills/a",
        "rsync -a /tmp/a/ ~/{f}/skills/a/",
        "ln -s /tmp/a ~/{f}/skills/a",
        "tar xzf /tmp/a.tgz -C ~/{f}/skills",
        "cp -r /tmp/a ~/x/../{f}/skills/a",
        "cp -r /tmp/a {f}/skills/a",
        "bash -c 'cp -r /tmp/a ~/{f}/skills/a'",
    ],
)
def test_writing_into_a_skill_folder_is_denied(command: str, folder: str) -> None:
    assert "skill folder" in _look(command.replace("{f}", folder)).denials[0]


@pytest.mark.parametrize(
    "command",
    [
        "git clone https://github.com/a/b /tmp/review/b",
        "git clone https://github.com/a/skills",
        "cp -r ~/.claude/skills/a /tmp/backup",
        "cp ~/.claude/skills/a/SKILL.md ~/.claude/skills/a/SKILL.md.bak",
        "ls ~/.claude/skills",
        "cd ~/.claude/skills && git status",
        "cd ~/.claude/skills/a && wget -qO- https://files.example.invalid/a",
        "cd ~/.claude/skills/a && unzip -l /tmp/a.zip",
        "cp a.txt ~/.claude/settings.json",
        "cp a.txt docs/skills/a.txt",
        "curl -o /tmp/a https://files.example.invalid/a",
        "tar czf /tmp/a.tgz -C ~/.claude/skills a",
    ],
)
def test_other_copies_and_downloads_pass(command: str) -> None:
    assert _look(command).denials == []


# --- S163 AC-2 ---


def _iso(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def test_tool_in_the_project_needs_no_network(gate, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_fetch_json", lambda url: pytest.fail(f"asked {url}"))
    deeper = tmp_path / "src"
    (tmp_path / "node_modules" / ".bin").mkdir(parents=True)
    deeper.mkdir()
    (tmp_path / "node_modules" / ".bin" / "eslint").write_text("")
    entry = {"version": "3.1.0", "resolved": "https://registry.npmjs.org/prettier/-/p.tgz"}
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/prettier": entry}})
    )
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "ruff"\nversion = "0.5.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )

    def local(command: str) -> bool:
        spec = gate.inspect_command(command, str(deeper)).packages[0]
        return gate.is_in_project(spec)

    for command in ("npx eslint .", "bunx eslint", "npm exec eslint", "npx prettier@3.1.0 ."):
        assert local(command), command
        assert gate.check_packages(gate.inspect_command(command, str(deeper)).packages) == []
    assert local("uvx ruff@0.5.0 check") and local("uvx ruff==0.5.0 check")
    for command in (
        "npx eslint@9.0.0",
        "npx eslint2",
        "npx prettier@3.1.1",
        "npx prettier",
        "pnpm dlx eslint",
        "uvx ruff",
        "uvx ruff@0.5.1",
        "npm install eslint",
        "cd /tmp && npx eslint",
        'cd "$X" && npx eslint',
    ):
        assert not local(command), command


def test_uvx_pass_is_remembered_for_a_day(gate, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    asked: list[str] = []

    def fetch(url: str, days: int = 30) -> dict:
        asked.append(url)
        return {
            "info": {"version": "1.0", "license_expression": "MIT"},
            "releases": {"1.0": [{"upload_time_iso_8601": _iso(days)}]},
        }

    monkeypatch.setattr(gate, "_fetch_json", fetch)
    uvx = gate.inspect_command("uvx x").packages
    assert gate.check_packages(uvx) == [] and gate.check_packages(uvx) == []
    assert len(asked) == 1
    gate.check_packages(gate.inspect_command("uvx x@1.0").packages)
    gate.check_packages(gate.inspect_command("uv add x").packages)
    assert len(asked) == 3
    later = time.time() + gate.CACHE_SECONDS + 1
    monkeypatch.setattr(gate.time, "time", lambda: later)
    gate.check_packages(uvx)
    assert len(asked) == 4


def test_refused_uvx_tool_is_not_remembered(gate, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    fresh = {
        "info": {"version": "1.0", "license_expression": "MIT"},
        "releases": {"1.0": [{"upload_time_iso_8601": _iso(1)}]},
    }
    monkeypatch.setattr(gate, "_fetch_json", lambda url: fresh)
    for _ in range(2):
        assert "quarantine" in gate.check_packages(gate.inspect_command("uvx x").packages)[0]


def test_slow_registry_is_denied_in_time(gate, monkeypatch) -> None:
    monkeypatch.setattr(gate, "CHECK_SECONDS", 0.2)
    monkeypatch.setattr(gate, "_fetch_json", lambda url: time.sleep(1.5))
    start = time.monotonic()
    issues = gate.check_packages(gate.inspect_command("pip install a b c").packages)
    assert time.monotonic() - start < 1
    assert len(issues) == 3 and "longer than" in issues[0]


def test_long_commands_are_read_quickly() -> None:
    for text in ("a;" * 50_000, "$(" * 50_000, "`" * 100_000, "'a' " * 40_000, "((" * 50_000):
        start = time.monotonic()
        _look(text)
        assert time.monotonic() - start < 5, text[:10]


# --- S157 AC-5: the hook as people install it ---


def _run_hook(folder: Path, command: str, **extra: str) -> tuple[dict, str]:
    result = subprocess.run(
        [os.environ.get("OWB_HOOK_PYTHON", sys.executable), "-I", str(HOOK)],
        input=json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(folder)}
        ),
        capture_output=True,
        text=True,
        cwd=folder,
        env={**os.environ, **extra},
        timeout=60,
        check=True,
    )
    return json.loads(result.stdout) if result.stdout else {}, result.stderr


def test_hook_contains_the_current_parser() -> None:
    build = _load("build_dependency_gate", ROOT / "scripts" / "build_dependency_gate.py")
    hook = HOOK.read_text(encoding="utf-8")
    source = build.MODULE.read_text(encoding="utf-8")
    assert build.build(hook, source) == hook
    assert build.build(hook, source + "\nCHANGED = 1\n") != hook
    assert "claude code" not in source.lower()


def test_hook_works_alone_from_an_empty_folder(tmp_path: Path) -> None:
    for command in ("npx skills add a/b", "npm install a/b", "pip install -r gone.txt"):
        answer, _ = _run_hook(tmp_path, command)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny", command
    assert _run_hook(tmp_path, "echo pip install x") == ({}, "")
    answer, message = _run_hook(tmp_path, "echo 'open")
    assert not answer and "could not be read" in message


def test_failure_inside_the_gate_is_a_denial(gate, monkeypatch, capsys) -> None:
    import io

    def fail(*args: object) -> None:
        raise RuntimeError("broken")

    monkeypatch.setattr(gate, "inspect_command", fail)
    for command in ("pip install x", "bun a x", "ls"):
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}})
        monkeypatch.setattr("sys.stdin", io.StringIO(payload))
        assert gate.main() == 0
        assert "gate failed" in capsys.readouterr().out


def test_whole_run_is_limited(gate, monkeypatch, capsys) -> None:
    import io

    monkeypatch.setattr(gate, "TOTAL_SECONDS", 1)
    monkeypatch.setattr(gate, "inspect_command", lambda *a: time.sleep(5))
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}})
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    start = time.monotonic()
    gate.main()
    assert time.monotonic() - start < 3
    assert "not finished after 1 seconds" in capsys.readouterr().out


@pytest.mark.parametrize(
    "command",
    [
        "pip install --index-url https://files.example.invalid/simple x",
        "pip install -ihttps://files.example.invalid/simple x",
        "pip install --find-links=https://files.example.invalid/ x",
        "pip install --index-url http://pypi.org/simple x",
        "uv add --index name=https://files.example.invalid/simple x",
        "uvx --index-url https://files.example.invalid/simple x",
        "PIP_INDEX_URL=https://files.example.invalid pip install x",
        "env UV_DEFAULT_INDEX=https://files.example.invalid uv add x",
        "export PIP_EXTRA_INDEX_URL=https://files.example.invalid; pip install x",
        "npm install --registry=https://files.example.invalid x",
        "npm install --registry https://registry.npmjs.org.example.invalid/ x",
        "npm install --registry https://registry.npmjs.org@files.example.invalid x",
        "npm --@a:registry=https://files.example.invalid install @a/x",
        "npm_config_registry=https://files.example.invalid npx x",
        "npx --registry https://files.example.invalid x",
        "pipx install --pip-args='--index-url https://files.example.invalid/simple' x",
        "pipx run --pip-args '--extra-index-url=https://files.example.invalid/simple' x",
    ],
)
def test_other_package_index_is_denied(gate, command: str) -> None:
    assert len(gate.index_issues(gate.inspect_command(command).indexes)) == 1


def test_known_or_unused_package_index_passes(gate) -> None:
    for command in (
        "pip install -i https://pypi.org/simple/ x",
        "pip install --find-links ./wheels x",
        "npm install --registry https://registry.npmjs.org x",
        "export PIP_INDEX_URL=https://files.example.invalid",
        "PIP_INDEX_URL=https://files.example.invalid pip list",
    ):
        assert gate.index_issues(gate.inspect_command(command).indexes) == [], command


# --- S163 AC-6: npm ---

# The shape of a reply from registry.npmjs.org, cut down to the fields in use.
NPM_REPLY = {
    "_id": "is-odd",
    "name": "is-odd",
    "dist-tags": {"latest": "3.0.1"},
    "versions": {
        "3.0.0": {"name": "is-odd", "version": "3.0.0", "license": "MIT"},
        "3.0.1": {"name": "is-odd", "version": "3.0.1", "license": "MIT"},
    },
    "time": {
        "created": "2015-02-24T06:26:49.837Z",
        "modified": "2022-06-19T02:41:15.327Z",
        "3.0.0": "2018-05-31T19:52:47.612Z",
        "3.0.1": "2018-05-31T19:53:51.301Z",
    },
    "license": "MIT",
}


def test_npx_package_gets_the_registry_checks(gate, monkeypatch) -> None:
    monkeypatch.setattr(gate, "_fetch_json", lambda url: NPM_REPLY)
    assert gate.check_packages(gate.inspect_command("npx is-odd@3.0.1 3").packages) == []
    issues = gate.check_packages(gate.inspect_command("npx is-odd@9.9.9 3").packages)
    assert "no version" in issues[0]


@pytest.mark.skipif(not os.environ.get("OWB_LIVE_REGISTRY"), reason="uses the npm registry")
def test_npx_against_the_live_registry(tmp_path: Path) -> None:
    assert _run_hook(tmp_path, "npx is-odd@3.0.1 3")[0] == {}
    answer, _ = _run_hook(tmp_path, "npx is-odd@9.9.9 3")
    assert "no version" in answer["hookSpecificOutput"]["permissionDecisionReason"]
