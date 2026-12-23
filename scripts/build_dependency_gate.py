#!/usr/bin/env python3
"""Copy the install-command parser into the dependency-gate hook.

The hook has to work as one file with nothing installed, so it carries a copy
of ``security/install_commands.py``. Run this after changing that module:

    uv run python scripts/build_dependency_gate.py

``--check`` changes nothing and fails if the copy is out of date.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "src" / "open_workspace_builder"
MODULE = PACKAGE / "security" / "install_commands.py"
HOOK = PACKAGE / "vendor" / "ecc" / "hooks" / "dependency-gate.py"
BEGIN = (
    "# --- BEGIN GENERATED: copy of open_workspace_builder/security/install_commands.py ---\n"
    "# Do not edit here. Change that file, then run scripts/build_dependency_gate.py.\n"
)
END = "# --- END GENERATED ---\n"


def module_body(source: str) -> str:
    """The module without its docstring and ``__future__`` import."""
    future = next(
        node
        for node in ast.parse(source).body
        if isinstance(node, ast.ImportFrom) and node.module == "__future__"
    )
    return "".join(source.splitlines(keepends=True)[future.end_lineno :]).strip("\n") + "\n"


def build(hook: str, source: str) -> str:
    """Return the hook text with its generated part replaced."""
    before, rest = hook.split(BEGIN)
    _, after = rest.split(END)
    return f"{before}{BEGIN}\n{module_body(source)}\n\n{END}{after}"


def main(argv: list[str]) -> int:
    current = HOOK.read_text(encoding="utf-8")
    wanted = build(current, MODULE.read_text(encoding="utf-8"))
    if current == wanted:
        return 0
    if "--check" in argv:
        print("dependency-gate.py is out of date: run scripts/build_dependency_gate.py")
        return 1
    HOOK.write_text(wanted, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
