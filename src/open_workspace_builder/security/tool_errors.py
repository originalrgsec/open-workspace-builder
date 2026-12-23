"""Short, printable reasons for a failed external tool (OWB-S162)."""

from __future__ import annotations


def one_line(text: object, limit: int = 300) -> str:
    """Return *text* as one printable line of at most *limit* characters."""
    printable = "".join(c if c.isprintable() else " " for c in str(text))
    line = " ".join(printable.split())
    return line if len(line) <= limit else line[: limit - 3] + "..."


def failure_reason(returncode: int, stderr: object) -> str:
    """Describe a failed run by its exit code and the last line of *stderr*."""
    lines = [line for line in str(stderr or "").splitlines() if line.strip()]
    detail = f": {one_line(lines[-1])}" if lines else ""
    return f"exit code {returncode}{detail}"
