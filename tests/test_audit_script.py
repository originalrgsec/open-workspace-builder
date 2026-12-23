"""Tests for vault-audit script bug fixes."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

AUDIT_SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "open_workspace_builder"
    / "content"
    / "skills"
    / "vault-audit"
    / "scripts"
    / "audit.sh"
)


@pytest.fixture
def vault(tmp_path: Path) -> Path:
    """Create a minimal valid vault structure for audit testing."""
    vault_root = tmp_path / "vault"
    vault_root.mkdir()

    # Required structural files
    (vault_root / "_bootstrap.md").write_text("# Bootstrap\n## Project Manifest\n### Work\n")
    (vault_root / "_index.md").write_text("# Vault Index\n")
    (vault_root / "projects").mkdir()
    (vault_root / "projects" / "_index.md").write_text("# Projects\nFoo\n")
    (vault_root / "projects" / "Work").mkdir()
    (vault_root / "projects" / "Work" / "_index.md").write_text("# Work\n")
    (vault_root / "decisions").mkdir()
    (vault_root / "decisions" / "_index.md").write_text("# Decisions\n")
    (vault_root / "research").mkdir()
    (vault_root / "research" / "_index.md").write_text("# Research\n")
    (vault_root / "code").mkdir()
    (vault_root / "code" / "_index.md").write_text("# Code\n")
    (vault_root / "business").mkdir()
    (vault_root / "business" / "_index.md").write_text("# Business\n")
    (vault_root / "self").mkdir()
    (vault_root / "self" / "_index.md").write_text("# Self\n")

    return vault_root


def _run_audit(vault_path: Path) -> subprocess.CompletedProcess[str]:
    """Run audit.sh against the given vault path."""
    return subprocess.run(
        ["bash", str(AUDIT_SCRIPT), str(vault_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestBug1DynamicTierDetection:
    """Bug 1: Hardcoded tier names replaced with dynamic glob."""

    def test_custom_tier_detected(self, vault: Path) -> None:
        """A non-default tier name should be picked up by the audit."""
        # Create a custom tier with proper structure
        custom_tier = vault / "projects" / "CustomTier"
        custom_tier.mkdir()
        (custom_tier / "_index.md").write_text("# CustomTier\n")
        (custom_tier / "status.md").write_text("---\nlast-updated: 2026-01-01\n---\n")

        result = _run_audit(vault)
        # Should not report missing tier index for CustomTier
        assert "Missing tier index: projects/CustomTier/_index.md" not in result.stdout

    def test_missing_index_for_custom_tier_flagged(self, vault: Path) -> None:
        """A custom tier without _index.md should be flagged."""
        custom_tier = vault / "projects" / "MyTier"
        custom_tier.mkdir()

        result = _run_audit(vault)
        assert "Missing tier index: projects/MyTier/_index.md" in result.stdout

    def test_no_hardcoded_tiers(self) -> None:
        """Verify the hardcoded tier loop is gone from the script."""
        script_content = AUDIT_SCRIPT.read_text(encoding="utf-8")
        assert "for tier in Personal Volcanix Claude" not in script_content
        assert 'for tier_dir in "$PROJECTS_DIR"/*/' in script_content


class TestBug2NestedPathFallback:
    """Bug 2: Fallback to Claude Context/Obsidian/ for bootstrap and index."""

    def test_nested_bootstrap_detected(self, vault: Path) -> None:
        """When _bootstrap.md is at Claude Context/Obsidian/, it should be found."""
        # Remove root-level bootstrap
        (vault / "_bootstrap.md").unlink()

        # Place it nested
        nested = vault / "Claude Context" / "Obsidian"
        nested.mkdir(parents=True)
        (nested / "_bootstrap.md").write_text("# Bootstrap\n")

        result = _run_audit(vault)
        assert "_bootstrap.md is missing" not in result.stdout

    def test_nested_projects_index_detected(self, vault: Path) -> None:
        """When projects/_index.md is nested, bootstrap check still works."""
        # Remove root-level bootstrap to test the elif branch
        # Keep bootstrap at root, move projects index nested
        (vault / "projects" / "_index.md").unlink()

        nested = vault / "Claude Context" / "Obsidian" / "projects"
        nested.mkdir(parents=True)
        (nested / "_index.md").write_text("# Projects\n")

        result = _run_audit(vault)
        # The check-3 bootstrap consistency should not report missing projects/_index.md
        assert "projects/_index.md is missing" not in result.stdout

    def test_required_files_nested_fallback(self, vault: Path) -> None:
        """Check 6 should find required files at nested location."""
        # Move _bootstrap.md to nested location
        (vault / "_bootstrap.md").unlink()
        nested = vault / "Claude Context" / "Obsidian"
        nested.mkdir(parents=True)
        (nested / "_bootstrap.md").write_text("# Bootstrap\n")

        result = _run_audit(vault)
        assert "Missing required file: _bootstrap.md" not in result.stdout


class TestBug3IndexNamingDrift:
    """Bug 3: index.md (without underscore) detected as naming convention issue."""

    def test_index_without_underscore_flagged(self, vault: Path) -> None:
        """index.md in a project dir should be warned about."""
        project_dir = vault / "projects" / "SomeTier" / "my-project"
        project_dir.mkdir(parents=True)
        (project_dir / "index.md").write_text("# My Project\n")
        # Also add tier _index.md so tier check doesn't mask it
        (vault / "projects" / "SomeTier" / "_index.md").write_text("# SomeTier\nmy-project\n")
        (project_dir / "status.md").write_text("---\nlast-updated: 2026-01-01\n---\n")

        result = _run_audit(vault)
        assert "Naming convention" in result.stdout
        assert "index.md" in result.stdout
        assert "_index.md" in result.stdout

    def test_underscore_index_not_flagged(self, vault: Path) -> None:
        """_index.md should not trigger the naming drift warning."""
        project_dir = vault / "projects" / "TestTier" / "good-project"
        project_dir.mkdir(parents=True)
        (project_dir / "_index.md").write_text("# Good Project\n")
        (vault / "projects" / "TestTier" / "_index.md").write_text("# TestTier\ngood-project\n")
        (project_dir / "status.md").write_text("---\nlast-updated: 2026-01-01\n---\n")

        result = _run_audit(vault)
        assert "Naming convention" not in result.stdout


def _add_project(vault: Path, tier: str, name: str, index_line: str) -> Path:
    project = vault / "projects" / tier / name
    project.mkdir(parents=True)
    (project / "_index.md").write_text(f"# {name}\n")
    (project / "status.md").write_text("---\nlast-updated: 2026-01-01\n---\n")
    with (vault / "projects" / tier / "_index.md").open("a") as index:
        index.write(index_line + "\n")
    return project


class TestChecksFindProblems:
    """Issue #18: with BSD grep these checks reported nothing."""

    def test_clean_vault_passes(self, vault: Path) -> None:
        _add_project(vault, "Work", "app", "- [[projects/Work/app/_index|App]]")
        result = _run_audit(vault)
        assert result.returncode == 0, result.stdout
        assert "RESULT: PASS" in result.stdout
        assert result.stderr == ""

    @pytest.mark.parametrize(
        ("text", "issue"),
        [
            ("[[no-such-note]]", "Broken link in note.md -> [[no-such-note]]"),
            ("| [[no-such-note\\|x]] |", "Broken link in note.md -> [[no-such-note]]"),
            ("a [[_index]] b [[no-such-note]]", "Broken link in note.md -> [[no-such-note]]"),
            ("[[code/_index#Nope]]", "Anchor not found in note.md"),
            ("[[research/inbox/_index]]", "Stale inbox wiki link in note.md"),
        ],
    )
    def test_bad_link_fails(self, vault: Path, text: str, issue: str) -> None:
        (vault / "note.md").write_text(text + "\n")
        result = _run_audit(vault)
        assert result.returncode == 1
        assert issue in result.stdout

    @pytest.mark.parametrize(
        "text",
        [
            "[[code/_index#code]] and [[code/_index#Vault#Code]]",
            "| [[code/_index\\|Code]] |",
            "`[[not-a-link]]`",
            "```bash\n[[ -d $X ]]\n```",
            "<!-- [[not-a-link]]\n[[nor-this]] -->",
            "[[projects/Work/app/stories/S1-later]]",
            "[[code/_index#^block]]",
        ],
    )
    def test_good_link_passes(self, vault: Path, text: str) -> None:
        (vault / "note.md").write_text(text + "\n")
        result = _run_audit(vault)
        assert result.returncode == 0, result.stdout

    def test_name_inside_another_name_is_not_listed(self, vault: Path) -> None:
        _add_project(vault, "Work", "app", "")
        _add_project(vault, "Work", "app-archived", "- [[projects/Work/app-archived/_index|Old]]")
        result = _run_audit(vault)
        assert result.returncode == 1
        assert "Project folder 'Work/app' exists on disk but is not linked" in result.stdout
        assert "Issues:   1\n" in result.stdout

    def test_listed_project_without_folder(self, vault: Path) -> None:
        _add_project(vault, "Work", "app", "- [[projects/Work/app/_index]] [[projects/Work/gone]]")
        result = _run_audit(vault)
        assert result.returncode == 1
        assert "Project 'Work/gone' listed in index but folder missing" in result.stdout

    def test_bootstrap_tier_without_index_warns(self, vault: Path) -> None:
        _add_project(vault, "Work", "app", "- [[projects/Work/app/_index]]")
        (vault / "_bootstrap.md").write_text(
            "# B\n## Project Manifest\n### Work (clients)\n| Project |\n|---|\n| app |\n"
            "### Gone\n## Other\n### Not a tier\n"
        )
        result = _run_audit(vault)
        assert "Tier 'Gone'" in result.stdout
        assert "Warnings: 1\n" in result.stdout

    def test_new_workspace_passes(self, tmp_path: Path, content_root: Path) -> None:
        from open_workspace_builder.config import Config
        from open_workspace_builder.engine.builder import WorkspaceBuilder

        WorkspaceBuilder(Config(), content_root).build(tmp_path / "ws")
        result = _run_audit(tmp_path / "ws" / "Obsidian")
        assert result.returncode == 0, result.stdout


class TestAuditThatCannotRun:
    """Issue #18: an audit that could not run printed RESULT: PASS."""

    @staticmethod
    def _run(vault: Path, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(AUDIT_SCRIPT), str(vault)],
            capture_output=True,
            text=True,
            timeout=30,
            env={**os.environ, **env},
        )

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
    def test_unwritable_temp_folder(self, vault: Path, tmp_path: Path) -> None:
        locked = tmp_path / "locked"
        locked.mkdir(mode=0o500)
        result = self._run(vault, TMPDIR=str(locked))
        assert result.returncode == 2
        assert "PASS" not in result.stdout
        assert f"Cannot create a temporary folder in {locked}" in result.stdout

    def test_missing_temp_folder(self, vault: Path, tmp_path: Path) -> None:
        result = self._run(vault, TMPDIR=str(tmp_path / "none"))
        assert result.returncode == 2
        assert "PASS" not in result.stdout

    def test_temp_files_go_under_tmpdir_and_are_removed(self, vault: Path, tmp_path: Path) -> None:
        temp = tmp_path / "temp"
        temp.mkdir()
        log = tmp_path / "log"
        tools = tmp_path / "tools"
        tools.mkdir()
        real = shutil.which("mktemp")
        (tools / "mktemp").write_text(f'#!/bin/sh\n{real} "$@" | tee "{log}"\n')
        (tools / "mktemp").chmod(0o755)
        result = self._run(vault, TMPDIR=str(temp), PATH=f"{tools}:{os.environ['PATH']}")
        assert result.returncode == 0, result.stdout
        assert Path(log.read_text().strip()).parent == temp
        assert list(temp.iterdir()) == []

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
    @pytest.mark.parametrize("name", ["code/_index.md", "code", "projects", "_bootstrap.md"])
    def test_unreadable_path(self, vault: Path, name: str) -> None:
        path = vault / name
        mode = path.stat().st_mode
        path.chmod(0)
        try:
            result = _run_audit(vault)
        finally:
            path.chmod(mode)
        assert result.returncode == 2, result.stdout
        assert "RESULT: INCOMPLETE" in result.stdout

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
    def test_unreadable_folder_is_the_only_error(self, vault: Path) -> None:
        """The rest of the vault is still checked, by name as well."""
        (vault / "code/deep").mkdir()
        (vault / "code/deep/target.md").write_text("x\n")
        (vault / "note.md").write_text("[[target]] [[no-such-note]]\n")
        (vault / "private").mkdir(mode=0)
        try:
            result = _run_audit(vault)
        finally:
            (vault / "private").chmod(0o700)
        assert result.returncode == 2
        assert "Could not search" not in result.stdout
        assert "Issues:   1\n" in result.stdout

    @pytest.mark.parametrize("tool", ["awk", "find", "grep", "sed", "sort"])
    def test_failing_tool(self, vault: Path, tmp_path: Path, tool: str) -> None:
        _add_project(vault, "Work", "app", "- [[projects/Work/app/_index]] [[elsewhere]]")
        tools = tmp_path / "tools"
        tools.mkdir()
        (tools / tool).write_text("#!/bin/sh\nexit 2\n")
        (tools / tool).chmod(0o755)
        result = self._run(vault, PATH=f"{tools}:{os.environ['PATH']}")
        assert result.returncode == 2, result.stdout
        assert "PASS" not in result.stdout

    def test_vault_without_notes(self, tmp_path: Path) -> None:
        result = _run_audit(tmp_path)
        assert result.returncode == 2
        assert "nothing to audit" in result.stdout

    def test_no_gnu_only_grep(self) -> None:
        code = [
            line
            for line in AUDIT_SCRIPT.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        ]
        assert not any("grep -P" in line or "grep -oP" in line for line in code)


class TestSymlinks:
    """`[[ -d ]]` follows a link and plain `find` does not, so these were skipped."""

    @staticmethod
    def _move_out(vault: Path, name: str) -> Path:
        outside = vault.parent / "outside"
        (vault / name).rename(outside)
        (vault / name).symlink_to(outside)
        return outside

    @pytest.mark.parametrize("name", ["projects", "projects/Work"])
    def test_symlinked_projects_are_checked(self, vault: Path, name: str) -> None:
        project = _add_project(vault, "Work", "app", "- [[projects/Work/app/_index]]")
        (project / "status.md").write_text("no date\n[[no-such-note]]\n")
        (project / "sub").mkdir()
        (project / "index.md").write_text("x\n")
        self._move_out(vault, name)
        result = _run_audit(vault)
        assert result.returncode == 1, result.stdout
        assert "Broken link in projects/Work/app/status.md" in result.stdout
        assert "Missing last-updated in projects/Work/app/status.md" in result.stdout
        assert "projects/Work/app/index.md' should be renamed" in result.stdout

    def test_symlinked_project_needs_status(self, vault: Path) -> None:
        project = _add_project(vault, "Work", "app", "- [[projects/Work/app/_index]]")
        (project / "status.md").unlink()
        self._move_out(vault, "projects/Work/app")
        result = _run_audit(vault)
        assert result.returncode == 1
        assert "Missing status.md in projects/Work/app" in result.stdout

    def test_symlinked_research_is_checked(self, vault: Path) -> None:
        (vault / "research/processed").mkdir()
        (vault / "research/processed/n.md").write_text("no field\n")
        self._move_out(vault, "research/processed")
        result = _run_audit(vault)
        assert result.returncode == 1
        assert "Missing projects: field in research/processed/n.md" in result.stdout

    def test_symlinked_vault_and_clean_folder_pass(self, vault: Path, tmp_path: Path) -> None:
        self._move_out(vault, "code")
        (tmp_path / "link").symlink_to(vault)
        result = _run_audit(tmp_path / "link")
        assert result.returncode == 0, result.stdout

    @pytest.mark.parametrize("target", ["..", ".", "self", "../research", "../.."])
    def test_loop_or_dead_link_is_incomplete(self, vault: Path, target: str) -> None:
        (vault / "code/self").symlink_to(target)
        if target == "../research":  # a loop through two links
            (vault / "research/back").symlink_to("../code")
        result = _run_audit(vault)
        assert result.returncode == 2, result.stdout
        # GNU find names a loop on stderr; with BSD find the script does it.
        assert "code/self" in result.stdout + result.stderr


class TestBootstrapProjects:
    """Issue #18: projects in _bootstrap.md are compared with the project indexes."""

    @staticmethod
    def _bootstrap(vault: Path, *rows: str, after: str = "") -> subprocess.CompletedProcess[str]:
        table = ["| Project | Phase | Next Action |", "|---|---|---|", *rows]
        (vault / "_bootstrap.md").write_text(
            "\n".join(["# B", "## Project Manifest", "### Work", "", *table, "", after, ""])
        )
        return _run_audit(vault)

    @pytest.mark.parametrize("text", ["x\n", "## Project Manifest\n", "### Work\n", ""])
    def test_no_tiers_is_incomplete(self, vault: Path, text: str) -> None:
        (vault / "_bootstrap.md").write_text(text)
        result = _run_audit(vault)
        assert result.returncode == 2, result.stdout
        assert "_bootstrap.md names no tier" in result.stdout
        assert "Bootstrap consistency check complete" not in result.stdout

    def test_missing_project_warns_once_each(self, vault: Path) -> None:
        line = "- [[projects/Work/app-archived/_index|Old]] [[projects/Work/app-archived/status]]"
        _add_project(vault, "Work", "app-archived", line)
        result = self._bootstrap(
            vault,
            "| **App** | Build | x |",
            "| Plain | Build | x |",
            "| [[projects/Work/linked/_index\\|Linked One]], [[projects/Work/two/status]] | x | x |",
        )
        for name in ("App", "Plain", "Linked One", "two"):
            assert f"Project '{name}' in _bootstrap.md" in result.stdout
        assert "Warnings: 4\n" in result.stdout

    @pytest.mark.parametrize(
        "row",
        [
            "| **Home Ops** | Build | x |",
            "| **HOME-OPS** (paused) | Build | x |",
            "| **Home Ops (v2)** | Build | x |",
            "| [[projects/Work/home-ops/_index\\|Home]] | Build | x |",
            "| **Home Ops** | Build | **shipped v0.8** and **COR-S057** |",
            "| **Display Name** | Build | x |",
        ],
    )
    def test_listed_project_does_not_warn(self, vault: Path, row: str) -> None:
        """Bold prose in later columns and names that differ only in form are fine."""
        _add_project(
            vault, "Work", "home-ops", "| [[projects/Work/home-ops/_index\\|Display Name]] |"
        )
        result = self._bootstrap(vault, row, after="## Other\n| A | B |\n|---|---|\n| **No** | x |")
        assert result.returncode == 0, result.stdout
        assert "Warnings: 0\n" in result.stdout

    @pytest.mark.parametrize("name", ["AI/ML Tool", "Sign-in: v2"])
    def test_name_with_punctuation_is_found(self, vault: Path, name: str) -> None:
        _add_project(vault, "Work", "tool", f"| [[projects/Work/tool/_index\\|{name}]] |")
        result = self._bootstrap(vault, f"| **{name}** | Build | x |")
        assert "Warnings: 0\n" in result.stdout

    def test_projects_outside_a_table_warn(self, vault: Path) -> None:
        text = "## Project Manifest\n### Work\n- Tool\n"
        (vault / "_bootstrap.md").write_text(text)
        assert "Warnings: 0\n" in _run_audit(vault).stdout, "an empty vault has nothing to list"
        _add_project(vault, "Work", "tool", "| [[projects/Work/tool/_index]] |")
        result = _run_audit(vault)
        assert "lists no projects in a table" in result.stdout
        assert "Warnings: 1\n" in result.stdout


class TestUnclosedBlocks:
    @pytest.mark.parametrize(
        ("text", "kind"),
        [("<!-- x", "HTML comment"), ("```sh", "code block"), ("~~~", "code block")],
    )
    def test_unclosed_block_warns(self, vault: Path, text: str, kind: str) -> None:
        (vault / "note.md").write_text(f"{text}\n[[no-such-note]]\n")
        result = _run_audit(vault)
        assert f"Unclosed {kind} in note.md" in result.stdout
        assert "Warnings: 1\n" in result.stdout

    @pytest.mark.parametrize(
        "text", ["````\n```\n[[x]]\n````", "```inline``` text", "```\n<!--\n```", "<!--\n```\n-->"]
    )
    def test_closed_block_does_not_hide_links(self, vault: Path, text: str) -> None:
        (vault / "note.md").write_text(f"{text}\n[[no-such-note]]\n")
        result = _run_audit(vault)
        assert "Warnings: 0\n" in result.stdout
        assert "Issues:   1\n" in result.stdout
