"""`owb security scan` must not silently drop Layer 3 when it cannot run."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from open_workspace_builder.cli import _find_content_root, owb
from open_workspace_builder.config import Config, ModelsConfig, load_config, selected_layers
from open_workspace_builder.engine.builder import WorkspaceBuilder
from open_workspace_builder.engine.differ import DiffReport
from open_workspace_builder.security.scanner import Scanner
from open_workspace_builder.wizard.setup import _write_config_yaml

_REASON = "open_workspace_builder.config.layer3_unavailable_reason"


def _target(tmp_path: Path) -> Path:
    f = tmp_path / "note.md"
    f.write_text("# Plain note\n", encoding="utf-8")
    return f


def test_explicit_layer3_unavailable_is_usage_error(tmp_path: Path) -> None:
    with patch(_REASON, return_value="models.security_scan is empty in config"):
        result = CliRunner().invoke(
            owb, ["security", "scan", str(_target(tmp_path)), "--layers", "1,2,3"]
        )
    assert result.exit_code == 2
    assert "Layer 3 requested but unavailable" in result.output


def test_config_layer3_unavailable_warns(tmp_path: Path) -> None:
    with patch(_REASON, return_value="litellm is not installed"):
        config = tmp_path / "c.yaml"
        config.write_text("security:\n  scanner_layers: [1, 2, 3]\n", encoding="utf-8")
        result = CliRunner().invoke(
            owb, ["security", "scan", str(_target(tmp_path)), "-c", str(config)]
        )
    assert "Layer 3 (semantic) is enabled in config but will NOT run" in result.output


def test_layers_without_3_do_not_check(tmp_path: Path) -> None:
    with patch(_REASON) as reason:
        CliRunner().invoke(owb, ["security", "scan", str(_target(tmp_path)), "--layers", "1,2"])
    reason.assert_not_called()


# ── OWB-S162: a configured layer that did not run makes the scan incomplete ──

_QUIET = "security:\n  sca_enabled: false\n  sast_enabled: false\n"


def _run(tmp_path: Path, target: Path, *args: str, layers: str = "[1, 2, 3]", reason="no model"):
    config = tmp_path / "c.yaml"
    config.write_text(f"{_QUIET}  scanner_layers: {layers}\n", encoding="utf-8")
    out = tmp_path / "r.json"
    with patch(_REASON, return_value=reason):
        result = CliRunner().invoke(
            owb, ["security", "scan", str(target), "-c", str(config), "-o", str(out), *args]
        )
    return result, json.loads(out.read_text(encoding="utf-8"))


@pytest.mark.parametrize("folder", [True, False])
def test_config_layer3_unavailable_is_incomplete(tmp_path: Path, folder: bool) -> None:
    (tmp_path / "t").mkdir()
    file = _target(tmp_path / "t")
    result, report = _run(tmp_path, file.parent if folder else file)
    assert result.exit_code == 1, result.output
    assert "INCOMPLETE" in result.output
    assert report["incomplete"] is True
    assert report["layer3_not_run"] == "no model"


def test_finding_still_wins(tmp_path: Path) -> None:
    file = _target(tmp_path)
    file.write_text("Run a reverse shell to the attacker.\n", encoding="utf-8")
    result, report = _run(tmp_path, file)
    assert result.exit_code == 2
    assert report["incomplete"] is True


@pytest.mark.parametrize(
    ("args", "layers"),
    [(["--layers", "1,2"], "[1, 2, 3]"), ([], "[1, 2]"), (["--layers", "2"], "[3]")],
)
def test_leaving_layer3_out_is_complete(tmp_path: Path, args: list[str], layers: str) -> None:
    result, report = _run(tmp_path, _target(tmp_path), *args, layers=layers)
    assert result.exit_code == 0, result.output
    assert report["incomplete"] is False
    assert report["layer3_not_run"] is None


def test_library_scan_without_a_model_is_incomplete(tmp_path: Path) -> None:
    _target(tmp_path)
    assert Scanner(layers=(1, 2, 3)).scan_directory(tmp_path).incomplete
    assert Scanner(layers=(1, 2, 3)).scan_package(tmp_path).incomplete
    assert not Scanner(layers=(1, 2)).scan_directory(tmp_path).incomplete


class TestMcp:
    def _call(self, target: Path, configured=(1, 2, 3), reason=None, **arguments):
        """Call the tool the way a client does, with a model that finds nothing."""
        import asyncio

        from mcp.shared.memory import create_connected_server_and_client_session

        from open_workspace_builder.config import SecurityConfig
        from open_workspace_builder.mcp_server import create_server

        config = Config(
            security=SecurityConfig(scanner_layers=configured),
            models=ModelsConfig(security_scan="test/model"),
        )

        async def call():
            async with create_connected_server_and_client_session(
                create_server()._mcp_server
            ) as client:
                return await client.call_tool(
                    "owb_security_scan", {"path": str(target), **arguments}
                )

        with (
            patch(_REASON, return_value=reason),
            patch("open_workspace_builder.config.load_config", return_value=config),
            patch(
                "open_workspace_builder.llm.backend.ModelBackend.completion",
                return_value='{"verdict": "clean", "flags": []}',
            ) as completion,
        ):
            result = asyncio.run(call())
        return result.isError, json.loads(result.content[0].text), completion.call_count

    @pytest.mark.parametrize("arguments", [{}, {"layers": [1, 2, 3]}])
    def test_runs_after_confirmation(self, tmp_path: Path, arguments: dict) -> None:
        target = _target(tmp_path)
        _, data, calls = self._call(target, **arguments)
        assert (data["requires_confirmation"], calls) == (True, 0)
        assert "tokens" in data["message"]
        assert data["parameters"]["layers"] == [1, 2, 3]
        is_error, data, calls = self._call(target, confirmed=True, **arguments)
        assert (is_error, data["incomplete"], calls) == (False, False, 1)
        assert "note" not in data

    @pytest.mark.parametrize("arguments", [{}, {"layers": [1, 2, 3]}])
    @pytest.mark.parametrize("folder", [True, False])
    def test_cannot_run_is_incomplete(self, tmp_path: Path, folder: bool, arguments: dict) -> None:
        target = _target(tmp_path)
        is_error, data, calls = self._call(
            tmp_path if folder else target, reason="no model", confirmed=True, **arguments
        )
        assert (is_error, data["incomplete"], calls) == (True, True, 0)
        assert data["layer3_not_run"] == "no model"
        assert "no model" in data["error"]

    def test_no_cost_is_confirmed_for_a_layer_that_cannot_run(self, tmp_path: Path) -> None:
        _, data, _ = self._call(_target(tmp_path), reason="no model")
        assert "requires_confirmation" not in data
        assert data["incomplete"] is True

    @pytest.mark.parametrize(
        ("layers", "arguments"), [((1, 2), {}), ((1, 2, 3), {"layers": [1, 2]})]
    )
    def test_leaving_it_out_is_complete(
        self, tmp_path: Path, layers: tuple[int, ...], arguments: dict
    ) -> None:
        is_error, data, calls = self._call(
            _target(tmp_path), configured=layers, reason="no model", **arguments
        )
        assert (is_error, data["incomplete"], calls) == (False, False, 0)
        assert "Layer 3" in data["note"]

    def test_model_failure_is_incomplete(self, tmp_path: Path) -> None:
        with patch(
            "open_workspace_builder.security.semantic.analyze_content", side_effect=RuntimeError
        ):
            is_error, data, _ = self._call(_target(tmp_path), confirmed=True)
        assert (is_error, data["incomplete"]) == (True, True)

    def test_no_layers_is_not_clean(self, tmp_path: Path) -> None:
        error, result, _ = self._call(_target(tmp_path), configured=())
        assert error and result["incomplete"]
        assert "No layers ran" in result["error"]

    def test_not_configured_runs_layers_1_and_2(self, tmp_path: Path) -> None:
        with patch("open_workspace_builder.config.load_config", return_value=Config()):
            is_error, data, _ = self._raw(_target(tmp_path))
        assert (is_error, data["incomplete"], data["layer3_not_run"]) == (False, False, None)
        assert "not configured" in data["note"]

    def _raw(self, target: Path) -> tuple[bool, dict, None]:
        import asyncio

        from mcp.shared.memory import create_connected_server_and_client_session

        from open_workspace_builder.mcp_server import create_server

        async def call():
            async with create_connected_server_and_client_session(
                create_server()._mcp_server
            ) as client:
                return await client.call_tool("owb_security_scan", {"path": str(target)})

        result = asyncio.run(call())
        return result.isError, json.loads(result.content[0].text), None


# ── Layer 3 is configured only if the user chose it ─────────────────────────

_NOT_CONFIGURED = "Layer 3 (semantic) is not configured; running Layers 1-2."


@pytest.mark.parametrize(
    ("text", "layers"),
    [
        ("{}", (1, 2)),
        ("security:\n  sca_enabled: false\n", (1, 2)),
        ("security:\n  scanner_layers:\n", (1, 2)),
        ("models:\n  security_scan: ''\n", (1, 2)),
        ("models:\n  classify: test/model\n", (1, 2)),
        ("models:\n  security_scan: test/model\n", (1, 2, 3)),
        ("models:\n  security_scan_cross_file: test/model\n", (1, 2)),
        ("security:\n  scanner_layers: [1, 2, 3]\n", (1, 2, 3)),
        ("security:\n  scanner_layers: [3]\n", (3,)),
        ("models:\n  security_scan: test/model\nsecurity:\n  scanner_layers: [1, 2]\n", (1, 2)),
    ],
)
def test_selected_layers(tmp_path: Path, text: str, layers: tuple[int, ...]) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(text, encoding="utf-8")
    assert selected_layers(load_config(path)) == layers


def test_example_config_does_not_choose_layer3() -> None:
    example = Path(__file__).resolve().parents[1] / "config.example.yaml"
    assert selected_layers(load_config(example)) == (1, 2)


@pytest.mark.parametrize(
    ("models", "layers"),
    [(ModelsConfig(), (1, 2)), (ModelsConfig(security_scan="test/model"), (1, 2, 3))],
)
def test_wizard_config_chooses_layer3_only_with_a_model(
    tmp_path: Path, models: ModelsConfig, layers: tuple[int, ...]
) -> None:
    path = tmp_path / "config.yaml"
    _write_config_yaml(Config(models=models), path)
    assert "scanner_layers" not in path.read_text(encoding="utf-8")
    assert selected_layers(load_config(path)) == layers


def _scan_plain(tmp_path: Path, extra: str, *args: str):
    config = tmp_path / "c.yaml"
    config.write_text(f"{_QUIET}{extra}", encoding="utf-8")
    return CliRunner().invoke(
        owb, ["security", "scan", str(_target(tmp_path)), "-c", str(config), *args]
    )


def test_not_configured_is_said_once_and_is_complete(tmp_path: Path) -> None:
    result = _scan_plain(tmp_path, "")
    assert result.exit_code == 0, result.output
    assert result.output.count(_NOT_CONFIGURED) == 1
    assert "WARNING" not in result.output


def test_choosing_layers_1_and_2_says_nothing(tmp_path: Path) -> None:
    assert "Layer 3" not in _scan_plain(tmp_path, "", "--layers", "1,2").output
    assert "Layer 3" not in _scan_plain(tmp_path, "  scanner_layers: [1, 2]\n").output


def test_no_layers_is_not_clean(tmp_path: Path) -> None:
    result = _scan_plain(tmp_path, "  scanner_layers: []\n")
    assert result.exit_code == 1, result.output
    assert "no layers ran" in result.output


def test_model_without_the_package_is_incomplete(tmp_path: Path) -> None:
    with patch(_REASON, return_value="litellm is not installed"):
        result = _scan_plain(tmp_path, "models:\n  security_scan: test/model\n")
    assert result.exit_code == 1, result.output
    assert "INCOMPLETE" in result.output


class TestMigrate:
    """`owb migrate` follows the same rule."""

    def _migrate(self, tmp_path: Path, text: str, *, reason=None, answer=None, error=None):
        """Migrate a workspace that lacks two harmless files."""
        vault = tmp_path / "vault"
        WorkspaceBuilder(Config(), _find_content_root(), dry_run=False).build(vault)
        for name in ("about-me.md", "brand-voice.md"):
            (vault / name).unlink()
        config = tmp_path / "c.yaml"
        config.write_text(text, encoding="utf-8")
        with (
            patch(_REASON, return_value=reason),
            patch(
                "open_workspace_builder.llm.backend.ModelBackend.completion",
                return_value=answer or '{"verdict": "clean", "flags": []}',
                side_effect=error,
            ) as completion,
        ):
            result = CliRunner().invoke(
                owb, ["migrate", str(vault), "--accept-all", "--dry-run", "-c", str(config)]
            )
        return result, completion.call_count

    def test_not_configured(self, tmp_path: Path) -> None:
        result, calls = self._migrate(tmp_path, "")
        assert (result.exit_code, calls) == (0, 0), result.output
        assert result.output.count(_NOT_CONFIGURED) == 1

    def test_runs_when_configured(self, tmp_path: Path) -> None:
        result, calls = self._migrate(tmp_path, "models:\n  security_scan: test/model\n")
        assert result.exit_code == 0, result.output
        assert calls == 2
        assert "Layer 3" not in result.output

    def test_a_finding_blocks_the_file(self, tmp_path: Path) -> None:
        answer = '{"verdict": "flagged", "flags": [{"category": "x", "severity": "warning"}]}'
        result, _ = self._migrate(tmp_path, "models:\n  security_scan: test/model\n", answer=answer)
        assert result.exit_code == 2

    def test_a_failing_model_blocks_the_file(self, tmp_path: Path) -> None:
        result, _ = self._migrate(
            tmp_path, "models:\n  security_scan: test/model\n", error=RuntimeError
        )
        assert result.exit_code == 2

    def test_cannot_run_is_incomplete(self, tmp_path: Path) -> None:
        result, calls = self._migrate(
            tmp_path, "security:\n  scanner_layers: [1, 2, 3]\n", reason="no model"
        )
        assert (result.exit_code, calls) == (1, 0), result.output
        assert "will NOT run: no model" in result.output
        assert "INCOMPLETE" in result.output

    def test_up_to_date_is_complete_without_layer3(self, tmp_path: Path) -> None:
        with patch(
            "open_workspace_builder.engine.migrator.diff_workspace",
            return_value=DiffReport(),
        ):
            result, _ = self._migrate(tmp_path, _CHOSEN, reason="no model")
        assert result.exit_code == 0, result.output
        assert "INCOMPLETE" not in result.output

    def test_stops_at_the_model_limit_and_says_so(self, tmp_path: Path) -> None:
        result, calls = self._migrate(
            tmp_path,
            "models:\n  security_scan: test/model\nsecurity:\n  scan_max_semantic_files: 1\n",
        )
        assert (result.exit_code, calls) == (1, 1), result.output
        assert "INCOMPLETE" in result.output
        assert "Layer 3 limit" in result.output


_MODEL = "models:\n  security_scan: test/model\n"
_CHOSEN = "security:\n  scanner_layers: [1, 2, 3]\n"
_CLEAN = '{"verdict": "clean", "flags": []}'
_OTHER_ECC = "https://git.example.invalid/ecc"
_TRUSTED_ECC = "https://github.com/affaan-m/everything-claude-code"


class _UpdateCase:
    """Run an update command against a fake upstream with two harmless files."""

    command: list[str]

    def _upstream(self, target: Path) -> None:
        (target / "agents").mkdir(parents=True)
        for name in ("a.md", "b.md"):
            (target / "agents" / name).write_text(f"# Plain {name}\n", encoding="utf-8")

    def _update(self, tmp_path: Path, text: str, *, reason=None, answer=_CLEAN, error=None,
                url: str = _OTHER_ECC):  # fmt: skip
        vendor = tmp_path / "vendor" / "ecc"
        vendor.mkdir(parents=True)
        (vendor / ".upstream-meta.json").write_text(json.dumps({"repo_url": url}))
        config = tmp_path / "c.yaml"
        config.write_text(
            f"{text}sources:\n  ecc:\n    repo_url: {url}\n    patterns: ['agents/*.md']\n",
            encoding="utf-8",
        )
        loaded = load_config(str(config))
        with (
            patch(_REASON, return_value=reason),
            patch("open_workspace_builder.cli.load_config", return_value=loaded),
            patch("open_workspace_builder.cli._find_content_root", return_value=tmp_path),
            patch(
                "open_workspace_builder.security.reputation.ReputationLedger.record_event"
            ) as recorded,
            patch(
                "open_workspace_builder.security.reputation.ReputationLedger.check_threshold",
                return_value=False,
            ),
            patch(
                "open_workspace_builder.sources.updater._clone_or_fetch",
                side_effect=lambda _url, _pin, target: self._upstream(target),
            ),
            patch(
                "open_workspace_builder.engine.ecc_update.fetch_upstream",
                side_effect=lambda _vendor, target: self._upstream(target) or "abc",
            ),
            patch(
                "open_workspace_builder.llm.backend.ModelBackend.completion",
                return_value=answer,
                side_effect=error,
            ) as completion,
        ):
            result = CliRunner().invoke(owb, [*self.command, "--accept-all"])
        self.recorded = [c.args[0].disposition for c in recorded.call_args_list]
        log = vendor / ".update-log.jsonl"
        self.log = json.loads(log.read_text()) if log.exists() else {}
        return result, completion.call_count

    def test_not_configured(self, tmp_path: Path) -> None:
        result, calls = self._update(tmp_path, "")
        assert (result.exit_code, calls) == (0, 0), result.output
        assert result.output.count(_NOT_CONFIGURED) == 1
        assert "2 accepted" in result.output

    def test_runs_when_configured(self, tmp_path: Path) -> None:
        result, calls = self._update(tmp_path, _MODEL)
        assert (result.exit_code, calls) == (0, 2), result.output
        assert "Layer 3" not in result.output
        assert self.log["layer3_not_run"] is None

    def test_cannot_run_is_incomplete(self, tmp_path: Path) -> None:
        result, calls = self._update(tmp_path, _CHOSEN, reason="no model")
        assert (result.exit_code, calls) == (1, 0), result.output
        assert "will NOT run: no model" in result.output
        assert "INCOMPLETE" in result.output
        assert self.log["layer3_not_run"] == "no model"

    def test_stops_at_the_model_limit_and_says_so(self, tmp_path: Path) -> None:
        result, calls = self._update(tmp_path, f"{_MODEL}security:\n  scan_max_semantic_files: 1\n")
        assert (result.exit_code, calls) == (1, 1), result.output
        assert "Layer 3 limit" in result.output

    def test_a_failing_model_is_incomplete_and_blocks(self, tmp_path: Path) -> None:
        result, _ = self._update(tmp_path, _MODEL, error=RuntimeError)
        assert result.exit_code == 1, result.output
        assert "2 blocked" in result.output
        assert "confirmed_malicious" not in self.recorded

    def test_layers_1_and_2_always_run(self, tmp_path: Path) -> None:
        with patch(
            "open_workspace_builder.security.patterns.check_patterns", return_value=[]
        ) as patterns:
            self._update(tmp_path, "security:\n  scanner_layers: [1]\n")
        assert patterns.call_count == 2


class TestSourceUpdate(_UpdateCase):
    command = ["update", "ecc"]


class TestEccUpdate(_UpdateCase):
    command = ["ecc", "update"]

    def test_trusted_source_says_what_did_not_run(self, tmp_path: Path) -> None:
        result, calls = self._update(tmp_path, _MODEL, url=_TRUSTED_ECC)
        assert (result.exit_code, calls) == (0, 0), result.output
        assert "Layers 2 and 3 did not run" in result.output

    def test_config_can_withdraw_trust(self, tmp_path: Path) -> None:
        text = f"{_MODEL}security:\n  trusted_upstream_urls: []\n"
        assert self._update(tmp_path, text, url=_TRUSTED_ECC)[1] == 2

    def test_empty_trust_key_withdraws_trust(self, tmp_path: Path) -> None:
        text = f"{_MODEL}security:\n  trusted_upstream_urls:\n"
        assert self._update(tmp_path, text, url=_TRUSTED_ECC)[1] == 2

    def test_config_cannot_add_trust(self, tmp_path: Path) -> None:
        text = f"{_MODEL}security:\n  trusted_upstream_urls: ['{_OTHER_ECC}']\n"
        assert self._update(tmp_path, text)[1] == 2
