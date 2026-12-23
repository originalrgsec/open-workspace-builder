"""The check that the published website is the one that was built (OWB-S160 AC-7)."""

from __future__ import annotations

import importlib.util
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def check(monkeypatch: pytest.MonkeyPatch):
    path = ROOT / "scripts" / "check_site.py"
    spec = importlib.util.spec_from_file_location("check_site", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "WAIT_SECONDS", 0)
    return module


@pytest.fixture()
def site(tmp_path: Path) -> Path:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    for page, text in (("", "Home"), (f"releases/v{version}", "New &amp; <b>improved</b>")):
        (tmp_path / page).mkdir(parents=True, exist_ok=True)
        (tmp_path / page / "index.html").write_text(f"<h1>{text}</h1><script>1</script>")
    return tmp_path


def _live(site: Path, url: str) -> str:
    return (site / url.removeprefix("https://site.invalid/") / "index.html").read_text()


def test_matching_site_passes(check, site: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(check, "fetch", lambda url: _live(site, url).replace("1<", "2<"))
    assert check.main("https://site.invalid/", site) == 0
    assert "New & improved" in capsys.readouterr().out


def test_old_page_fails_until_it_is_replaced(check, site: Path, monkeypatch, capsys) -> None:
    seen: list[str] = []

    def fetch(url: str, turns: int = 2) -> str:
        seen.append(url)
        old = "releases" in url and sum("releases" in u for u in seen) <= turns
        return "<h1>Old</h1>" if old else _live(site, url)

    monkeypatch.setattr(check, "fetch", fetch)
    assert check.main("https://site.invalid", site) == 0
    monkeypatch.setattr(check, "fetch", lambda url: "<h1>Old</h1>")
    assert check.main("https://site.invalid", site) == 1
    assert capsys.readouterr().out.count("DIFFERENT") == 2


def test_build_without_the_release_page_fails(check, tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("Home")
    assert check.main("https://site.invalid", tmp_path) == 1
