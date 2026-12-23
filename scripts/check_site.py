#!/usr/bin/env python3
"""Compare the published website with the pages that were just built.

A deployment that reports success can still leave an old page online. This
reads every page from the live site and fails if its text differs from the
build. It prints the page of the current release, so the log shows what
visitors see.

    python scripts/check_site.py <base URL> <built site folder>
"""

from __future__ import annotations

import re
import sys
import time
import tomllib
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ATTEMPTS = 10
WAIT_SECONDS = 30


def text_of(html: str) -> str:
    """Visible text of a page, without markup, scripts or spacing."""
    html = re.sub(r"(?s)<(script|style)\b.*?</\1>", " ", html)
    return " ".join(unescape(re.sub(r"(?s)<[^>]+>", " ", html)).split())


def fetch(url: str) -> str:
    # The query keeps a cache from answering with the page of the last release.
    request = urllib.request.Request(f"{url}?check={int(time.time())}")  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:  # noqa: S310
            return reply.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return f"unreadable: {error}"


def differing(base: str, pages: dict[str, str]) -> list[str]:
    """Addresses of the pages whose live text is not the built text."""
    with ThreadPoolExecutor(max_workers=8) as pool:
        live = dict(zip(pages, pool.map(lambda page: fetch(f"{base}/{page}"), pages)))
    return [page for page, html in pages.items() if text_of(live[page]) != text_of(html)]


def main(base: str, site: Path) -> int:
    base = base.rstrip("/")
    pages = {
        path.relative_to(site).as_posix().removesuffix("index.html"): path.read_text("utf-8")
        for path in sorted(site.rglob("index.html"))
    }
    version = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    release = f"releases/v{version}/"
    if "" not in pages or release not in pages:
        print(f"The build has no home page or no {release}")
        return 1
    wrong = list(pages)
    for attempt in range(ATTEMPTS):
        if attempt:
            time.sleep(WAIT_SECONDS)
        wrong = differing(base, {page: pages[page] for page in wrong})
        if not wrong:
            break
    print(f"{len(pages) - len(wrong)} of {len(pages)} pages match the build.")
    for page in ("", release):
        print(f"\n== {base}/{page}\n{text_of(fetch(f'{base}/{page}'))}")
    for page in wrong:
        print(f"DIFFERENT: {base}/{page}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], Path(sys.argv[2])))
