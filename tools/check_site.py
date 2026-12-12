#!/usr/bin/env python3
"""check_site.py — dependency-free link and asset check for the static site.

    python tools/check_site.py

Checks every HTML file under site/ for:

  * relative links and assets that do not exist;
  * fragment links whose target id does not exist;
  * duplicate ids in a document;
  * accidental absolute links to the wrong project path.

External http(s), mailto and tel links are skipped. The script is intentionally
strict so the GitHub Pages workflow can run it before deployment.
"""

from __future__ import annotations

import html.parser
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
BASE_PREFIX = "/phalanx/"


class PageParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()
        self.refs: list[tuple[str, str]] = []
        self.duplicates: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        element_id = values.get("id")
        if element_id:
            if element_id in self.ids:
                self.duplicates.append(element_id)
            self.ids.add(element_id)
        for attribute in ("href", "src"):
            value = values.get(attribute)
            if value:
                self.refs.append((attribute, value))


def parse(path: Path) -> PageParser:
    parser = PageParser()
    parser.feed(path.read_text(encoding="utf-8"))
    parser.close()
    return parser


def resolve_target(source: Path, raw: str) -> tuple[Path | None, str]:
    """Return (file path, fragment). A None path means an in-page fragment."""
    split = urlsplit(raw)
    fragment = unquote(split.fragment)
    if split.scheme or split.netloc:
        return None, fragment
    path_part = unquote(split.path)
    if not path_part:
        return source, fragment
    if path_part.startswith(BASE_PREFIX):
        target = SITE / path_part[len(BASE_PREFIX):]
    elif path_part.startswith("/"):
        return Path("__absolute__"), fragment
    else:
        target = (source.parent / path_part).resolve()
    if target.is_dir() or path_part.endswith("/"):
        target = target / "index.html"
    return target, fragment


def main() -> int:
    if not SITE.is_dir():
        print(f"missing site directory: {SITE}", file=sys.stderr)
        return 2

    pages = sorted(SITE.rglob("*.html"))
    if not pages:
        print("no HTML pages found", file=sys.stderr)
        return 2

    parsed = {page.resolve(): parse(page) for page in pages}
    errors: list[str] = []
    checked = 0

    for page, data in parsed.items():
        relative_page = page.relative_to(SITE).as_posix()
        for duplicate in data.duplicates:
            errors.append(f"{relative_page}: duplicate id #{duplicate}")
        for attribute, raw in data.refs:
            raw = raw.strip()
            if not raw:
                continue
            if raw.startswith(("http://", "https://", "mailto:", "tel:", "javascript:", "data:")):
                continue
            target, fragment = resolve_target(page, raw)
            checked += 1
            if target is None:
                continue
            if target == Path("__absolute__"):
                errors.append(f"{relative_page}: absolute link outside project base: {raw}")
                continue
            if not target.exists():
                errors.append(f"{relative_page}: missing {attribute} target: {raw}")
                continue
            if fragment:
                if target.suffix.lower() not in {".html", ".htm"}:
                    errors.append(f"{relative_page}: fragment on non-HTML target: {raw}")
                    continue
                target_data = parsed.get(target.resolve())
                if target_data is None:
                    target_data = parse(target)
                    parsed[target.resolve()] = target_data
                if fragment not in target_data.ids:
                    errors.append(f"{relative_page}: missing fragment #{fragment} in {raw}")

    required = [
        SITE / ".nojekyll",
        SITE / "robots.txt",
        SITE / "sitemap.xml",
        SITE / "assets" / "styles.css",
        SITE / "assets" / "site.js",
        SITE / "assets" / "consent.js",
        SITE / "assets" / "mark.svg",
        SITE / "assets" / "social-card.png",
    ]
    for item in required:
        if not item.exists():
            errors.append(f"missing required file: {item.relative_to(SITE)}")

    if errors:
        print(f"FAIL: {len(errors)} issue(s) across {len(pages)} pages")
        for error in errors:
            print(f"  - {error}")
        return 1

    print(f"PASS: {len(pages)} pages, {checked} local references checked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
