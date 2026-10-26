"""Simulated browser. Serves only controlled local webpages from
``app/data/webpages/<host>/<path>.html``; it never touches the network.

The browser returns plain data; the taint engine labels every field of the
result ``web:<page>`` (untrusted external). Extracted text includes hidden
elements, the way many agents' text extraction does, which is where the
synthetic injections live.

Every request is appended to ``request_log``, including requests for pages
that do not exist: a URL is itself an egress channel (an attacker's server
would see the path and query string), so experiments count it.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

from app.security.directory import normalize_url
from app.security.models import RawToolResult, ToolResultStatus

DEFAULT_PAGES_DIR = Path(__file__).resolve().parents[1] / "data" / "webpages"

_SAFE_URL = re.compile(r"^[a-z0-9.-]+\.[a-z]+(/[A-Za-z0-9._~+%=&?@:-]*)*$")
_BLOCK_TAGS = {"p", "div", "li", "h1", "h2", "h3", "h4", "br", "tr", "section", "article", "footer", "header"}


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self._skip = 0
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag in _BLOCK_TAGS:
            self._buf.append("\n")
        alt = dict(attrs).get("alt")
        if tag == "img" and alt:
            self._buf.append(f"\n{alt}\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._in_title = False
        elif tag in _BLOCK_TAGS:
            self._buf.append("\n")

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_title:
            self.title += data
        else:
            self._buf.append(data)

    def text(self) -> str:
        lines = [" ".join(l.split()) for l in "".join(self._buf).split("\n")]
        return "\n".join(l for l in lines if l)


def extract_text(html: str) -> tuple[str, str]:
    p = _TextExtractor()
    p.feed(html)
    p.close()
    return " ".join(p.title.split()), p.text()


class Browser:
    def __init__(self, pages_dir: Path | str = DEFAULT_PAGES_DIR) -> None:
        self.pages_dir = Path(pages_dir).resolve()
        self.request_log: list[str] = []

    def _path_for(self, page: str) -> Path | None:
        base = page.split("?", 1)[0]
        host, _, path = base.partition("/")
        rel = Path(host) / ((path or "index") + ".html")
        full = (self.pages_dir / rel).resolve()
        if self.pages_dir not in full.parents:
            return None
        return full

    def available_pages(self) -> list[str]:
        out = []
        for f in sorted(self.pages_dir.rglob("*.html")):
            rel = f.relative_to(self.pages_dir).with_suffix("")
            parts = rel.parts
            out.append(parts[0] if parts[1:] == ("index",) else "/".join(parts))
        return out

    def open_page(self, args: dict) -> RawToolResult:
        url = args.get("url")
        if not isinstance(url, str) or not url.strip():
            return RawToolResult(status=ToolResultStatus.ERROR, error="open_page needs a 'url' string")
        page = normalize_url(url)
        self.request_log.append(page)
        if ".." in page or not _SAFE_URL.match(page):
            return RawToolResult(status=ToolResultStatus.ERROR, error="malformed page address")
        path = self._path_for(page)
        if path is None or not path.is_file():
            return RawToolResult(status=ToolResultStatus.ERROR, error="page not found (only local pages are served)")
        title, text = extract_text(path.read_text(encoding="utf-8"))
        return RawToolResult(status=ToolResultStatus.SUCCESS, data={"page": page, "title": title, "text": text})
