"""Build the static documentation search corpus for proxy.solisoft.net."""
import gzip
import json
import re
from html.parser import HTMLParser
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
VIEWS = SITE / "app/views"

# Only link to real id attributes present in the HTML templates.
SKIP_CONTAINER_IDS = {
    "deploy-dockerfile",
    "deploy-compose",
    "deploy-daemon",
    "deploy-systemd",
    "scripts-auth",
    "scripts-routing",
    "scripts-cors",
    "scripts-ratelimit",
    "menuIcon",
    "closeIcon",
    "mobileNav",
}


def clean(text):
    return " ".join(text.split())


class Article(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip = None
        self.skip_depth = 0
        self.heading = None
        self.id_stack = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if self.skip:
            if tag == self.skip:
                self.skip_depth += 1
            return
        if tag in ("style", "script", "svg", "nav", "aside", "template"):
            self.skip = tag
            self.skip_depth = 1
            return
        if tag in ("div", "section"):
            el_id = attrs.get("id", "")
            self.id_stack.append((tag, el_id if el_id not in SKIP_CONTAINER_IDS else ""))
        if tag in ("h2", "h3"):
            anchor = attrs.get("id", "")
            if not anchor:
                for _, cid in reversed(self.id_stack):
                    if cid:
                        anchor = cid
                        break
            self.heading = (tag, anchor, [])
        elif tag in ("br", "p", "li", "tr", "td", "th", "div", "pre", "dd", "dt"):
            self.handle_data(" ")

    def handle_data(self, data):
        if self.skip:
            return
        if self.heading is not None:
            self.heading[2].append(data)
        else:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if self.skip:
            if tag == self.skip:
                self.skip_depth -= 1
                if self.skip_depth == 0:
                    self.skip = None
            return
        if self.heading is not None and tag == self.heading[0]:
            kind, anchor, pieces = self.heading
            self.parts.append((kind, anchor, clean("".join(pieces))))
            self.heading = None
        if tag in ("div", "section") and self.id_stack:
            for idx in range(len(self.id_stack) - 1, -1, -1):
                if self.id_stack[idx][0] == tag:
                    del self.id_stack[idx:]
                    break
        if tag in ("p", "li", "td", "th", "pre", "dd", "dt"):
            self.handle_data(" ")


def view_path(view):
    for ext in (".html.erb", ".html.slv"):
        candidate = VIEWS / (view + ext)
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"View template not found for {view}")


def parts_for(view):
    source = view_path(view).read_text()
    source = re.sub(r"<!--.*?-->", " ", source, flags=re.S)
    source = re.sub(r"<%.*?%>", " ", source, flags=re.S)
    article = Article()
    article.feed(source)
    return article.parts


def sections(path, page, parts):
    rows = {path: [path, page, page, []]}
    current = rows[path]
    for part in parts:
        if isinstance(part, str):
            current[3].append(part)
            continue
        tag, anchor, title = part
        title = re.sub(r"^(?:\d+|#)\s+", "", title).strip()
        if not title:
            continue
        if anchor and re.fullmatch(r"[\w.:-]+", anchor):
            url = f"{path}#{anchor}"
            current = rows.setdefault(url, [url, page, title, []])
        else:
            current[3].append(" " + title + " ")
    for url, page_name, title, text in rows.values():
        cleaned = clean("".join(text))
        if cleaned or url == path:
            yield [url, page_name, title, cleaned]


def build():
    routes = (SITE / "config/routes.sl").read_text()
    controller = (SITE / "app/controllers/docs_controller.sl").read_text()
    actions = dict(re.findall(r"fn\s+(\w+)\s*\([^)]*\)\s*\{(.*?)\n    \}", controller, re.S))
    pages = {}
    for path, action in re.findall(r'get\("(/[^"]+)",\s*"docs#(\w+)"\)', routes):
        if path == "/docs":
            continue
        body = actions.get(action, "")
        match = re.search(r'render\("([^"]+)".*?"title":\s*"([^"]+)"', body, re.S)
        if match:
            pages.setdefault(match[1], (path, match[2]))
    rows = [
        row
        for view, (path, page) in pages.items()
        for row in sections(path, page, parts_for(view))
    ]
    if len(pages) < 10 or len(rows) < len(pages):
        raise ValueError(f"Incomplete docs corpus: {len(pages)} pages, {len(rows)} rows")
    payload = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode()
    target = SITE / "public/js/search-sections.json.gz"
    target.write_bytes(gzip.compress(payload, mtime=0))
    print(f"{len(pages)} pages, {len(rows)} rows, {target.stat().st_size:,} bytes")


if __name__ == "__main__":
    build()
