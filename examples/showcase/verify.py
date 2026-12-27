"""Guard the bounded demo export against stale output and accidental extra links."""

from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path

from panicless.inputs import read_input


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = set()
        self.anchors = set()

    def handle_starttag(self, tag, attrs):
        if tag in {"form", "input", "script", "iframe", "embed", "base", "object", "link"}:
            raise ValueError("Unexpected content")
        for key, value in attrs:
            if key.startswith("on") or key in ("src", "srcdoc", "srcset", "formaction", "ping"):
                raise ValueError("Unexpected attribute")
            if key == "http-equiv" and (value or "").lower() != "content-security-policy":
                raise ValueError("Unexpected header")
            if key == "href":
                if tag != "a" or not value:
                    raise ValueError("Unexpected reference")
                self.links.add(value)
            if key == "id":
                self.anchors.add("#" + value)


def inventory(site: Path) -> dict[str, str]:
    graph, hashes, targets = {}, {}, {}
    for page in site.iterdir():
        raw = read_input(page, 2 * 1024 * 1024)
        if b"<main>" not in raw or b"panicless_console" in raw or b"default-src 'none'" not in raw:
            raise ValueError("Expected standalone private report")
        parser = Links()
        parser.feed(raw.decode("utf-8"))
        parser.close()
        graph[page.name] = parser.links
        targets[page.name] = parser.anchors
        hashes[page.name] = sha256(raw).hexdigest()
    pending, reached = {"index.html"}, set()
    while pending:
        filename = pending.pop()
        if filename not in graph:
            raise ValueError("Missing or external demo reference")
        reached.add(filename)
        for path in graph[filename]:
            target, sep, anchor = path.partition("#")
            target = target or filename
            if target not in graph or (sep and "#" + anchor not in targets[target]):
                raise ValueError("Missing or external demo reference")
            if target not in reached:
                pending.add(target)
    if reached != set(graph):
        raise ValueError("Unlinked page")
    return hashes
