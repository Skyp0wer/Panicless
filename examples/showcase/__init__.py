"""A reproducible, offline demonstration of MyShop's release history."""

from pathlib import Path

from panicless import advisor, dashboard
from panicless.history import check_release
from panicless.report import render_report
from panicless.workspace import Grant, database, recent

from ..myshop.live.runner import PACKAGE, ROOT
from .verify import inventory


def build(base: Path, *, web: bool, tor: bool):
    work = base / "console"
    state = work / "state"
    site = work / "site"
    site.mkdir(mode=0o700, parents=True, exist_ok=True)

    def replay(source, builds):
        for name in builds:
            check_release(
                project=source / "project.json", package=PACKAGE, release=source / name, state=state
            )

    # Keep one open, deliberately incomplete example alongside the real runs.
    replay(ROOT / "examples/myshop", ["A", "B"])
    if web:
        replay(base / "defense", ["A", "B", "C"])
        replay(base / ("both" if tor else "check"), ["C"])
    data = dashboard.snapshot(state)
    grant = Grant(role="viewer", project="myshop", environment="staging")
    note = advisor.explain(state, grant, "web")
    (site / "explanation.html").write_text(advisor.render(note), encoding="utf-8")
    links = '<a href="explanation.html">Разбор B</a>'
    if web:
        for basename in ("alert", "recognized", "resumed", "alternate", "traffic-test"):
            name = basename + ".html"
            html = (base / "traffic-test" / name).read_text(encoding="utf-8")
            html = html.replace('<a href="traffic-test.json">Протокол JSON</a>', "")
            (site / name).write_text(html, encoding="utf-8")
        protection = (base / "defense/protection.html").read_text(encoding="utf-8")
        for build, number in zip("ABC", (183, 184, 185), strict=True):
            protection = protection.replace(
                f'href="{build}/report.html"', f'href="report-2-{number}.html"'
            )
        (site / "protection.html").write_text(protection, encoding="utf-8")
        links += '<a href="protection.html">Сравнить A, B и C</a>'
        links += '<a href="traffic-test.html">Обучение web</a>'
        if tor:
            name = "onion-traffic.html"
            (site / name).write_bytes((base / "traffic-onion" / name).read_bytes())
            links += '<a href="onion-traffic.html">Обучение onion</a>'
    with database(state) as db:
        for item in data["projects"]:
            for report in recent(db, item["id"], limit=12):
                name = f"report-{item['id']}-{report['sequence']}.html"
                (site / name).write_text(render_report(report), encoding="utf-8")
    page = dashboard.render(data, demo=True).replace("</nav>", links + "</nav>", 1)
    if not web:
        page = page.replace(
            "Сборку C проверили в Docker.",
            "Использованы только примеры из файлов.",
        )
    (site / "index.html").write_text(page, encoding="utf-8")
    hashes = inventory(site)
    return {"environments": len(data["projects"]), "reports": len(hashes), "sha256": hashes}
