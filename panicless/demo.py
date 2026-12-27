"""Reproduce the file exercise from an installed wheel, entirely offline."""

import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from .catalog import bundled
from .history import check_release
from .inputs import present, read_input, unique_json
from .output import publish
from .page import page

STEPS = ("A", "B", "C", "C-late")


def samples():
    root = Path(__file__).resolve().parent
    if (root / "data").is_dir():
        return root / "data/myshop"
    return root.parent / "examples/myshop"


def materialize(root: Path):
    # Copy only the nine reviewed files. No directory traversal of a user's checkout.
    src = samples()
    (root / "project.json").write_bytes(read_input(src / "project.json"))
    for name in STEPS:
        folder = root / name
        folder.mkdir(mode=0o700)
        for part in ("release.json", "checks.jsonl"):
            (folder / part).write_bytes(read_input(src / name / part))
        if name != "C-late":
            release = unique_json(read_input(folder / "release.json"))
            facts = {k: release[k] for k in ("project", "environment", "deployment", "build")}
            facts["profiles"] = {
                "web": {
                    "baseline": "release-183",
                    "cohort": "demo.viewer.v1",
                    "policy_sha256": sha256(b"example-only-v1").hexdigest(),
                    "metrics": {"orders.large": {"hits": 12 if name == "B" else 2, "total": 30}},
                }
            }
            (folder / "activity.json").write_text(
                json.dumps(facts, indent=2) + "\n", encoding="utf-8"
            )


def overview(reports: dict) -> str:
    lines = ""
    for name, result in reports.items():
        sample = result["activity"]["web"]["window"]["metrics"]["orders.large"]
        tone = "bad" if result["violations"] else "gap" if result["missing"] else "ok"
        label = "C · дополнение" if name == "C-late" else name
        extras = ""
        if result["violations"]:
            extras += f"<br>Нарушений {result['violations']}"
        if result["missing"]:
            extras += f"<br>Пропусков {result['missing']}"
        lines += (
            f'<tr><th scope="row"><a href="{name}/report.html">{label}</a></th>'
            f'<td class="{tone}">{result["passed"]} из {result["expected"]}{extras}</td>'
            f"<td>{sample['hits']} из {sample['total']}</td></tr>"
        )
    return page(
        "MyShop · Учебный разбор",
        "MyShop · Учебные данные",
        f"""<h1>Что изменилось в магазине</h1>
<p>Просмотрщик вправе оформить заказ. Скачивать заказы в CSV может только менеджер.</p>
<aside><b><a href="B/report.html">В выпуске B просмотрщику выдали CSV</a></b>
<p>На web нарушены права. На onion ещё нет ответа по менеджеру.
Доля крупных заказов выросла с 2 до 12 из 30. Причину изменения нужно проверить отдельно.</p>
</aside>
<h2>Четыре отчёта о трёх выпусках</h2>
<table><thead><tr><th>Отчёт</th><th>Права</th>
<th>Крупные заказы</th></tr></thead><tbody>{lines}</tbody></table>
<p>В C проверка web подтвердила исправление. Когда пришёл ответ по onion,
изменилась только ревизия C. Нового выпуска и повторного заказа не было.</p>
<footer>Все примеры синтетические. WAF и транспорт здесь не проверялись.
Откройте отчёт выпуска, чтобы увидеть исходные тесты и решения приложения.</footer>""",
        styles="table:not(.timeline) thead th:first-child{width:26%}",
    )


def create(destination: Path):
    if present(destination):
        raise ValueError("A new directory is required")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        root = Path(tmp) / "demo"
        root.mkdir(mode=0o700)
        materialize(root)
        reports = {}
        for step in STEPS:
            result = check_release(
                project=root / "project.json",
                package=bundled("export-access"),
                release=root / step,
                state=root / "state",
            )
            reports[step] = result
            publish(root / step, result)
        if (
            reports["B"]["violations"] != 1
            or reports["B"]["activity"]["web"]["analysis"]["orders.large"]["status"] != "deviation"
            or reports["C"]["missing"] != 1
            or reports["C-late"]["passed"] != 4
            or reports["C-late"]["revision"] != 2
        ):
            raise ValueError("Unexpected replay")
        (root / "index.html").write_text(overview(reports), encoding="utf-8")
        if present(destination):
            raise FileExistsError("Destination changed")
        root.rename(destination)
