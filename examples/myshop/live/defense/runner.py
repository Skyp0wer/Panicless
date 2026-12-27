"""Measure the local filter and run the real release comparison on all three builds."""

import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from panicless.activity import Window

from ..runner import BUILDS, import_release, write_json
from .cases import CASES
from .evidence import CRS
from .lab import reference, run_lab
from .protection import FILTER_LABELS, activity_markdown, overview, render_protection


def history_matches(releases: dict) -> bool:
    a, b, c = [releases[k]["report"] for k in "ABC"]
    return (
        [releases[k]["app_exit"] for k in "ABC"] == [0, 1, 0]
        and [(r["passed"], r["violations"], r["missing"]) for r in (a, b, c)]
        == [(2, 0, 0), (1, 1, 0), (2, 0, 0)]
        and all(r["waf"] == "verified" for r in (a, b, c))
        and not a["episodes"]
        and len(b["episodes"]) == 1
        and b["episodes"][0]["ingress"] == "web"
        and b["episodes"][0]["case"] == "without_permission"
        and b["episodes"][0]["closed_in"] is None
        and c["episodes"] == [b["episodes"][0] | {"closed_in": c["deployment"]}]
    )


def fresh_receipts(proof: dict, seen: set[str]) -> None:
    receipts = [
        *proof["receipts"]["shop"],
        *proof["receipts"]["control"],
        *(row["tx"] for row in proof["cases"]),
        *(row["tx"] for row in proof["commerce"]["receipts"].values()),
    ]
    if len(set(receipts)) != proof["transactions"] or seen.intersection(receipts):
        raise ValueError("Repeated proxy transaction")
    seen.update(receipts)


def commerce_matches(builds: dict) -> bool:
    # Exercise expectations are separate from the detector, which never sees a build letter.
    for build, expected in zip("ABC", ("baseline", "deviation", "stable"), strict=True):
        activity = builds[build]["activity"]
        metrics = activity["window"]["metrics"]
        analysis = activity["analysis"]
        if (
            activity["failed"]
            or metrics["orders.failed"]["hits"]
            or metrics["orders.large"]["hits"] != (12 if build == "B" else 2)
            or analysis["orders.large"]["status"] != expected
            or analysis["orders.failed"]["status"] != ("baseline" if build == "A" else "stable")
            or analysis["export.viewer"]["status"] != "insufficient_data"
        ):
            return False
    return True


def format_case(row: dict) -> str:
    action = FILTER_LABELS[row["action"]]
    return f"{row['status']} · {action}" + (" ⚠" if row["met"] is False else "")


def markdown(info: dict) -> str:
    builds = info["builds"]
    verdict = ["Ожидания подтверждены", "Есть расхождения", "Проверка не завершена"][info["exit"]]
    lines = [
        "# Проверка защиты MyShop",
        "",
        f"**{verdict}.** {info['at']} · {CRS} · web",
        "",
        "Стенд запускает отдельную копию без внешней сети для каждой сборки. "
        "Для завершённых сборок "
        "сверены образы магазина и WAF, настройки фильтрации и файлы правил. "
        "Расширенный аудит включён только в копиях.",
        "",
    ]
    if info["exit"] == 2:
        lines += [f"Не удалось подтвердить этап «{info['stage']}». Данных для вывода мало.", ""]
    if builds:
        lines += [
            f"Сверено HTTP-запросов — **{sum(b['transactions'] for b in builds.values())}**. "
            "Сборка B содержит умышленную ошибку прав. Успешный прогон требует её обнаружения.",
            "",
            "## Кто разрешил выгрузку CSV",
            "",
            "| Сборка | Гость | Просмотрщик | Менеджер | Нарушений | Контроль WAF |",
            "|---|---:|---:|---:|---:|---|",
        ]
        for key, build in builds.items():
            shop = build["business"]
            exports = shop["exports"]
            control = " → ".join(map(str, build["controls"]))
            lines.append(
                f"| [{key}]({key}/report.html) | {shop['guest']} | {exports['viewer']['status']} "
                f"| {exports['manager']['status']} | {build['violations']} | {control} |"
            )
        if info.get("history_matches"):
            lines += [
                "",
                "В B магазин выдал CSV с созданным заказом просмотрщику при включённом WAF. "
                "Panicless открыл эпизод нарушения прав и закрыл его после отказа в C. "
                "Отказ гостю и отказы просмотрщику пришли от приложения.",
            ]
        elif len(builds) == 3:
            lines += ["", "**История сборок расходится с ожидаемой.**"]
        lines += activity_markdown(info)
        lines += [
            "",
            "## Что остановил фильтр",
            "",
            "| Проверка | " + " | ".join(builds) + " | Правила за все сборки |",
            "|---|" + "---|" * (len(builds) + 1),
        ]
        for i, case in enumerate(CASES):
            rows = [b["cases"][i] for b in builds.values()]
            rules = sorted({n for r in rows for n in r["rules"]})
            ids = ", ".join(map(str, rules)) or "—"
            cells = " | ".join(format_case(r) for r in rows)
            label = case.label + (" · наблюдение" if case.group == "observation" else "")
            lines.append(f"| {label} | {cells} | {ids} |")
        lines += [
            "",
            "Знак ⚠ отмечает расхождение с ожиданием. Для блокировки нужны "
            "согласованные результаты HTTP, NGINX и ModSecurity и ноль поступлений в приложение. "
            "Контрольное правило магазина учитывается отдельно. Для JSON показан результат "
            "разбора тела запроса в ModSecurity.",
            "",
            "Текстовые метки передаются в игнорируемом поле каталога. Код не исполняется. "
            "Отсутствие срабатывания на отдельную метку не доказывает уязвимость. "
            "Повторы одних примеров на трёх сборках не измеряют процент защиты.",
            "",
            "[Данные по каждой операции](defense.json) · [История выпусков](summary.json)",
        ]
        if any(b["business_alerts"] for b in builds.values()):
            lines += ["", "**Обнаружены предупреждения на штатном сценарии покупки.**"]
    return "\n".join(lines) + "\n"


def run_defense(base: Path) -> int:
    info = {
        "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "engine": CRS,
        "builds": {},
        "exit": 2,
        "stage": "сверка запущенного MyShop",
    }
    releases = {}
    seen: set[str] = set()
    try:
        base.mkdir(mode=0o700, parents=True)
        try:
            info["reference"] = reference()
            for build in "ABC":
                info["stage"] = f"сборка {build}"
                app, controls, proof = run_lab(build, info["reference"])
                fresh_receipts(proof, seen)
                checkout = proof["commerce"]
                window = Window(
                    baseline=f"release-{BUILDS['A']}",
                    cohort="myshop.viewer.v1",
                    policy_sha256=info["reference"]["policy_sha256"],
                    metrics=checkout.pop("metrics"),
                    checks=checkout.pop("checks"),
                )
                releases[build] = item = import_release(
                    base,
                    build,
                    [app],
                    demo=False,
                    defense=True,
                    activity={"web": window},
                    controls={"web": controls},
                )
                proof["activity"] = activity = item["report"]["activity"]["web"]
                proof["violations"] = item["report"]["violations"]
                total = len(window.checks)
                deviations = sum(r["status"] == "deviation" for r in activity["analysis"].values())
                info["builds"][build] = proof
                print(
                    f"{build} · HTTP {proof['transactions']} · "
                    f"блокировок CRS {sum(r['action'] == 'crs_block' for r in proof['cases'])} · "
                    f"бизнес-проверок {total - len(activity['failed'])}/{total} · "
                    f"отклонений {deviations} · нарушений прав {proof['violations']}",
                    flush=True,
                )
            info["stage"] = "повторная сверка MyShop"
            if reference() != info["reference"]:
                raise ValueError("The reference changed during the run")
            info["history_matches"] = history_matches(releases)
            info["commerce_matches"] = commerce_matches(info["builds"])
            info["exit"] = int(
                not info["commerce_matches"]
                or not info["history_matches"]
                or any(
                    b["business_alerts"] or any(r["met"] is False for r in b["cases"])
                    for b in info["builds"].values()
                )
            )
            info["stage"] = "завершено"
        except (ValueError, OSError, sqlite3.Error, subprocess.SubprocessError):
            print(
                f"Мало данных на этапе «{info['stage']}». Проверьте Docker и MyShop.",
                file=sys.stderr,
            )
        info["summary"] = overview(info)
        write_json(base / "summary.json", releases)
        write_json(base / "defense.json", info)
        (base / "defense.md").write_text(markdown(info), encoding="utf-8")
        print(f"Протокол защиты: {base / 'defense.md'}", flush=True)
        (base / "protection.html").write_text(render_protection(info), encoding="utf-8")
        print(f"Сводка защиты: {base / 'protection.html'}", flush=True)
        return info["exit"]
    except OSError:
        print("Не удалось сохранить отдельный протокол проверки.", file=sys.stderr)
        return 2
