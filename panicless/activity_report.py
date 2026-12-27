"""Static presentation of local business evidence and descriptive rate comparisons."""

from html import escape

_METRICS = {
    "orders.large": "Крупные заказы",
    "orders.failed": "Ошибки при покупке",
    "export.viewer": "Выдача CSV просмотрщику",
}

LABELS = {
    "guest.list": "Доступ гостя к списку заказов",
    "guest.order": "Оформление заказа гостем",
    "catalog.prices": "Цены товаров в каталоге",
    "viewer.login": "Вход просмотрщика",
    "orders.initial": "Начальный состав заказов",
    "orders.zero": "Отказ при нулевом количестве",
    "orders.over": "Отказ при 100 единицах",
    "orders.fraction": "Отказ при дробном количестве",
    "orders.retired": "Отказ для отсутствующего товара",
    "orders.unchanged": "Сохранность списка после отказов",
    "orders.one": "Цена одной единицы по каталогу",
    "orders.limit": "Стоимость 99 единиц по каталогу",
    "orders.saved": "Проверка дубликатов заказа",
    "orders.batch": "Сверка серии покупок со списком",
    "viewer.logout": "Выход просмотрщика и удаление cookie",
    "session.ended": "Сброс роли после выхода",
    "guest.after": "Доступ к списку после выхода",
    "manager.login": "Вход менеджера",
    "manager.csv": "Состав и суммы CSV",
    "manager.logout": "Выход менеджера и удаление cookie",
}


def ratio(rate: dict | None) -> str:
    return f"{rate['hits']} из {rate['total']}" if rate and rate["total"] else "—"


def change(delta: float) -> str:
    return (f"{delta:+.1f}" if delta else "0").replace(".", ",") + " п. п."


def interpretation(result: dict) -> tuple[str, str]:
    match result["status"]:
        case "baseline":
            return "ok", "Эталон"
        case "deviation":
            return "gap", "Отклонение"
        case "stable":
            return "ok", "В пределах порога"
        case _:
            return "gap", {
                "small_sample": "Мало данных",
                "missing_baseline": "Нет эталона",
                "incompatible": "Несопоставимо",
            }[result["reason"]]


def metric_table(profile: dict) -> str:
    window = profile["window"]
    body = []
    for name, result in profile["analysis"].items():
        tone, title = interpretation(result)
        ref = result["reference"]
        detail = f"<small>Было {ratio(ref)}</small>" if ref is not None else ""
        delta = (
            f"<small>{change(result['delta_pp'])}</small>" if result["delta_pp"] is not None else ""
        )
        body.append(
            f'<tr><th scope="row">{escape(_METRICS.get(name, name))}</th>'
            f'<td><b class="status">{ratio(window["metrics"][name])}</b>{detail}</td>'
            f'<td><b class="status {tone}">{title}</b>{delta}</td></tr>'
        )
    return (
        '<table aria-label="Сравнение с эталоном"><thead><tr>'
        '<th scope="col">Показатель</th><th scope="col">Сейчас</th>'
        f'<th scope="col">Оценка</th></tr></thead><tbody>{"".join(body)}</tbody></table>'
    )


def business_table(profile: dict) -> str:
    checks = profile["window"]["checks"]
    if not checks:
        return ""
    rows = []
    for name, row in checks.items():
        if not row["reached"]:
            status = "До магазина не дошло"
        elif row["status"] != row["expected"]:
            status = "Другой код"
        elif not row["body_ok"]:
            status = "Ответ не совпал"
        else:
            status = "Совпало"
        tone = "bad" if name in profile["failed"] else "ok"
        rows.append(
            f'<tr><th scope="row">{escape(LABELS.get(name, name))}</th>'
            f"<td>{row['expected']} → {row['status']}</td>"
            f'<td><b class="{tone}">{status}</b></td></tr>'
        )
    opened = " open" if profile["failed"] else ""
    return (
        f"<details{opened}><summary>Проверки покупок · "
        f"{len(checks) - len(profile['failed'])} из {len(checks)} пройдено</summary>"
        '<table aria-label="Бизнес-проверки"><thead><tr><th scope="col">Сценарий</th>'
        '<th scope="col">План → факт</th><th scope="col">Результат</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></details>"
    )


def render_activity(report: dict) -> str:
    panels = []
    for ingress, profile in report.get("activity", {}).items():
        window = profile["window"]
        note = ""
        if profile["failed"]:
            note = '<p class="bad"><b>Есть расхождения в бизнес-проверках.</b></p>'
        if any(m["status"] == "deviation" for m in profile["analysis"].values()):
            note += '<p class="gap">Сверьте состав выборки и условия проверки с эталоном.</p>'
        panels.append(
            f"<section><h2>Показатели · {escape(ingress.capitalize())}</h2>{note}"
            f'<p class="meta">Эталон {escape(window["baseline"])} · '
            f"от {profile['minimum']} наблюдений в каждой выборке · "
            f"порог {profile['threshold_pp']} п. п.</p>{metric_table(profile)}"
            '<p class="meta">Малая выборка ограничивает оценку доли. Права на экспорт '
            "проверяются по каждому решению приложения.</p>"
            f"{business_table(profile)}</section>"
        )
    if panels:
        for missing in report["transport"].keys() - report["activity"].keys():
            panels.append(
                f'<p class="gap">{escape(missing.capitalize())} · '
                "Показатели и бизнес-проверки не поступили.</p>"
            )
    return "".join(panels)
