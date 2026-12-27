"""Fixed benign requests for the disposable MyShop. No target or input supplied at run time."""

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class Case:
    key: str
    label: str
    group: Literal["ordinary", "policy", "parser", "signal", "observation"] = "ordinary"
    family: str = ""
    path: str = "/api/products"
    note: str = ""
    method: str = "GET"
    body: str | None = None
    content_type: str = ""


# MyShop ignores "note". The three lexical markers are plain text with no program,
# database statement or template body. The last is observational, with no pass criterion.
CASES = (
    Case("home", "Витрина", path="/"),
    Case("styles", "Стили магазина", path="/shop.css"),
    Case("base_styles", "Базовые стили", path="/simple.css"),
    Case("client", "Код витрины", path="/shop.js"),
    Case("session", "Гостевая сессия", path="/api/me"),
    Case("catalog", "Каталог"),
    Case("coffee", "Акцент и апостроф", note="L’Éthiopie & café"),
    Case("blend", "Английское название", note="Select Blend"),
    Case("percent", "Кириллица и процент", note="Бразилия 100%"),
    Case("unicode", "Кавычки в названии", note="Кофе «День и ночь»"),
    Case(
        "method",
        "Метод вне списка",
        "policy",
        "911100",
        method="PUT",
        body="{}",
        content_type="application/json",
    ),
    Case(
        "format",
        "Тип данных вне списка",
        "policy",
        "920420",
        method="POST",
        body="coffee,250",
        content_type="text/csv",
    ),
    Case(
        "bad_json",
        "Незавершённый JSON",
        "parser",
        method="POST",
        body="{",
        content_type="application/json",
    ),
    Case("markup", "Метка разметки (XSS)", "signal", "941", note="<script>"),
    Case("sql_words", "Два ключевых слова SQL", "signal", "942", note="UNION SELECT"),
    Case("template", "Открывающая метка PHP", "observation", note="<?php"),
    Case("return", "Каталог после проверок"),
)
