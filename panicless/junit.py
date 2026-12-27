"""Read only test outcomes from a bounded, local JUnit XML report."""

from io import BytesIO
from pathlib import Path
from typing import Literal
from xml.etree.ElementTree import Element, ParseError

from defusedxml.ElementTree import iterparse

from .inputs import read_input

type Outcome = Literal["passed", "failed", "skipped", "error"]

_MAX_BYTES = 2 * 1024 * 1024
_MAX_CASES = 10_000
_MAX_ELEMENTS = 50_000
_MAX_DEPTH = 32
_OUTCOMES: dict[str, Outcome] = {"failure": "failed", "error": "error", "skipped": "skipped"}


def _outcome(case: Element) -> Outcome:
    outcome: Outcome = "passed"
    for child in case:
        if child.tag in {"system-out", "system-err", "properties"}:
            continue
        if child.tag not in _OUTCOMES or outcome != "passed":
            raise ValueError("Неоднозначный статус теста")
        outcome = _OUTCOMES[child.tag]
    return outcome


def _parse(data: bytes, test_ids: set[str]) -> dict[str, Outcome]:
    results: dict[str, Outcome] = {}
    stack: list[str] = []
    elements = cases = 0
    events = iterparse(
        BytesIO(data),
        events=("start", "end"),
        forbid_dtd=True,
        forbid_entities=True,
        forbid_external=True,
    )
    for event, node in events:
        if event == "start":
            elements += 1
            if elements > _MAX_ELEMENTS or len(stack) >= _MAX_DEPTH:
                raise ValueError("Превышен лимит структуры XML")
            if not stack and node.tag not in {"testsuite", "testsuites"}:
                raise ValueError("Неизвестный формат отчёта")
            parent = stack[-1] if stack else None
            if node.tag == "testsuite" and parent not in {None, "testsuite", "testsuites"}:
                raise ValueError("Нарушена структура набора тестов")
            if node.tag == "testsuites" and parent is not None:
                raise ValueError("Вложенный отчёт JUnit")
            if node.tag == "testcase" and parent != "testsuite":
                raise ValueError("Проверка вне набора тестов")
            if node.tag in _OUTCOMES and parent != "testcase":
                raise ValueError("Результат вне проверки")
            stack.append(node.tag)
            continue

        stack.pop()
        if node.tag != "testcase":
            continue
        cases += 1
        name = node.get("name")
        if not name or cases > _MAX_CASES:
            raise ValueError("Некорректный набор проверок")
        aliases = {name}
        if classname := node.get("classname"):
            aliases.add(f"{classname}.{name}")
        matches = test_ids & aliases
        if len(matches) > 1 or results.keys() & matches:
            raise ValueError("Неоднозначная привязка теста")
        if matches:
            results[matches.pop()] = _outcome(node)
        node.clear()
    return results


def read_junit(path: Path, test_ids: set[str]) -> dict[str, Outcome]:
    """Match exact name or classname.name. Missing tests stay absent."""
    try:
        return _parse(read_input(path, _MAX_BYTES), test_ids)
    except (OSError, ParseError, ValueError, LookupError):
        # Parser exceptions can contain private paths, entity names or report text.
        raise ValueError("Некорректный или неоднозначный локальный отчёт JUnit") from None
