"""Exercise both standalone apps using the installed CLI, through the real edge."""

import json
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import require
from integrations.harness import MARKER, fixture, raw

from panicless.stream.signals import Event


def run(name):
    with fixture(name) as app:
        rooms = name == "booking"
        entry = "/rooms" if rooms else "/projects"
        require(
            app.proxy(entry, keepalive=rooms)
            == ({"rooms": [1, 2, 3]} if rooms else {"projects": ["atlas"]}),
            "Wrong application response",
        )
        fetch = "/reservations/export" if rooms else "/projects/export"
        app.req(fetch, 401)
        if rooms:
            app.login("viewer")
            app.req("/reservations", 201, {"room": 2, "slot": 11})
            app.req("/reservations", 409, {"room": 2, "slot": 11})
            require(json.loads(app.req("/reservations")) == [[2, 11]], "Wrong reservation")
            app.req(fetch, 403, action="export", role="viewer")
            app.login("operator")
            require(b"2,11" in app.req(fetch, action="export", role="operator"), "Empty CSV")
        else:
            app.login("reader")
            app.req("/tasks", 403, {"title": MARKER}, action="create", role="reader")
            app.req(fetch, 403, action="export", role="reader")
            app.login("editor")
            app.req("/tasks", 201, {"title": MARKER}, action="create", role="editor")
            app.req("/tasks/complete", 200, {"id": 1}, action="complete", role="editor")
            app.req(fetch, 403, action="export", role="editor")
            app.login("owner")
            require(json.loads(app.req("/tasks"))[0]["done"], "Task state")
            require(b"1,true" in app.req(fetch, action="export", role="owner"), "Wrong CSV")
        for _ in range(20):
            app.req(entry)
        doctor = app.cli("doctor")["listeners"][0]
        require(doctor["requests"] == app.count and doctor["pauses"] == 0, "Telemetry mismatch")
        decisions, events = app.rows("decisions"), app.rows("events")
        require(len(events) == app.count, "SDK is missing app events")
        for row in events:
            Event.model_validate(row)
        actual = [(r["operation"], r["role"], r["status"]) for r in decisions]
        require(
            app.expected == actual and len({r["ref"] for r in decisions}) == len(actual),
            "Independent application receipt mismatch",
        )
        s = app.snapshot()
        require(
            s["recent"]["actions"]["catalog"] == 21 and s["recent"]["actions"]["checkout"] >= 2,
            "Missing route mapping",
        )
        code, _, page = raw(app.ports["observer"], "GET", "/")
        require(
            code == 200
            and b"private-test" not in page
            and "Изменение данных" in page.decode()
            and "Список заказов" not in page.decode(),
            "Custom app labels or privacy",
        )
        return {
            "requests": app.count,
            "sdk_events": len(events),
            "origin_decisions": actual,
            "nginx": True,
            "stable_entry": True,
            "policy_switches": 2,
            "keepalive": rooms,
            "bindings": True,
            "waf": doctor["control"],
            "no_private_fields": True,
        }


if __name__ == "__main__":
    print(json.dumps({"ok": True, "booking": run("booking"), "tasks": run("tasks")}, indent=2))
