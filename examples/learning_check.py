"""Reproduce the full approval boundary, with harmless calls on the two demo origins."""

import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import command, request, require, services
from integrations.harness import fixture, raw


def change(app, mode, *flags):
    result = app.cli("mode", mode, *flags)
    listener = result["listeners"][0]
    app.ports = listener["ports"]
    require(
        listener["mode"] == mode and listener["control"] and listener["events"],
        "Mode not confirmed on the gateway",
    )
    return listener


def run(name, mode):
    rooms = name == "booking"
    export = "/reservations/export" if rooms else "/projects/export"
    read = "/rooms" if rooms else "/projects"
    viewer = "viewer" if rooms else "reader"
    operator = "operator" if rooms else "owner"
    threshold = 3 if mode == "protect" else 2
    with fixture(name) as app:
        source = app.directory / "source.json"
        draft = app.directory / "draft.json"
        code, _, data = raw(app.ports["gateway"], "GET", "/openapi.json" if rooms else "/openapi")
        require(code == 200, "Demo API schema not available")
        source.write_bytes(data)
        found = app.cli("discover", "--openapi", str(source), "--out", str(draft))
        declarations = json.loads(draft.read_bytes())
        require(
            found["routes"] == (5 if rooms else 6)
            and not found["activated"]
            and all(not r["roles"] for r in declarations["routes"]),
            "Discovery granted roles",
        )
        require(app.cli("insights")["review"] is None, "Premature activation")
        app.cli("mode", mode, expected=2)
        change(app, "observe")
        for _ in range(20):
            app.req(read)
        app.login(viewer)
        for _ in range(4):
            app.req(export, 403)
        observed = app.cli("insights")
        require(
            observed["current"] == "observe"
            and not observed["review"]
            and app.snapshot()["state"]["groups"] == 0,
            "Observe trained or restricted traffic",
        )
        change(app, "learn")
        for _ in range(20):
            app.req(read)
        app.login(operator)
        app.req(export)
        app.login(viewer)
        for _ in range(4):
            app.req(export, 403)
        first = app.cli("insights", "--target", mode)
        row = next(x for x in first["operations"] if x["operation"] == name + ".export")
        if not (first["review"] and row["would_pause"] == 4 - threshold):
            raise ValueError(f"Shadow evidence missing for {name}: {row}")
        require(
            not row["unsafe"]
            and row["roles"] == {viewer: 8, operator: 1, **({} if rooms else {"editor": 0})}
            and sum(first["hours_utc"]) >= 50
            and app.snapshot()["state"]["groups"] >= 1,
            "Unexpected decision totals",
        )
        app.req(export, 403)
        app.cli("mode", mode, "--approve", first["review"], expected=2)
        fresh = app.cli("insights", "--target", mode)
        require(fresh["review"] and first["review"] != fresh["review"], "Stale code accepted")
        app.cli(
            "mode",
            "protect" if threshold == 2 else "strict",
            "--approve",
            fresh["review"],
            expected=2,
        )
        active = change(app, mode, "--approve", fresh["review"])
        require(active["rules"] == 1, "Approval was not targeted")
        before = len(app.rows("decisions"))
        for _ in range(threshold):
            app.req(export, 403)
        app.req(export, 429)
        require(len(app.rows("decisions")) == before + threshold, "Paused operation reached app")
        original = app.cookie
        app.cookie = ""
        app.req(export, 401)
        app.login(operator)
        app.req(export)
        app.cookie = original
        app.req(read)
        app.req(export, 429)
        result = app.cli("insights", "--target", mode)
        item = next(x for x in result["operations"] if x["operation"] == name + ".export")
        require(item["paused"] == 2, "Pause did not appear in reports")
        rerun = app.start("--offline")["listeners"][0]
        require(rerun["mode"] == mode and rerun["rules"] == 1, "Confirmation lost on up")
        changed = change(app, "learn")
        require(changed["rules"] == 0, "Deactivation failed")
        for _ in range(4):
            app.req(export, 403)
        return dict(
            routes=found["routes"],
            mode=mode,
            threshold=threshold,
            shadow_would_pause=4 - threshold,
            shadow_unsafe=row["unsafe"],
            observed_without_training=True,
            stale_code_rejected=True,
            pauses=item["paused"],
            other_role_passed=True,
            guest_reached_app=True,
            rerun=True,
            deactivated=True,
        )


def shop():
    with TemporaryDirectory(prefix="panicless-review-") as work:
        d = Path(work)
        command(d, "init", "--example", "myshop", "--yes", "--ingress", "both")
        try:
            active = services(command(d, "up"))
            untouched = active["onion"]["ports"]
            rows = services(command(d, "mode", "learn"))
            require(
                rows["onion"]["mode"] == "protect" and rows["onion"]["ports"] == untouched,
                "Unrelated profile was reconfigured",
            )
            port = rows["web"]["ports"]["gateway"]
            path = "/api/orders/export"
            _, manager = request(port, "/api/login", 200, {"role": "manager"})
            request(port, path, 200, cookie=manager)
            _, viewer = request(port, "/api/login", 200, {"role": "viewer"})
            for _ in range(4):
                request(port, path, 403, cookie=viewer)
            strict = command(d, "insights", "--target", "strict")
            require(
                strict["review"] and strict["operations"][-1]["would_pause"] == 2,
                "No review for shop export",
            )
            command(
                d, "mode", "strict", "--ingress", "onion", "--approve", strict["review"], expected=2
            )
            result = services(command(d, "mode", "strict", "--approve", strict["review"]))
            port = result["web"]["ports"]["gateway"]
            for code in (403, 403, 429):
                request(port, path, code, cookie=viewer)
            request(port, path, 200, cookie=manager)
            request(port, "/api/orders", 201, {"product_id": 1, "quantity": 1}, viewer)
            check = services(command(d, "doctor"))
            require(
                check["onion"]["requests"] == 0 and check["web"]["pauses"] == 1,
                "Mixed recommendations or missed a pause",
            )
            return dict(strict=True, scope_isolation=True, manager=True, checkout=True, pauses=1)
        finally:
            command(d, "down", "--purge")


if __name__ == "__main__":
    print(
        json.dumps(
            {
                "ok": True,
                "booking": run("booking", "protect"),
                "tasks": run("tasks", "strict"),
                "myshop": shop(),
            },
            indent=2,
        )
    )
