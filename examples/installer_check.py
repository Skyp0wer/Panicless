"""Verify the installed CLI in an empty directory on its own disposable MyShop.

No target URLs, Docker project names, credentials or outside services are accepted.
"""

import json
import os
import shutil
import subprocess
import time
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory


def require(value, message):
    if not value:
        raise ValueError(message)


def command(directory, *args, expected=0, executable=None):
    executable = executable or shutil.which("panicless")
    require(executable, "Install the wheel and check PATH")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONNOUSERSITE"] = "1"
    result = subprocess.run(
        [executable, *args, "--json"],
        env=env,
        cwd=directory,
        capture_output=True,
        timeout=2000,
        stdin=subprocess.DEVNULL,
    )
    data = json.loads(result.stdout)
    require(
        result.returncode == expected and data["ok"] == (expected == 0),
        f"CLI {args[0]} returned {result.returncode} ({data.get('error', 'check status')})",
    )
    return data


def request(port, path, expected, body=None, cookie=""):
    client = HTTPConnection("127.0.0.1", port, timeout=4)
    headers = {"Cookie": cookie} if cookie else {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        client.request(
            "POST" if body is not None else "GET",
            path,
            json.dumps(body) if body is not None else None,
            headers,
        )
        response = client.getresponse()
        data = response.read(1024 * 1024)
        require(
            response.status == expected and response.getheader("X-Panicless-Proxy"),
            f"Expected {expected}, received {response.status}",
        )
        return data, response.getheader("Set-Cookie", "").split(";", 1)[0]
    finally:
        client.close()


def exercise(port):
    for _ in range(20):
        request(port, "/api/products", 200)
    _, viewer = request(port, "/api/login", 200, {"role": "viewer"})
    require(viewer.startswith("myshop_session="), "Missing demo session")
    request(port, "/api/orders", 201, {"product_id": 1, "quantity": 1}, viewer)
    for code in (403, 403, 403, 429):
        request(port, "/api/orders/export", code, cookie=viewer)
    request(port, "/api/orders", 200, cookie=viewer)
    for code in (422, 422, 422, 429):
        request(port, "/api/orders", code, {"product_id": 1, "quantity": 0}, viewer)
    request(port, "/api/orders", 201, {"product_id": 2, "quantity": 1}, viewer)
    request(port, "/api/logout", 200, {}, viewer)
    for code in (401, 401, 401, 429):
        request(port, "/api/orders", code, cookie=viewer)
    _, manager = request(port, "/api/login", 200, {"role": "manager"})
    csv, _ = request(port, "/api/orders/export", 200, cookie=manager)
    require(b"id,product_id,quantity,total" in csv, "Missing export")
    require(len(csv.splitlines()) == 4, "Expected two orders in this session's own demo origin")


def services(report):
    rows = {r["ingress"]: r for r in report["listeners"]}
    require(
        set(rows) == {"web", "onion"} and all(r["ok"] for r in rows.values()),
        "Expected two separate local entrances",
    )
    return rows


def check(directory):
    before = command(directory, "preflight")
    require(before["source"] == "demo" and not any(directory.iterdir()), "Changed empty directory")
    start = time.monotonic()
    command(directory, "init", "--example", "myshop", "--ingress", "both", "--yes")
    original = (directory / "panicless.json").read_bytes()
    command(directory, "init", "--yes", expected=2)
    require(original == (directory / "panicless.json").read_bytes(), "Settings changed")
    try:
        first = services(command(directory, "up"))
        elapsed = time.monotonic() - start
        require(all(r["requests"] == 0 for r in first.values()), "Startup trained the profile")
        require(
            len({port for r in first.values() for port in r["ports"].values()}) == 4,
            "Overlapping ports",
        )
        ready = command(directory, "preflight", "--offline")
        require(ready["source"] == "settings" and ready["offline_ready"], "Missing local images")
        require(not ready["protection_checked"], "Preflight should not report protection")
        again = services(command(directory, "up", "--offline"))
        require(all(again[k]["ports"] == first[k]["ports"] for k in first), "Lost a binding")
        exercise(first["web"]["ports"]["gateway"])
        rows = services(command(directory, "doctor"))
        require(rows["onion"]["requests"] == 0, "Traffic leaked between profiles")
        exercise(first["onion"]["ports"]["gateway"])
        rows = services(command(directory, "status"))
        for r in rows.values():
            require(r["control"] is None and r["application"] is None, "Active check in status")
            require(r["pauses"] == 3 and r["groups"] >= 1, "Missing real traffic")
        command(directory, "down")
        command(directory, "doctor", expected=2)
        restored = services(command(directory, "up", "--offline"))
        require(
            all(
                restored[k]["groups"] == r["groups"] and restored[k]["pauses"] == 3
                for k, r in rows.items()
            ),
            "Lost profile on restart",
        )
        return {
            "ok": True,
            "fresh_directory": True,
            "preflight": ready,
            "tor_transport": "not-tested",
            "seconds_init_up": round(elapsed, 2),
            "offline_repeat": True,
            "restored": True,
            "profile_isolation": True,
            "results": {
                k: {key: r[key] for key in ("groups", "requests", "pauses", "events", "storage")}
                for k, r in rows.items()
            },
        }
    finally:
        command(directory, "down", "--purge")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="panicless-check-") as work:
        print(json.dumps(check(Path(work)), indent=2))
