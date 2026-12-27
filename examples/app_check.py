"""Exercise the installed FastAPI example in memory, without Docker, WAF or Tor.

Use a separate environment with the installed wheel and FastAPI. The only test
adapter is the in-process HTTP transport. The shop owns its roles and decisions.
"""

import asyncio
import importlib.util
import json
import os
import sys
from email.message import Message
from importlib.metadata import version
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

if __package__:
    from .myshop.live import check_shop, runner
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from myshop.live import check_shop, runner

from panicless.stack.bundle import ASSETS


class Client:
    def __init__(self, application, counts):
        self.application = application
        self.counts = counts

    def request(self, method, path, body, headers):
        if not path.startswith(("/api/", "/health")):
            raise ValueError("Only the fixed demo endpoints are allowed")
        payload = (body or "").encode()
        pairs = [(name.lower().encode(), value.encode()) for name, value in headers.items()]
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": [(b"host", b"fixture"), *pairs],
        }
        events = []

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            events.append(message)

        asyncio.run(self.application(scope, receive, send))
        start, *parts = events
        check_shop.require(
            start["type"] == "http.response.start"
            and parts
            and all(p["type"] == "http.response.body" for p in parts)
            and not parts[-1].get("more_body")
        )
        result = Message()
        for key, value in start["headers"]:
            result[key.decode("ascii")] = value.decode("latin-1")
        code = start["status"]
        if path == "/api/orders/export" and code != 401:
            check_shop.require(
                result["X-Panicless-Action"] == "shop.export"
                and result["X-Panicless-Decision"] == result["X-Decision"]
                and result["X-Panicless-Ref"] == result["X-Evidence-ID"]
            )
        self.counts.append(code)
        data = BytesIO(b"".join(p.get("body", b"") for p in parts))
        self.response = SimpleNamespace(status=code, headers=result, read=data.read)

    def getresponse(self):
        return self.response

    def close(self):
        pass


def exercise(directory, build, ingress):
    source = ASSETS / "shop.py"
    if source.read_bytes() != (runner.HERE / "shop.py").read_bytes():
        raise ValueError("Installed example and checkout differ")
    spec = importlib.util.spec_from_file_location("shop_fixture", source)
    shop = importlib.util.module_from_spec(spec)
    filename = directory / f"{build}-{ingress}.jsonl"
    original = check_shop.audit_entry
    counts = []
    with (
        patch.dict(
            os.environ,
            MYSHOP_BUILD=build,
            MYSHOP_INGRESS=ingress,
            MYSHOP_LAB="1",
            PANICLESS_APP_LOCAL="1",
        ),
        patch.object(check_shop, "LAB", True),
        patch.object(check_shop, "connection", lambda: Client(shop.app, counts)),
        patch.object(check_shop, "audit_entry", lambda event: original(event, filename)),
        patch("socket.socket.connect", side_effect=RuntimeError("Unexpected network")),
        patch("socket.getaddrinfo", side_effect=RuntimeError("Unexpected DNS")),
    ):
        spec.loader.exec_module(shop)
        shop.AUDIT = filename
        result, code = check_shop.collect()
    check_shop.require(len(shop.orders) == 3 and not shop.sessions)
    check_shop.require(len(counts) == 13 and counts.count(201) == 2 and counts.count(401) == 1)
    check_shop.require(len(filename.read_text().splitlines()) == 2)
    return runner.parse_result(build, ingress, code, json.dumps(result))


def check(root, *, with_history=True):
    history = {}
    codes = {}
    for build in "ABC":
        probes = [exercise(root, build, ingress) for ingress in ("web", "onion")]
        codes[build] = [result.exit_code for result in probes]
        if with_history:
            history[build] = runner.import_release(root, build, probes, demo=True, in_process=True)
    check_shop.require(codes == {"A": [0, 0], "B": [1, 0], "C": [0, 0]})
    if with_history:
        runner.verify_demo(history)
        check_shop.require(
            all(
                item["route"] == "simulation"
                for item in history["C"]["complete"]["transport"].values()
            )
        )
    return dict(
        ok=True,
        transport="ASGI in process",
        docker=False,
        tor=False,
        waf=False,
        versions={
            k: version(k) for k in ("panicless-release-core", "fastapi", "starlette", "pydantic")
        },
        app_exits=codes,
        requests=78,
        normal_purchases=12,
        decisions_checked=12,
        guest_refusals=6,
        history=with_history,
    )


if __name__ == "__main__":
    with TemporaryDirectory(prefix="in-process-") as work:
        print(json.dumps(check(Path(work)), indent=2))
