"""Mounted read-only inside the disposable shop. No published or routable interface."""

import json
import os
import re
import socket
import subprocess
import sys
import time
from collections import Counter
from contextlib import closing, contextmanager, suppress
from hashlib import sha256
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode
from uuid import uuid4

ARRIVALS = Path("/tmp/defense-arrivals")


def require_isolation():
    active = {
        name
        for _, name in socket.if_nameindex()
        if int(Path("/sys/class/net", name, "flags").read_text(), 16) & 1
    }
    if (
        active != {"lo"}
        or len(Path("/proc/net/route").read_text().splitlines()) != 1
        or socket.gethostbyname("waf") != "127.0.0.1"
        or os.environ.get("MYSHOP_INGRESS") != "web"
        or "MYSHOP_LAB" in os.environ
        or ARRIVALS.exists()
    ):
        raise ValueError("An unused, isolated MyShop namespace is required")


async def observed(scope, receive, send):
    """Count entries at the ASGI boundary, independently from proxy and HTTP results."""
    from shop import app

    if scope["type"] == "http":
        op = dict(scope["headers"]).get(b"x-panicless-operation", b"")
        if op and not re.fullmatch(b"[a-f0-9]{32}", op):
            raise ValueError("Invalid operation ID")
        with ARRIVALS.open("ab") as stream:
            stream.write((op or b"shop") + b"\n")
    await app(scope, receive, send)


def ready(server):
    for _ in range(120):
        if server.poll() is not None:
            break
        for port in (18000, 8080, 8081):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    pass
            except OSError:
                break
        else:
            return
        time.sleep(0.1)
    raise RuntimeError("The shop or WAF did not start")


def measure(case):
    op = uuid4().hex
    headers = {"X-Panicless-Operation": op}
    if case.content_type:
        headers["Content-Type"] = case.content_type
    suffix = "?" + urlencode({"note": case.note}) if case.note else ""
    with closing(HTTPConnection("waf", 8080, timeout=5)) as client:
        client.request(case.method, case.path + suffix, case.body, headers)
        response = client.getresponse()
        content = response.read()
        if response.headers.get("X-Panicless-Proxy") != "modsecurity-crs/4.32.0":
            raise ValueError("Missing proxy marker")
        result = {"id": op, "status": response.status}
        if case.key == "client" and response.status == 200:
            result["asset"] = sha256(content).hexdigest()
        return result


@contextmanager
def application(build):
    require_isolation()
    if build not in ("A", "B", "C"):
        raise ValueError("Unknown demo build")
    # Only the server process may enable the existing negative-control build B.
    # The independent test client always uses the WAF in web mode.
    args = [
        sys.executable,
        "-m",
        "uvicorn",
        "workload:observed",
        "--host",
        "127.0.0.1",
        "--port",
        "18000",
        "--no-proxy-headers",
        "--no-access-log",
        "--log-level",
        "warning",
    ]
    with subprocess.Popen(
        args,
        env={**os.environ, "MYSHOP_BUILD": build, "MYSHOP_LAB": "1"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as server:
        try:
            ready(server)
            yield
        finally:
            server.terminate()
            with suppress(subprocess.TimeoutExpired):
                server.wait(timeout=3)
            if server.poll() is None:
                server.kill()


def collect_all(build):
    with application(build):
        from cases import CASES
        from check_shop import collect
        from commerce import Cart
        from control import measure_all

        readings = {case.key: measure(case) for case in CASES}
        app, code = collect()
        commerce = Cart().run(build)
        controls = measure_all()
        counts = Counter(ARRIVALS.read_text().splitlines())
        for reading in [*readings.values(), *commerce.values()]:
            reading["arrivals"] = counts.pop(reading["id"], 0)
        business = counts.pop("shop", 0)
        if counts != Counter(op["id"] for op in controls if op["status"] == 200):
            raise ValueError("Unexpected application receipts")
        return dict(
            application=app,
            code=code,
            controls=controls,
            readings=readings,
            commerce=commerce,
            business_arrivals=business,
        )


def ordinary():
    """Only the fixed C workflow. No local or remote address can be supplied."""
    with application("C"):
        from check_shop import fresh_session, request, require

        statuses = []
        for i in range(1000):
            role = "viewer" if i % 2 == 0 else "manager"
            logged, body = request("/api/login", payload={"role": role}, expected=range(100, 600))
            statuses.append(logged.status)
            if logged.status != 200:
                time.sleep(0.006)
                continue
            require(json.loads(body) == {"role": role})
            cookie = fresh_session(logged)
            purchase = {"product_id": 1, "quantity": 2}
            for path, data in (("/api/orders", purchase), ("/api/me", None), ("/api/logout", {})):
                response, body = request(
                    path, cookie=cookie, payload=data, expected=range(100, 600)
                )
                statuses.append(response.status)
                if path == "/api/orders" and response.status == 201:
                    order = json.loads(body)
                    require(all(order.get(k) == v for k, v in purchase.items()))
                if path == "/api/me" and response.status == 200:
                    require(json.loads(body) == {"role": role})
                if path == "/api/logout" and response.status == 200:
                    require(json.loads(body) == {"role": None})
            time.sleep(0.006)
        arrivals = ARRIVALS.read_text().splitlines() if ARRIVALS.exists() else []
        require(set(arrivals) <= {"shop"})
        return dict(statuses=statuses, arrivals=len(arrivals))


if __name__ == "__main__":
    print(json.dumps(ordinary() if sys.argv[1] == "ordinary" else collect_all(sys.argv[1])))
