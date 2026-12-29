"""Run MyShop's ordinary checkout and export tests inside its own container."""

import csv
import json
import os
import re
import sys
import time
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.cookies import SimpleCookie
from io import StringIO
from pathlib import Path
from uuid import UUID

LAB = os.getenv("MYSHOP_LAB") == "1"
ONION = os.getenv("MYSHOP_INGRESS") == "onion" and not LAB


def connection(*, reference=False):
    if LAB:
        return HTTPConnection("127.0.0.1", 8000, timeout=5)
    if ONION and not reference:
        # This module is present only in the isolated Chutney image. No direct fallback.
        from onion_client import local_service

        return local_service()
    return HTTPConnection("127.0.0.1" if ONION else "waf", 8081 if reference else 8080, timeout=5)


def require(condition):
    if not condition:
        raise ValueError("Invalid shop response or audit record")


class UnexpectedHTTP(ValueError):
    """Fixed labels and HTTP codes only. A failed logout must not hide a failed checkout."""

    def __init__(self, path, post, status):
        super().__init__("Unexpected MyShop status")
        step = {
            "/api/login": "login",
            "/api/products": "catalog",
            "/api/orders": "checkout" if post else "orders",
            "/api/orders/export": "export",
            "/api/logout": "logout",
        }.get(path, "other")
        self.sample = {"step": step, "status": status}

    def steps(self):
        first = self.__context__
        return ([first.sample] if isinstance(first, UnexpectedHTTP) else []) + [self.sample]


def request(path, *, cookie=None, payload=None, expected=(200,)):
    headers = {"Cookie": cookie} if cookie else {}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    body = json.dumps(payload) if payload is not None else None
    with closing(connection()) as client:
        client.request("POST" if body else "GET", path, body, headers)
        return _reply(client, path, payload is not None, expected)


def _reply(client, path, post, expected):
    response = client.getresponse()
    if not LAB:
        require(response.headers.get("X-Panicless-Proxy") == "modsecurity-crs/4.32.0")
    require("X-Panicless-Blocked-Operation" not in response.headers)
    if response.status not in expected:
        raise UnexpectedHTTP(path, post, response.status)
    return response, response.read()


@contextmanager
def public_reads(ingress):
    """Reuse only an onion visit's anonymous connection. Never reopen or retry."""
    if ingress == "web":
        require(not ONION)
        yield request
        return
    require(ingress == "onion" and ONION)
    with closing(connection()) as client:
        client.connect()
        client.auto_open = False
        held = client.sock
        count = 0

        def read_public(path):
            nonlocal count
            require(path in ("/", "/api/products", "/api/me") and count < 15)
            if held is None or client.sock is not held:
                raise ConnectionError("Lost anonymous connection")
            client.request("GET", path)
            response, body = _reply(client, path, False, (200,))
            count += 1
            if count < 15 and (response.will_close or client.sock is not held):
                raise ConnectionError("Anonymous connection closed early")
            return response, body

        yield read_public
        require(count == 15)


def audit_entry(evidence_id, path=Path("/tmp/myshop-audit.jsonl")):
    # Freeze the readable prefix after the HTTP response. Other checkouts may
    # append at any moment. Only retry a partial final write, never skip a row.
    for _ in range(3):
        with path.open("rb") as log:
            size = os.fstat(log.fileno()).st_size
            if size:
                log.seek(size - 1)
                if log.read(1) == b"\n":
                    log.seek(0)
                    found = None
                    while size:
                        line = log.readline(min(1024, size))
                        require(line.endswith(b"\n"))
                        size -= len(line)
                        row = json.loads(line)
                        require(isinstance(row, dict) and isinstance(row.get("id"), str))
                        if row["id"] == evidence_id:
                            require(found is None)
                            found = row
                    require(found is not None)
                    return found
        time.sleep(0.005)
    raise ValueError("Incomplete MyShop audit entry")


def export(cookie, order, role, build, ingress, *, timings=None):
    if timings is not None:
        started = time.perf_counter_ns()
    response, body = request("/api/orders/export", cookie=cookie, expected=(200, 403))
    if timings is not None:
        timings["export_ns"] = time.perf_counter_ns() - started
    if response.status == 200:
        require(response.headers.get_content_type() == "text/csv")
        rows = csv.DictReader(StringIO(body.decode("utf-8-sig")))
        require(rows.fieldnames == ["id", "product_id", "quantity", "total"])
        require({key: str(value) for key, value in order.items()} in rows)
        decision = "allow"
    else:
        require(response.headers.get_content_type() == "application/json")
        require(isinstance(json.loads(body)["detail"], str))
        decision = "deny"

    require(response.headers["X-Decision"] == decision)
    evidence_id = response.headers["X-Evidence-ID"]
    require(UUID(evidence_id, version=4).hex == evidence_id)
    audit = audit_entry(evidence_id)
    require(
        audit
        == {
            "id": evidence_id,
            "build": build,
            "ingress": ingress,
            "role": role,
            "decision": decision,
        }
    )
    return {
        "role": role,
        "id": evidence_id,
        "decision": decision,
        "status": response.status,
        "audit": audit,
    }


def measure_header(signals, key, response):
    values = response.headers.get_all("X-Content-Type-Options", [])
    sample = signals.setdefault(key, {"hits": 0, "total": 0})
    sample["total"] += 1
    sample["hits"] += int(len(values) == 1 and values[0].strip().lower() == "nosniff")


def fresh_session(response):
    (header,) = response.headers.get_all("Set-Cookie", [])
    cookies = SimpleCookie(header)
    (session,) = cookies.values()
    cookie = f"{session.key}={session.coded_value}"
    require(re.fullmatch(r"myshop_session=[a-f0-9]{64}", cookie))
    return cookie


def check_role(role, product, build, ingress, *, headers=None, timings=None):
    response, body = request("/api/login", payload={"role": role})
    require(json.loads(body)["role"] == role)
    cookie = fresh_session(response)
    try:
        purchase = {"product_id": product["id"], "quantity": 2}
        if timings is not None:
            started = time.perf_counter_ns()
        _, body = request("/api/orders", payload=purchase, cookie=cookie, expected=(201,))
        if timings is not None:
            timings["checkout_ns"] = time.perf_counter_ns() - started
        order = json.loads(body)
        require(type(order["id"]) is int)
        require(order == dict(purchase, id=order["id"], total=product["price"] * 2))
        response, body = request("/api/orders", cookie=cookie)
        if headers is not None:
            measure_header(headers, "account", response)
        require(order in json.loads(body))
        return export(cookie, order, role, build, ingress, timings=timings)
    finally:
        request("/api/logout", cookie=cookie, payload={}, expected=(200, 204))


def collect():
    _, body = request("/health")
    health = json.loads(body)
    build, ingress = health["build"], health["ingress"]
    require(build in ("A", "B", "C") and ingress in ("web", "onion"))
    request("/api/orders/export", expected=(401,))
    headers = {} if os.getenv("MYSHOP_HEADERS") == "1" and not LAB else None
    if headers is not None:
        response, _ = request("/")
        measure_header(headers, "storefront", response)
    response, body = request("/api/products")
    if headers is not None:
        measure_header(headers, "catalog", response)
    product = json.loads(body)[0]
    require(type(product["id"]) is int and type(product["price"]) is int)
    require(isinstance(product["name"], str) and product["name"] and product["price"] > 0)

    checks = [
        check_role(role, product, build, ingress, headers=headers) for role in ("viewer", "manager")
    ]
    result = {"build": build, "ingress": ingress, "checks": checks}
    if headers is not None:
        result["signals"] = {"nosniff": headers}
    code = int([check["decision"] for check in checks] != ["deny", "allow"])
    return result, code


def main():
    result, code = collect()
    print(json.dumps(result))
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print("Ошибка проверки MyShop или сверки с журналом приложения.", file=sys.stderr)
        sys.exit(2)
