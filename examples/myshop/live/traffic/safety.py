"""Fixed role and checkout regression, only inside the disposable MyShop namespace."""

import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from check_shop import ONION, UnexpectedHTTP, check_role, export, fresh_session, request, require
from journey import read, ready

AUDIT = Path("/tmp/myshop-audit.jsonl")
CSV = "/api/orders/export"
ORDERS = "/api/orders"
# Fixed business fixtures. Values never appear in observation reports.
INVALID = {"product_id": 1, "quantity": 0}
MISSING = {"product_id": 999, "quantity": 1}
CORRECTED = {"product_id": 1, "quantity": 1}


def isolation():
    if ONION:
        from onion_client import _isolated

        _isolated()
    else:
        from workload import require_isolation

        require_isolation()


def guard_mode():
    request("/health")
    for _ in range(60):
        current = read()
        if (
            current["delivery"] == "live"
            and current["guard"] is not None
            and current["orders_guard"] is current["guard"]
        ):
            return current["guard"]
        time.sleep(0.05)
    raise ValueError("Missing protection signal")


def login(role, *, cookie=None):
    response, body = request("/api/login", cookie=cookie, payload={"role": role})
    require(json.loads(body) == {"role": role})
    return fresh_session(response)


def denied(cookie):
    before = AUDIT.stat().st_size if AUDIT.exists() else 0
    result = export(cookie, None, "viewer", "C", "onion" if ONION else "web")
    require(result["decision"] == "deny" and AUDIT.stat().st_size > before)
    return result["status"]


def paused(cookie, action="export", payload=None):
    before = AUDIT.stat().st_size if AUDIT.exists() else 0
    operation = CSV if action == "export" else ORDERS
    response, body = request(operation, cookie=cookie, payload=payload, expected=(429,))
    detail = (
        "Export temporarily paused" if action == "export" else "Repeated request temporarily paused"
    )
    require(
        response.headers.get_all("X-Panicless-Guard") == [action + "-cooldown"]
        and response.headers.get_all("Cache-Control") == ["no-store"]
        and response.headers.get_all("X-Content-Type-Options") == ["nosniff"]
        and response.headers.get_content_type() == "application/json"
        and json.loads(body) == {"detail": detail}
        and "X-Decision" not in response.headers
        and "X-Evidence-ID" not in response.headers
        and before == (AUDIT.stat().st_size if AUDIT.exists() else 0)
    )
    (remaining,) = response.headers.get_all("Retry-After")
    require(remaining.isdecimal() and 1 <= int(remaining) <= 15)
    return int(remaining)


def logout(cookie):
    request("/api/logout", cookie=cookie, payload={})


def cooldown():
    """Exactly 20 business requests. No session or order data leave this container."""
    isolation()
    viewer = login("viewer")
    refusals = [denied(viewer) for _ in range(3)]
    start = time.monotonic()
    first = paused(viewer)

    # Same ingress and network address, different sessions. A denial must
    # still be an application decision, and a manager must still get CSV.
    other = login("viewer")
    independent = denied(other)
    manager = login("manager")
    _, body = request("/api/products", cookie=viewer)
    product = json.loads(body)[0]
    purchase = {"product_id": product["id"], "quantity": 2}
    response, body = request("/api/orders", payload=purchase, cookie=viewer, expected=(201,))
    order = json.loads(body)
    require(order == dict(purchase, id=order["id"], total=product["price"] * 2))
    _, body = request("/api/orders", cookie=viewer)
    require(order in json.loads(body))
    ingress = "onion" if ONION else "web"
    managers = [export(manager, order, "manager", "C", ingress)["status"] for _ in range(2)]
    _, body = request("/api/me", cookie=viewer)
    require(json.loads(body) == {"role": "viewer"})
    guest, _ = request(CSV, expected=(401,))

    # The second pause must not extend the first. Verify the ORIGINAL deadline.
    time.sleep(max(0, start + 2.2 - time.monotonic()))
    second = paused(viewer)
    require(second < first)
    time.sleep(max(0, start + 15.3 - time.monotonic()))
    restored = denied(viewer)
    for cookie in (viewer, other, manager):
        logout(cookie)
    return dict(
        denials=refusals,
        retry_after=[first, second],
        independent=independent,
        guest=guest.status,
        manager=managers,
        checkout=response.status,
        restored=restored,
    )


def refused(cookie, payload=None):
    expected = 401 if payload is None else 422 if payload == INVALID else 404
    response, body = request(ORDERS, cookie=cookie, payload=payload, expected=(expected,))
    require("X-Panicless-Guard" not in response.headers and "detail" in json.loads(body))
    return response.status


def order_cooldown():
    """Twenty business requests. Recover by signing in or correcting the order now."""
    isolation()
    original = login("viewer")
    logout(original)
    reads = [refused(original) for _ in range(3)]
    read_start = time.monotonic()
    first_read = paused(original, "orders")
    viewer = login("viewer", cookie=original)
    require(viewer != original)
    fresh, body = request(ORDERS, cookie=viewer)
    before = json.loads(body)
    require(time.monotonic() - read_start < first_read)
    writes = [refused(viewer, INVALID) for _ in range(3)]
    start = time.monotonic()
    first_write = paused(viewer, "checkout", INVALID)
    accepted, body = request(ORDERS, cookie=viewer, payload=CORRECTED, expected=(201,))
    order = json.loads(body)
    require(order == dict(CORRECTED, id=order["id"], total=790))
    manager = login("manager")
    independent = refused(manager, INVALID)
    _, body = request(ORDERS, cookie=manager)
    require(json.loads(body) == [*before, order])
    # Make sure both successful requests happened during their respective pauses.
    require(time.monotonic() - start < first_write)
    time.sleep(max(0, start + 15.3 - time.monotonic()))
    resumed_write = refused(viewer, INVALID)
    resumed_read = refused(original)
    logout(viewer)
    logout(manager)
    return dict(
        reads=reads,
        writes=writes,
        retry_after=[first_read, first_write],
        signed_in=fresh.status,
        corrected=accepted.status,
        independent=independent,
        added=1,
        restored=[resumed_read, resumed_write],
    )


def other_checks(active):
    """Same denial cases in observer-off and policy-off controls. No real accounts."""
    isolation()
    viewer = login("viewer")
    if not active:
        require(guard_mode() is False)
    out = {}
    for name, payload in (("invalid", INVALID), ("missing", MISSING), ("stale", None)):
        if payload is None:
            logout(viewer)
        codes = [refused(viewer, payload) for _ in range(3)]
        if active:
            paused(viewer, "orders" if payload is None else "checkout", payload)
            codes.append(429)
        else:
            codes.append(refused(viewer, payload))
        out[name] = codes
    out["guests"] = [refused(None) for _ in range(4)]
    return out


def short_check(active):
    """No monitoring dependency for the edge decision. A separate off-mode control."""
    isolation()
    if not active:
        ready()
        require(guard_mode() is False)
    cookie = login("viewer")
    decisions = [denied(cookie) for _ in range(3)]
    if active:
        paused(cookie)
        decisions.append(429)
    else:
        decisions.append(denied(cookie))
    logout(cookie)
    return decisions


def ordinary_pair():
    """Two simultaneous customers share an ingress. Return timings, not identifiers."""
    isolation()
    ready()
    active = guard_mode()

    def visit(role):
        start = time.perf_counter_ns()
        _, body = request("/api/products")
        product = json.loads(body)[0]
        times = {}
        record = check_role(role, product, "C", "web", timings=times)
        require(record["status"] == (200 if role == "manager" else 403))
        times["durations_ns"] = time.perf_counter_ns() - start
        return times

    timings = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for _ in range(10):
            timings.extend(pool.map(visit, ("viewer", "manager")))
            time.sleep(0.03)
    return {"active": active, **{k: [r[k] for r in timings] for k in timings[0]}}


if __name__ == "__main__":
    stage = sys.argv[1]
    require(
        not ONION
        and stage
        in (
            "offline",
            "disabled",
            "cooldown",
            "buyers",
            "order-cooldown",
            "order-offline",
            "order-disabled",
        )
    )
    if stage == "buyers":
        try:
            result = ordinary_pair()
        except UnexpectedHTTP as failure:
            print(json.dumps(failure.steps()))
            sys.exit(3)
    elif stage == "cooldown":
        result = cooldown()
    elif stage == "order-cooldown":
        result = order_cooldown()
    elif stage in ("order-offline", "order-disabled"):
        result = other_checks(stage == "order-offline")
    else:
        result = short_check(stage == "offline")
    print(json.dumps(result))
