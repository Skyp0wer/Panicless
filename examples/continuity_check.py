"""Continuous synthetic checkout traffic across real Docker image transitions.

Run on the trusted source tree with the matching CLI. Only temporary MyShop,
fixed operations, two local ingress paths and synthetic data. No target arguments.
"""

import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from typing import NamedTuple
from unittest.mock import patch
from uuid import uuid4

if __package__:
    from .installer_check import command, require, services
    from .myshop.live.onion.update import gateway_runs, previous
    from .myshop.live.onion.update import latency as distribution
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from installer_check import command, require, services
    from myshop.live.onion.update import gateway_runs, previous
    from myshop.live.onion.update import latency as distribution

from panicless.stack import health, revision, watch
from panicless.stack.bundle import contexts
from panicless.stack.compose import image_name
from panicless.stack.engine import Engine, IngressBusy, activate, receipt
from panicless.stack.settings import SetupError, Site

ORDERS = "/api/orders"
CSV = ORDERS + "/export"
ORDER = {"product_id": 1, "quantity": 2}
INVALID = {"product_id": 1, "quantity": 0}


def finish_order(client, data, release):
    if release is None:
        time.sleep(0.85)
    else:
        # Keep making progress within NGINX's idle read timeout. The final
        # byte must still be outstanding when the relay reaches its deadline.
        while not release.wait(2):
            require(len(data) > 1, "Order was held too long")
            client.send(data[:1])
            data = data[1:]
    client.send(data)


class Visit(NamedTuple):
    completed: float
    seconds: float
    checkout: bool
    held: bool
    short: bool = False


def short_response(headers, path, status, *, fresh, held):
    # Count completed customer operations on a new connection. An ordinary
    # keep-alive expiry on a second read is not proof of the short path.
    return (
        fresh
        and not held
        and (path, status) in (("/api/products", 200), ("/api/me", 200), (ORDERS, 201))
        and headers.get_all("Connection") == ["close"]
        and previous(headers)
    )


def short_path(visits, started, resumed):
    short = [
        v
        for v in visits
        if v.short and not v.held and started <= v.completed - v.seconds and v.completed <= resumed
    ]
    orders = sum(v.checkout for v in short)
    require(0 < orders < len(short), "Unconfirmed short path during gateway handover")
    return dict(purchases=orders, reads=len(short) - orders)


def window(visits, started, ended):
    # The customer threads continue to run during the ownership check.
    # A single completion time determines both the count and its latency.
    rows = [v for v in visits if started <= v.completed < ended]
    checkout = distribution(v.seconds for v in rows if v.checkout and not v.held)
    slow = sum(v.held for v in rows)
    return dict(
        purchases=checkout["samples"] + slow,
        deliberately_slow=slow,
        latency=distribution(v.seconds for v in rows if not v.held),
        checkout=checkout,
    )


def matches(evidence, count, runs):
    """Match the customer's ordered gateway sequence with the planned selections."""
    return (
        isinstance(evidence, list)
        and len(evidence) == runs
        and all(
            isinstance(row, dict)
            and set(row) == {"gateway", "purchases"}
            and row["gateway"] == ("previous" if n % 2 == 0 else "current")
            and type(row["purchases"]) is int
            and row["purchases"] > 0
            for n, row in enumerate(evidence)
        )
        and sum(row["purchases"] for row in evidence) == count
    )


class Flow:
    def __init__(self, port):
        self.port = port
        self.times: list[Visit] = []
        self.orders = []
        self.handled = []
        self.buyer = self.login("viewer")
        self.manager = self.login("manager")
        self.guard_checks = 0
        self.reused_after_s = None
        self.short_traffic = None

    def send(self, path, status, *, cookie="", body=None, hold=None, connection=None):
        headers = {"Cookie": cookie} if cookie else {}
        if body is not None:
            headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode() if body is not None else None
        start = time.monotonic()
        # A fresh connection for every POST. No automatic request retry.
        if connection is not None:
            require(body is None and not hold, "Only the two reads can share a connection")
        with (
            nullcontext(connection)
            if connection is not None
            else closing(HTTPConnection("127.0.0.1", self.port, timeout=4))
        ) as client:
            if hold:
                headers["Content-Length"] = str(len(data))
                started, release = hold
                remaining = 15 if release is not None else 1
                require(len(data) > remaining, "Order fixture too short")
                client.request("POST", path, data[:-remaining], headers)
                started.set()
                finish_order(client, data[-remaining:], release)
            else:
                client.request("GET" if data is None else "POST", path, data, headers)
            with client.getresponse() as response:
                payload = response.read(1024 * 1024)
                require(not response.length and response.status == status, "Unexpected response")
                require(
                    response.headers.get_all("X-Panicless-Proxy") == [health.PROXY],
                    "Missing gateway proof",
                )
                expected = "0" if status == 429 else "1"
                require(
                    response.headers.get_all("X-Panicless-Upstream") == [expected],
                    "Wrong response origin",
                )
                end = time.monotonic()
                self.times.append(
                    Visit(
                        end,
                        end - start,
                        path == ORDERS and status == 201,
                        bool(hold),
                        short_response(
                            response.headers,
                            path,
                            status,
                            fresh=connection is None,
                            held=bool(hold),
                        ),
                    )
                )
                return response.headers, payload

    def login(self, role):
        headers, _ = self.send("/api/login", 200, body={"role": role})
        value = headers["Set-Cookie"].split(";", 1)[0]
        require(value.startswith("myshop_session="), "Missing session")
        return value

    def buy(self, *, hold=None):
        headers, data = self.send(ORDERS, 201, body=ORDER, cookie=self.buyer, hold=hold)
        order = json.loads(data)
        require(order == dict(ORDER, id=order["id"], total=1580), "Unconfirmed order")
        self.orders.append(order["id"])
        self.handled.append((order["id"], previous(headers)))

    def gateways(self):
        return gateway_runs(old for _, old in sorted(self.handled))

    def read(self):
        _, data = self.send("/api/me", 200, cookie=self.buyer)
        require(json.loads(data) == {"role": "viewer"}, "Buyer lost the session")
        _, items = self.send("/api/products", 200)
        require(json.loads(items)[0]["id"] == 1, "Catalog missing")

    def paused(self, path, cookie, body=None):
        headers, _ = self.send(path, 429, cookie=cookie, body=body)
        seconds = int(headers["Retry-After"])
        require(0 < seconds <= 15 and headers["X-Panicless-Guard"], "Unexpected cooldown")
        return seconds

    def revisit(self, ready):
        # The buyer reads the page while the operator starts selecting a new
        # gateway. An automatic reconnect would conceal a dropped connection.
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=4)) as client:
            client.connect()
            client.auto_open = False
            stream = client.sock
            before, data = self.send("/api/me", 200, cookie=self.buyer, connection=client)
            require(
                stream is not None
                and client.sock is stream
                and previous(before)
                and json.loads(data) == {"role": "viewer"},
                "Missing original buyer connection",
            )
            started = time.monotonic()
            ready.set()
            time.sleep(2.15)
            resumed = time.monotonic()
            after, data = self.send("/api/products", 200, cookie=self.buyer, connection=client)
            require(
                client.sock is stream and previous(after) and json.loads(data)[0]["id"] == 1,
                "The second read did not return over the original gateway connection",
            )
            return started, resumed

    def guard(self, switch):
        viewer, expired = self.login("viewer"), self.login("viewer")
        self.send("/api/logout", 200, cookie=expired, body={})
        for _ in range(3):
            self.send(CSV, 403, cookie=viewer)
            self.send(ORDERS, 401, cookie=expired)
        for _ in range(2):
            self.send(ORDERS, 422, body=INVALID, cookie=viewer)
        a = self.paused(CSV, viewer)
        b = self.paused(ORDERS, expired)
        # One unfinished POST must finish on the old slot before selection changes.
        ready, started = Event(), Event()
        with ThreadPoolExecutor(2) as pool:
            visitor = pool.submit(self.revisit, ready)
            require(ready.wait(5), "Reader never started")
            slow = pool.submit(self.buy, hold=(started, None))
            require(started.wait(2), "Slow buyer never started")
            begin = time.monotonic()
            result = switch()
            end = time.monotonic()
            require(slow.done(), "Did not drain pending checkout")
            slow.result()
            paused, resumed = visitor.result()
            require(paused <= begin < resumed <= end, "Missed the idle connection during handover")
            self.reused_after_s = round(resumed - paused, 3)
            self.short_traffic = short_path(self.times, begin, resumed)
        require(
            self.paused(CSV, viewer) <= a and self.paused(ORDERS, expired) <= b,
            "A deadline was extended",
        )
        self.send(ORDERS, 422, body=INVALID, cookie=viewer)
        self.paused(ORDERS, viewer, INVALID)
        self.send(CSV, 200, cookie=self.manager)
        self.guard_checks += 1
        return result

    def deferred(self, switch):
        started, release = Event(), Event()
        with ThreadPoolExecutor(1) as pool:
            slow = pool.submit(self.buy, hold=(started, release))
            try:
                require(started.wait(3), "Buyer has not started an order")
                start = time.monotonic()
                try:
                    switch()
                except IngressBusy as reason:
                    elapsed = time.monotonic() - start
                    require(9.9 <= elapsed < 25 and not slow.done(), "Unexpected deferral")
                    return round(elapsed, 2), reason
                raise ValueError("Switched with a live order")
            finally:
                release.set()
                slow.result(timeout=5)

    def latency(self, offset):
        return distribution(v.seconds for v in self.times[offset:] if not v.held)

    def verify(self, row):
        require(row["ports"]["gateway"] == self.port, "Shop port changed")
        _, data = self.send(ORDERS, 200, cookie=self.manager)
        ids = [order["id"] for order in json.loads(data)]
        require(
            ids == [1, *sorted(self.orders)] == list(range(1, len(ids) + 1)),
            "Missing, duplicate, or unacknowledged order",
        )
        limit = time.monotonic() + 3
        while True:
            _, snap = health.snapshot(row["ports"]["observer"])
            if snap.total >= len(self.times) or time.monotonic() >= limit:
                break
            time.sleep(0.05)
        require(
            snap.total == len(self.times) and not snap.state.invalid and snap.sequenced,
            f"Expected {len(self.times)} events, observed {snap.total} · "
            f"purchases={len(self.orders)} boundaries={snap.state.gaps} "
            f"discarded={snap.state.discarded} invalid={snap.state.invalid} "
            f"sequenced={snap.sequenced}",
        )
        require(snap.paused_total == self.guard_checks * 5, "Incorrect pause total")
        require(sum(v.checkout for v in self.times) == len(self.orders), "Unmatched measurements")
        return dict(
            requests=len(self.times),
            events=snap.total,
            purchases=len(self.orders),
            gateways=self.gateways(),
            paused=snap.paused_total,
            boundaries=snap.state.gaps,
            discarded=snap.state.discarded,
            deliberately_slow=sum(v.held for v in self.times),
            checkout=distribution(v.seconds for v in self.times if v.checkout and not v.held),
            **self.latency(0),
        )


@contextmanager
def shopping(flows):
    stop = Event()

    def repeat(fn, pause):
        while not stop.is_set():
            fn()
            stop.wait(pause)

    with ThreadPoolExecutor(2 * len(flows)) as pool:
        tasks = [
            pool.submit(repeat, fn, interval)
            for flow in flows.values()
            for fn, interval in ((flow.read, 0.080), (flow.buy, 0.135))
        ]
        try:
            yield
        finally:
            stop.set()
            for future in tasks:
                future.result()


def marked(engine, target, owner, created, *, invalid=False, gateway_only=False):
    """Mark the previous gateway for customers. Only the negative fixture breaks the pin."""
    code = contexts(engine.site.config)
    images, builds = target.images.copy(), target.builds.copy()
    for name in ("gateway",) if invalid or gateway_only else ("gateway", "observer"):
        files = code[name]
        if invalid:
            data = files["logging.conf.template"]
            files["logging.conf.template"] = data.replace(
                health.PROXY.encode(), b"modsecurity-crs/4.123.99"
            )
            require(data != files["logging.conf.template"], "Missing negative fixture")
        elif name == "gateway":
            files["logging.conf.template"] += (
                b"\nproxy_hide_header X-Panicless-Trial;\n"
                b'add_header X-Panicless-Trial "previous" always;\n'
            )
        files["Dockerfile"] += f'\nLABEL io.panicless.trial="{owner}"\n'.encode()
        digest, ident = engine.build(name, files)
        builds[name], images[name] = digest, ident
        created.append((image_name(name, digest), ident, digest))
    return target.model_copy(update={"images": images, "builds": builds})


def cleanup(engine, created):
    for image, ident, digest in created:
        require(engine.label(image) == (ident, digest), "Trial image changed")
        engine.run("image", "rm", image, timeout=60)


def running(engine, d, prefixes=("app-", "relay-")):
    return {
        name: engine.invoke(d, "ps", "--quiet", name)
        for name in d.spec(engine.site)["services"]
        if name.startswith(prefixes)
    }


def live(root, engine, initial, invalid):
    site = engine.site
    with site.lock():
        activate(engine, initial)
        watch.store_switch(site, True)
        rows = services(health.report(engine, initial))
        original = running(engine, initial)
        require(
            len(set(original.values())) == 4 and all(len(v) == 64 for v in original.values()),
            "Unconfirmed shop or listener",
        )
    flows = {i: Flow(r["ports"]["gateway"]) for i, r in rows.items()}
    stages = []
    control = engine.relay

    def stage(name, fn):
        print("MyShop · " + name, file=sys.stderr, flush=True)
        started = time.monotonic()
        fn()
        ended = time.monotonic()
        periods = {i: window(f.times, started, ended) for i, f in flows.items()}
        require(running(engine, receipt(site)) == original, "Application or listener recreated")
        stages.append(
            dict(
                change=name,
                seconds=round(ended - started, 2),
                purchases={i: s["purchases"] for i, s in periods.items()},
                deliberately_slow={i: s["deliberately_slow"] for i, s in periods.items()},
                latency={i: s["latency"] for i, s in periods.items()},
                checkout={i: s["checkout"] for i, s in periods.items()},
            )
        )

    def guarded(d, ingress, action, *args):
        if action == "move":
            return flows[ingress].guard(lambda: control(d, ingress, action, *args))
        return control(d, ingress, action, *args)

    def verify(result, change):
        require(
            result.get("continuous_entry") is True and result["change"] == change,
            "Unconfirmed live change",
        )
        for i, row in services(result).items():
            require(row["ports"]["gateway"] == flows[i].port, "Assigned port changed")

    def update():
        with site.lock(), patch.object(engine, "relay", guarded):
            result = revision.run(engine, receipt(site), enabled=True, build=True)
        verify(result, "updated")

    def rejected():
        with site.lock():
            try:
                revision.switch(engine, initial, invalid)
            except SetupError as exc:
                require("работают" in str(exc), "Candidate failure was not recovered")
            else:
                raise ValueError("Unverified gateway admitted")
            require(
                receipt(site) == initial and not revision.read(site).pending,
                "Rejected candidate changed the selection",
            )

    def interrupted():
        switched = []

        def stop(d, ingress, action, *args):
            result = control(d, ingress, action, *args)
            if action == "move":
                switched.append(ingress)
                flows[ingress].buy()
                raise KeyboardInterrupt
            return result

        with site.lock(), patch.object(engine, "relay", stop):
            try:
                revision.run(engine, initial, enabled=True)
            except KeyboardInterrupt:
                require(len(switched) == 1 and revision.read(site).pending, "Missing interruption")
            else:
                raise ValueError("Did not reach the interruption")
        require("--recover" in command(root, "doctor", expected=2)["error"], "Missing barrier")
        verify(command(root, "refresh", "--recover"), "recovered")
        require(receipt(site) == initial, "Wrong recovery")

    def deferred():
        # Leave the observer untouched while testing a long connection.
        def hold(d, ingress, action, *args):
            if action == "move":
                require(ingress == "onion", "An earlier switch was not deferred")
                seconds, reason = flows[ingress].deferred(
                    lambda: control(d, ingress, action, *args)
                )
                require(control(d, ingress, "current") == args[0], "Old selection was lost")
                delay[ingress] = seconds
                raise reason
            return control(d, ingress, action, *args)

        with site.lock(), patch.object(engine, "relay", hold):
            target = engine.prepare(offline=True, keep_example=True)
            test = initial.model_copy(
                update={
                    "images": initial.images | {"gateway": target.images["gateway"]},
                    "builds": initial.builds | {"gateway": target.builds["gateway"]},
                    "alternates": target.alternates,
                }
            )
            try:
                revision.switch(engine, initial, test)
            except SetupError as exc:
                require(
                    "onion" in str(exc)
                    and "отложено" in str(exc)
                    and "работают" in str(exc)
                    and delay,
                    "Deferral failed",
                )
            else:
                raise ValueError("Busy gateway was replaced")
            require(
                receipt(site) == initial and not revision.read(site).pending,
                "Failed to confirm the previous configuration after deferral",
            )

    def policy():
        before = receipt(site)
        keep = (before.gateway("onion"), "observer-")
        untouched = running(engine, before, keep)
        result = command(root, "mode", "learn", "--ingress", "web")
        rows = services(result)
        require(
            rows["web"]["mode"] == "learn"
            and rows["onion"]["mode"] == "protect"
            and result["continuous_entry"]
            and rows["web"]["ports"]["gateway"] == flows["web"].port
            and running(engine, receipt(site), keep) == untouched,
            "The other ingress or a panel changed with the policy",
        )

    delay = {}
    with shopping(flows):
        stage("baseline", lambda: time.sleep(8))
        stage("rejected", rejected)
        stage("deferred", deferred)
        stage("drain", update)
        stage("rollback", lambda: verify(command(root, "refresh", "--rollback"), "rollback"))
        stage("interrupted", interrupted)
        stage("up", lambda: verify(command(root, "up", "--offline"), "updated"))

    image_rows = services(command(root, "doctor"))
    images = {i: f.verify(image_rows[i]) for i, f in flows.items()}
    for lane in images.values():
        require(lane["boundaries"] == 5, "Unexpected observation gap")
        require(
            not lane["discarded"],
            f"A live observer did not finish its group · discarded={lane['discarded']}",
        )

    with shopping(flows):
        stage("web-mode", policy)
    live_rows = services(command(root, "doctor"))
    results = {i: f.verify(live_rows[i]) for i, f in flows.items()}
    for i, result in results.items():
        moves, longest, drains = map(int, control(receipt(site), i, "timing").split())
        require(moves == (5 if i == "onion" else 4), "Unexpected number of movements")
        # A policy change swaps processes but serves the same unmarked image.
        require(
            matches(result["gateways"], result["purchases"], 6 if i == "onion" else 4),
            "Checkout responses do not confirm the planned gateway sequence",
        )
        require(result["deliberately_slow"] == (2 if i == "onion" else 1), "Missing slow order")
        require(i != "onion" or drains, "Busy admission path was not exercised")
        require(result["boundaries"] == 5 and result["discarded"] < 20, "Lost stream continuity")
        pause = flows[i].reused_after_s
        require(pause is not None and pause >= 2.15, "Missing persistent connection check")
        result.update(
            reused_after_s=pause,
            short_connections=flows[i].short_traffic,
            selections=moves,
            longest_hold_ms=longest / 1000,
            drain_attempts=drains,
            discarded_before_policy=images[i]["discarded"],
        )
    return dict(
        ok=True,
        deferred_s=delay,
        paths=results,
        stages=stages,
        shop_kept=True,
        listener_kept=True,
        retries=0,
        tor_transport="not-tested",
    )


def check(root):
    # One requested and one automatically assigned port, both loopback only.
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    command(root, "init", "--example", "myshop", "--ingress", "both", "--port", str(port), "--yes")
    site = Site(root / "panicless.json")
    engine = Engine(site)
    created = []
    try:
        with site.lock():
            engine.connect()
            current = engine.prepare()
            before = marked(engine, current, uuid4().hex, created)
            invalid = marked(engine, before, uuid4().hex, created, invalid=True).model_copy(
                update={"alternates": sorted(before.config.listeners)}
            )
        return live(root, engine, before, invalid)
    finally:
        if receipt(site):
            command(root, "down", "--purge")
            engine.confirm_down(receipt(site))
        cleanup(engine, created)


if __name__ == "__main__":
    with TemporaryDirectory(prefix="panicless-continuity-") as directory:
        print(json.dumps(check(Path(directory)), indent=2))
