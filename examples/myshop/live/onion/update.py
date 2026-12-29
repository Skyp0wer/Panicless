"""Fixed endpoints for the two disposable helpers of the onion update trial."""

import asyncio
import json
import os
import select
import sys
import time
from collections import deque
from contextlib import closing, suppress
from itertools import groupby
from math import ceil

# The two disposable containers receive this module and the helper in one command.
if __package__:
    from panicless.stream.connections import tracked

SOCKET = "/run/panicless/trial.sock"
# One sequential customer. Store only first-byte times at the onion service.
INSIDE = deque(maxlen=1)


async def pipe(source, destination, first=None):
    while chunk := await source.read(32768):
        if first is not None:
            first(time.monotonic())
            first = None
        destination.write(chunk)
        await destination.drain()
    destination.write_eof()


@tracked
async def proxy(reader, writer, *, service):
    # The closed Tor network can only reach this test's own relay. No retries.
    try:
        if service:
            incoming, peer = await asyncio.open_connection("127.0.0.1", 8080)
        else:
            incoming, peer = await asyncio.open_unix_connection(SOCKET)
        received = []

        def response(at):
            if received and not service:
                INSIDE.append((received[0], at))

        sending = asyncio.create_task(pipe(reader, peer, received.append))
        try:
            await pipe(incoming, writer, response)
        finally:
            sending.cancel()
            peer.close()
            with suppress(asyncio.CancelledError, OSError):
                await sending
    finally:
        writer.close()


def latency(samples):
    ordered = sorted(samples)
    if not ordered:
        raise ValueError("Missing latency samples")
    stats = {
        f"p{p}_ms": round(1000 * ordered[ceil(len(ordered) * p / 100) - 1], 2) for p in (50, 95, 99)
    }
    return {"samples": len(ordered), **stats, "maximum_ms": round(1000 * ordered[-1], 2)}


def purchases_latency(samples):
    if not samples:
        raise ValueError("Missing order latency")
    connect, http, inside = max(samples, key=lambda row: row[0] + row[1])
    return dict(
        **latency(a + b for a, b, _ in samples),
        connect=latency(a for a, _, _ in samples),
        http=latency(b for _, b, _ in samples),
        inside=latency(c for _, _, c in samples),
        slowest=dict(
            connect_ms=round(connect * 1000, 2),
            http_ms=round(http * 1000, 2),
            inside_ms=round(inside * 1000, 2),
        ),
    )


def previous(headers):
    # The marker exists only on the trial's original gateway, never a normal build.
    values = headers.get_all("X-Panicless-Trial")
    if values is not None and values != ["previous"]:
        raise ValueError("Invalid trial gateway marker")
    return values is not None


def gateway_runs(markers):
    return [
        dict(gateway="previous" if trial else "current", purchases=sum(1 for _ in group))
        for trial, group in groupby(markers)
    ]


def purchases():
    from onion_client import _forbid_dns, _isolated, _ready, local_service, require, start_network

    _isolated()
    sys.addaudithook(_forbid_dns)
    for stage in ("init", "bootstrap"):
        start_network(stage)
    _isolated()
    _ready()
    times = []
    checkouts = []
    handled = []

    def visit(path, expected, body=None, cookie=""):
        payload = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if payload else {}
        if cookie:
            headers["Cookie"] = cookie
        started = time.monotonic()
        with closing(local_service()) as conn:
            conn.connect()
            connected = time.monotonic()
            conn.request("POST" if payload else "GET", path, payload, headers)
            with conn.getresponse() as r:
                reply = json.loads(r.read(1024 * 1024))
                require(not r.length and r.status == expected)
                require(r.headers.get_all("X-Panicless-Proxy") == ["modsecurity-crs/4.32.0"])
                require(r.headers.get_all("X-Panicless-Upstream") == ["1"])
                finished = time.monotonic()
                times.append(finished - started)
                if expected == 201:
                    handled.append(previous(r.headers))
                    begin, end = INSIDE[-1]
                    require(connected <= begin < end <= finished)
                    checkouts.append((connected - started, finished - connected, end - begin))
                if path == "/api/login":
                    value = r.headers["Set-Cookie"].split(";", 1)[0]
                    require(value.startswith("myshop_session="))
                    return value
                return reply

    buyer = visit("/api/login", 200, {"role": "viewer"})
    manager = visit("/api/login", 200, {"role": "manager"})
    shopping = {"product_id": 1, "quantity": 2}
    started = time.monotonic()
    count = 0
    seen = 0

    def summary():
        nonlocal seen
        all_calls = latency(times)
        window = purchases_latency(checkouts[seen:])
        seen = len(checkouts)
        return dict(
            requests=len(times),
            purchases=count,
            gateways=gateway_runs(handled),
            p99_ms=all_calls["p99_ms"],
            maximum_ms=all_calls["maximum_ms"],
            checkout=purchases_latency(checkouts),
            window=window,
        )

    while count < 5000 and time.monotonic() - started < 450:
        require(visit("/api/me", 200, cookie=buyer) == {"role": "viewer"})
        require(visit("/api/products", 200)[0]["id"] == 1)
        order = visit("/api/orders", 201, shopping, buyer)
        count += 1
        require(order == dict(shopping, id=count + 1, total=1580))
        if count == 1:
            print(json.dumps(summary()), flush=True)
        if select.select([sys.stdin], [], [], 0.06)[0]:
            line = sys.stdin.readline(24)
            if line == "finish\n":
                orders = visit("/api/orders", 200, cookie=manager)
                require([row["id"] for row in orders] == list(range(1, count + 2)))
                _isolated()
                print(json.dumps(dict(**summary(), ledger_ok=True)), flush=True)
                return
            require(line == "sample\n")
            print(json.dumps(summary()), flush=True)
    raise RuntimeError("The timed update did not finish")


async def main():
    if os.getenv("MYSHOP_INGRESS") != "onion":
        raise RuntimeError("Test installation only")
    if sys.argv[1:] == ["service"]:
        os.umask(0o077)
        async with await asyncio.start_unix_server(
            lambda r, w: proxy(r, w, service=True), SOCKET, backlog=32
        ) as server:
            await server.serve_forever()
    elif sys.argv[1:] == ["purchases"]:
        async with await asyncio.start_server(
            lambda r, w: proxy(r, w, service=False), "127.0.0.1", 4747, backlog=32
        ):
            await asyncio.to_thread(purchases)
    else:
        raise RuntimeError("Unknown trial")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception:
        print("Closed network trial failed", file=sys.stderr)
        raise SystemExit(2) from None
