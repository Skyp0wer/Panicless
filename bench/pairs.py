"""M11. MyShop web only. Compare one fixed WAF with and without a background report."""

import json
import random
import socket
import sys
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, HTTPException
from math import ceil
from pathlib import Path
from statistics import median
from time import perf_counter, sleep

if __package__:
    from .reports import environment, measure
else:
    from reports import environment, measure

INTERVAL = 0.010
COUNT = 1000


def fetch(client):
    client.request("GET", "/api/products")
    with client.getresponse() as response:
        products = json.loads(response.read())
        if (
            response.status != 200
            or response.headers.get("X-Panicless-Proxy") != "modsecurity-crs/4.32.0"
            or not isinstance(products, list)
            or not products
        ):
            raise ValueError("Unexpected product response")


def sample(worker, variant, pair, count=COUNT, *, trace=None):
    latencies = []
    late = errors = overlap = 0
    future = None
    with closing(HTTPConnection("127.0.0.1", 8080, timeout=2)) as client:
        start = due = perf_counter()
        for i in range(count):
            if variant == "C" and i == count // 4:
                # A separate synthetic release. Catalogue reads are NOT access evidence.
                future = worker.submit(measure, f"pair-{pair}")
            sleep(max(0, due - perf_counter()))
            if future and not future.done():
                overlap += 1
            sent = perf_counter()
            late += sent >= due + INTERVAL
            # Single caller. Never issue a burst to catch up after a slow reply.
            due = max(due + INTERVAL, sent)
            try:
                fetch(client)
            except (HTTPException, OSError, ValueError):
                errors += 1
                client.close()
                if errors >= 3:
                    raise RuntimeError("Repeated local catalogue errors") from None
            else:
                latencies.append((perf_counter() - sent) * 1000)
            if trace is not None and (i + 1) % 100 == 0:
                # The separate diagnostic run includes this overhead. M11 never polls.
                trace.poll()
    elapsed = perf_counter() - start
    latencies.sort()
    size = len(latencies)
    result = {
        "pair": pair,
        "variant": variant,
        "seconds": elapsed,
        "success": size,
        "errors": errors,
        "late_by_period": late,
        **{f"p{q}_ms": latencies[ceil(size * q / 100) - 1] for q in (50, 95, 99)},
    }
    if future:
        result["report"] = future.result()
        result["requests_during_background_job"] = overlap
    return result


def main(*, trace=None):
    # Never train the owner's running observer on the benchmark.
    active = {
        name
        for _, name in socket.if_nameindex()
        if int(Path("/sys/class/net", name, "flags").read_text(), 16) & 1
    }
    if active != {"lo"} or len(Path("/proc/net/route").read_text().splitlines()) != 1:
        raise RuntimeError("Run via python -m bench.traffic in the isolated MyShop lab")
    # Balance which variant goes first; a fixed shuffle keeps the experiment repeatable.
    order = ["BC", "CB", "BC", "CB", "BC"]
    random.Random(26).shuffle(order)
    with ProcessPoolExecutor(max_workers=1) as worker:
        warmup = [sample(worker, variant, 0, count=100, trace=trace) for variant in "BC"]
        runs = [
            sample(worker, variant, pair, trace=trace)
            for pair, sequence in enumerate(order, 1)
            for variant in sequence
        ]
    b, c = (median(r["p95_ms"] for r in runs if r["variant"] == v) for v in "BC")
    budget = max(5, 0.10 * b)
    complete = all(
        r["success"] == COUNT and (r["variant"] == "B" or r["requests_during_background_job"] > 0)
        for r in runs
    )
    result = {
        "environment": environment(),
        "operation": "GET http://127.0.0.1:8080/api/products",
        "interval_ms": 1000 * INTERVAL,
        "warmup": warmup,
        "runs": runs,
        "median_p95_ms": {"B": b, "C": c},
        "delta_ms": c - b,
        "budget_ms": budget,
        "complete": complete,
        "within_budget": c - b <= budget,
    }
    if trace is not None:
        result["diagnostic"] = trace.dump()
    print(json.dumps(result, indent=2))
    return 0 if complete and c - b <= budget else 1


if __name__ == "__main__":
    sys.exit(main())
