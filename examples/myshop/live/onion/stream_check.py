"""Inside the private namespace, keep the full learner state local and ephemeral."""

import json
import time
from pathlib import Path

from check_shop import ONION, request, require
from journey import read, visit

SCOPE = "myshop.local.onion.C.shop-control-v1.stream-v1"


def sample(count):
    for _ in range(60):
        item = read()
        state = item["state"]
        require(item["storage_ok"] and state["scope"] == SCOPE)
        require(not (state["invalid"] or state["gaps"] or state["discarded"]))
        require(state["groups"] <= count)
        # HTTP can finish before the observer consumes the first WAF health signal.
        if not count and item["delivery"] == "waiting" and not item["partial"]:
            time.sleep(0.05)
            continue
        require(item["delivery"] == "live")
        if state["groups"] == count and item["partial"] == 0:
            return state
        time.sleep(0.05)
    raise ValueError("Incomplete observation")


def prepare():
    """Let the private Tor circuits settle without feeding the business profile."""
    require(ONION)
    require(not sample(0)["active"])
    for _ in range(10):
        time.sleep(1)
        _, body = request("/health")
        require(json.loads(body) == {"build": "C", "ingress": "onion"})
    require(not sample(0)["active"])


def recovery_cause(history):
    """Report only a category, never private timing samples or event sequences."""
    changes = {c["metric"] for row in history[-2:] for c in row["changes"]}
    return "timing" if changes and changes <= {"latency", "pace"} else "mismatch"


def exercise():
    phases = []
    sampled = 0
    try:
        stage = "source"
        require(ONION)
        require(Path("/proc/sys/net/unix/max_dgram_qlen").read_text().strip() == "512")
        prepare()
        baseline = None
        for index, n in enumerate([10] * 5 + [1, 1, 10, 10], 1):
            stage = "visit"
            visit(n, first=index == 1, ingress="onion")
            stage = "delivery"
            state = sample(index)
            sampled = index
            stage = "counts"
            row = state["history"][-1]
            point = row["values"]["values"]
            require(point["catalog"] == n and point["session"] == 13 - n)
            require(point["checkout"] == point["export"] == 1)
            require(not any(point[k] for k in ("failed", "edge", "rejected", "other")))
            stage = "learning"
            if index == 5:
                baseline = state["active"]
                # Five complete groups need not be five accepted groups. A timing
                # outlier must stop this fixed trial, never seed a partial reference.
                if baseline is None and any(r["phase"] == "outlier" for r in state["history"]):
                    return {"stage": stage, "cause": "outlier", "groups": sampled}
                require(baseline is not None and baseline["mean"]["values"]["catalog"] == 10)
            if index >= 5:
                require(state["active"] == state["initial"] == baseline)
            stage = "recognition"
            if index in (6, 7):
                require({"catalog", "session"} <= {c["metric"] for c in row["changes"]})
            if index == 9 and state["open_alert"]:
                return {
                    "stage": stage,
                    "cause": recovery_cause(state["history"]),
                    "groups": sampled,
                }
            require(state["open_alert"] == (index in (7, 8)))
            phases.append(row["phase"])
        stage = "guard"
        from safety import cooldown, guard_mode, order_cooldown

        require(
            not any(state[k] for k in ("paused_exports", "paused_order_reads", "paused_checkouts"))
        )
        result = cooldown()
        after = sample(10)
        values = after["history"][-1]["values"]["values"]
        require(
            guard_mode() is True
            and read()["sequenced"]
            and after["paused_exports"] == values["edge"] == 2
            and after["paused_order_reads"] == after["paused_checkouts"] == 0
            and values["rejected"] == 6
            and not values["failed"]
            and after["active"] == baseline
            and not after["history"][-1]["learned"]
        )
        stage = "orders"
        orders = order_cooldown()
        final = sample(11)
        values = final["history"][-1]["values"]["values"]
        require(
            guard_mode() is True
            and read()["sequenced"]
            and final["paused_exports"] == values["edge"] == 2
            and final["paused_order_reads"] == final["paused_checkouts"] == 1
            and values["rejected"] == 9
            and values["orders"] == values["checkout"] == 7
            and not values["failed"]
            and final["active"] == baseline
            and not final["history"][-1]["learned"]
        )
    except Exception as exc:
        # Fixed vocabulary only. Do not copy connection errors or timestamps.
        cause = (
            "timeout"
            if isinstance(exc, TimeoutError)
            else ("transport" if isinstance(exc, OSError) else "mismatch")
        )
        return {"stage": stage, "cause": cause, "groups": sampled}
    return {
        "ingress": "onion",
        "groups": state["groups"],
        "requests": state["groups"] * 20,
        "learned": state["active"]["groups"],
        "excluded": state["excluded"],
        "alerts": state["alerts"],
        "phases": phases,
        "cooldown": result,
        "order_cooldown": orders,
        "total_requests": final["groups"] * 20,
        "total_alerts": final["alerts"],
    }
