"""Inside the private namespace, keep the full learner state local and ephemeral."""

import json
import time
from http.client import HTTPException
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


# New visits only. The observer retains every outcome, including outliers.
LEARNING_LIMIT = 10
RETURN_LIMIT = 6


def verify_visit(state, n):
    point = state["history"][-1]["values"]["values"]
    require(point["catalog"] == n and point["session"] == 13 - n and point["home"] == 2)
    require(all(point[k] == 1 for k in ("login", "checkout", "orders", "export", "logout")))
    require(not any(point[k] for k in ("failed", "edge", "rejected", "other")))


def exercise():
    sampled = 0

    def group(n):
        nonlocal stage, sampled
        stage = "visit"
        visit(n, first=not sampled, ingress="onion")
        stage = "delivery"
        state = sample(sampled + 1)
        sampled += 1
        stage = "counts"
        verify_visit(state, n)
        return state

    try:
        stage = "source"
        require(ONION)
        require(Path("/proc/sys/net/unix/max_dgram_qlen").read_text().strip() == "512")
        prepare()
        for _ in range(LEARNING_LIMIT):
            state = group(10)
            stage = "learning"
            require(not state["alerts"] and not state["open_alert"])
            # The observer can retroactively exclude even the first visit. Read
            # the revised history before taking the evidence out of the lab.
            phases = [r["phase"] for r in state["history"]]
            require(len(phases) == sampled and phases.count("outlier") == state["excluded"])
            baseline = state["active"]
            if baseline:
                require(baseline == state["initial"] and baseline["groups"] == 5)
                require(baseline["mean"]["values"]["catalog"] == 10)
                require(phases[-1] == "ready" and sampled == 5 + state["excluded"])
                break
            require(set(phases) <= {"learning", "outlier"})
            require(phases.count("learning") == len(state["candidates"]) < 5)
        else:
            return {"stage": stage, "cause": "outlier", "groups": sampled}

        for phase in ("watch", "alert"):
            state = group(1)
            stage = "recognition"
            row = state["history"][-1]
            require({"catalog", "session"} <= {c["metric"] for c in row["changes"]})
            require(row["phase"] == phase and state["open_alert"] == (phase == "alert"))
            require(state["alerts"] == int(phase == "alert") and not row["learned"])
            require(state["active"] == state["initial"] == baseline)
            phases.append(phase)

        # Only aggregate counts can leave the private network. An interrupted
        # recovery remains incomplete even when the action mix looks normal.
        timing = {"pace": 0, "latency": 0, "both": 0}
        for _ in range(RETURN_LIMIT):
            state = group(10)
            stage = "recognition"
            row = state["history"][-1]
            require(state["active"] == state["initial"] == baseline)
            require(state["alerts"] == 1 and not row["learned"])
            require(state["excluded"] == sampled - 5)
            if row["changes"]:
                require(row["phase"] == "alert" and recovery_cause([row]) == "timing")
                keys = {item["metric"] for item in row["changes"]}
                timing["both" if len(keys) == 2 else keys.pop()] += 1
            else:
                expected = "recovered" if phases[-1] == "recovering" else "recovering"
                require(row["phase"] == expected)
            phases.append(row["phase"])
            require(state["open_alert"] == (row["phase"] != "recovered"))
            if not state["open_alert"]:
                break
        else:
            require(recovery_cause(state["history"]) == "timing")
            return {"stage": stage, "cause": "timing", "groups": sampled, "timing": timing}
        stage = "guard"
        from safety import cooldown, guard_mode, order_cooldown

        require(
            not any(state[k] for k in ("paused_exports", "paused_order_reads", "paused_checkouts"))
        )
        result = cooldown()
        after = sample(sampled + 1)
        sampled += 1
        values = after["history"][-1]["values"]["values"]
        require(
            guard_mode() is True
            and read()["sequenced"]
            and after["paused_exports"] == values["edge"] == 2
            and after["paused_order_reads"] == after["paused_checkouts"] == 0
            and values["rejected"] == 6
            and not values["failed"]
            and after["active"] == after["initial"] == baseline
            and after["alerts"] == 1
            and not after["open_alert"]
            and not after["history"][-1]["learned"]
        )
        stage = "orders"
        orders = order_cooldown()
        final = sample(sampled + 1)
        sampled += 1
        values = final["history"][-1]["values"]["values"]
        require(
            guard_mode() is True
            and read()["sequenced"]
            and final["paused_exports"] == values["edge"] == 2
            and final["paused_order_reads"] == final["paused_checkouts"] == 1
            and values["rejected"] == 9
            and values["orders"] == values["checkout"] == 7
            and not values["failed"]
            and final["active"] == final["initial"] == baseline
            and final["alerts"] == 2
            and final["open_alert"]
            and not final["history"][-1]["learned"]
        )
    except Exception as exc:
        # Fixed vocabulary only. Do not copy connection errors or timestamps.
        cause = (
            "timeout"
            if isinstance(exc, TimeoutError)
            else ("transport" if isinstance(exc, (OSError, HTTPException)) else "mismatch")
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
        **({"timing": timing} if any(timing.values()) else {}),
        "cooldown": result,
        "order_cooldown": orders,
        "total_requests": final["groups"] * 20,
        "total_alerts": final["alerts"],
    }
