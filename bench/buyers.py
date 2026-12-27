"""Paired ordinary checkouts, on the same local images with only the export pause toggled."""

import subprocess
import sys
from datetime import UTC, datetime
from math import ceil
from statistics import median
from typing import Annotated
from uuid import uuid4

from pydantic import Field

from examples.myshop.live.defense.lab import reference, running_image, snapshot
from examples.myshop.live.gateway import compose
from examples.myshop.live.runner import ROOT, write_json
from examples.myshop.live.traffic.runner import (
    BuyerIssue,
    isolated,
    policy_test,
    require,
    same_installation,
)
from panicless.models import Record

from .traffic import observed

BATCH = 20
PAIRS = 6


Times = Annotated[
    list[Annotated[int, Field(gt=0, le=60_000_000_000)]], Field(min_length=BATCH, max_length=BATCH)
]


class Sample(Record):
    active: bool
    durations_ns: Times
    checkout_ns: Times
    export_ns: Times

    def p95(self) -> float:
        return sorted(self.durations_ns)[ceil(BATCH * 0.95) - 1] / 1e6


def totals(result):
    return dict(
        requests=result.total,
        paused=result.paused_total,
        orders_guard=result.orders_guard,
        guard=result.guard,
        sequenced=result.sequenced,
        partial=result.partial,
        delivery=result.delivery,
        storage_ok=result.storage_ok,
        alerts=result.state.alerts,
        discarded=result.state.discarded,
        invalid=result.state.invalid,
        gaps=result.state.gaps,
    )


def agree(counts, batches: int, active: bool):
    return (
        counts["requests"] == batches * BATCH * 6
        and not counts["partial"]
        and counts["sequenced"]
        and counts["guard"] is active
        and counts["orders_guard"] is active
        and counts["delivery"] == "live"
        and counts["storage_ok"]
        and not any(counts[k] for k in ("paused", "discarded", "invalid", "gaps"))
    )


def distribution(samples):
    ordered = sorted(x / 1e6 for x in samples)
    return {
        "count": len(ordered),
        "median_ms": median(ordered),
        "p95_ms": ordered[ceil(len(ordered) * 0.95) - 1],
        "max_ms": ordered[-1],
    }


def timings(runs):
    # Alternate viewer then manager, as submitted to the executor. Include any
    # slow trial, omit only pair zero (the predeclared warm-up).
    result = {}
    for mode in ("on", "off"):
        selected = [r for r in runs if r["pair"] and r["mode"] == mode]
        require([r["pair"] for r in selected] == list(range(1, PAIRS + 1)))
        result[mode] = {
            label: distribution(x for r in selected for x in r[key][subset])
            for label, key, subset in (
                ("visit", "durations_ns", slice(None)),
                ("checkout", "checkout_ns", slice(None)),
                ("viewer_403", "export_ns", slice(0, None, 2)),
                ("manager_200", "export_ns", slice(1, None, 2)),
            )
        }
    return result


def measure(info):
    info.update(reference=reference(), observer=running_image(compose, "observer"))
    same_installation(compose, info)
    with isolated() as enabled, isolated(disabled=True) as disabled:
        shops = {"on": enabled, "off": disabled}
        for mode, command in shops.items():
            require(agree(totals(observed(command)), 0, mode == "on"))
        same_installation(enabled, info)
        control = snapshot(disabled, audit="Off")
        require(control["images"] == info["reference"]["images"])
        require(running_image(disabled, "observer") == info["observer"])
        info["disabled_policy_sha256"] = control["policy_sha256"]
        require(control["policy_sha256"] != info["reference"]["policy_sha256"])
        info["runs"] = []
        p95 = {name: [] for name in shops}
        for pair in range(PAIRS + 1):
            order = ["on", "off"] if pair % 2 else ["off", "on"]
            for mode in order:
                info["stage"] = f"{mode}-{pair}"
                batch = Sample.model_validate(policy_test(shops[mode], "buyers"))
                require(batch.active == (mode == "on"))
                info["runs"].append(
                    dict(pair=pair, mode=mode, p95_ms=batch.p95(), **batch.model_dump())
                )
                if pair:
                    p95[mode].append(batch.p95())
        info["summary"] = {}
        for mode, command in shops.items():
            info["stage"] = f"count-{mode}"
            info["summary"][mode] = totals(observed(command))
        for mode, counts in info["summary"].items():
            info["stage"] = f"reconcile-{mode}"
            require(agree(counts, PAIRS + 1, mode == "on"))
        info["stage"] = "deployment"
        same_installation(enabled, info)
        require(snapshot(disabled, audit="Off") == control)
    same_installation(compose, info)
    values = {k: median(v) for k, v in p95.items()}
    info.update(
        latency=timings(info["runs"]),
        median_p95_ms=values,
        delta_ms=values["on"] - values["off"],
        measured_per_mode=BATCH * PAIRS,
        warmup_per_mode=BATCH,
        stage="complete",
        complete=True,
    )


def main():
    name = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    base = ROOT / "reports" / "measurements" / name
    base.mkdir(mode=0o700, parents=True)
    print(f"Артефакты: {base}", flush=True)
    info = {"stage": "images", "complete": False}
    try:
        measure(info)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        info["error"] = type(error).__name__
        if isinstance(error, BuyerIssue):
            info["unexpected_http"] = error.steps
        print(f"Не завершён этап «{info['stage']}».", file=sys.stderr)
    write_json(base / "buyers.json", info)
    if not info["complete"]:
        return 2
    print(
        f"На каждый режим · {info['measured_per_mode']} покупок после разогрева · "
        f"разница медиан p95 {info['delta_ms']:+.3f} мс"
    )
    return 0


if __name__ == "__main__":
    from examples.myshop.live.isolated import benchmark

    sys.exit(benchmark(main))
