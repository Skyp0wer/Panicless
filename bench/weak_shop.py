"""Variable but balanced orders in an isolated MyShop. No target parameter or host ports."""

import subprocess
import sys
from datetime import UTC, datetime
from uuid import uuid4

from examples.myshop.live.defense.lab import reference, running_image
from examples.myshop.live.gateway import compose
from examples.myshop.live.runner import ROOT, write_json
from examples.myshop.live.traffic.runner import (
    StepMismatch,
    artifact,
    isolated,
    require,
    same_installation,
    sample,
)
from panicless.stream.model import SIZE
from panicless.stream.trend import WIDE

BATCH = 16
BASE = 272
SHIFT = 80


def check_batch(s, number, *, shifted):
    start = (number - 1) * BATCH
    require(
        s.total == (start + BATCH) * SIZE and not s.paused_total and len(s.state.history) == BATCH
    )
    for i, row in enumerate(s.state.history):
        values = row.values.values
        amount = (1, 3, 3, 1)[i % 4] + int(shifted)
        require(
            row.index == start + i + 1
            and values["session"] == amount
            and values["catalog"] == 13 - amount
            and values["checkout"] == values["export"] == 1
            and not any(values[k] for k in ("failed", "rejected", "edge", "other"))
        )


def verify_change(s):
    require(s.state.open_alert and s.state.alerts == 1)
    row = s.state.last
    changes = {c.metric: c for c in row.changes}
    require(row.phase == "alert" and "session" in changes)
    change = changes["session"]
    proof = change.support
    require(
        change.against == "sustained"
        and proof is not None
        and len(proof.recent) == WIDE
        and proof.recent == [2, 4, 4, 2] * 20
        and proof.expected == 2
        and proof.average == 3
        and change.direction == ("session", True)
    )
    return proof


def run(base, info):
    info.update(reference=reference(), observer=running_image(compose, "observer"))
    same_installation(compose, info)
    with isolated() as command:
        require(sample(command, "read").total == 0)
        same_installation(command, info)
        for i in range(1, (BASE + SHIFT) // BATCH + 2):
            end = i * BATCH
            shifted = BASE < end <= BASE + SHIFT
            info["stage"] = f"groups-{end}"
            current = sample(command, "drift" if shifted else "variable")
            check_batch(current, i, shifted=shifted)
            state = current.state
            info.update(
                requests=current.total,
                orders=end,
                paused=current.paused_total,
                alerts=state.alerts,
                gaps=state.gaps,
                discarded=state.discarded,
            )
            if end <= BASE:
                require(not state.alerts)
            elif shifted:
                for row in state.history:
                    if row.phase == "alert":
                        info.setdefault("first_alert", row.index)
                if end == BASE + SHIFT:
                    proof = verify_change(current)
                    info.update(
                        reference_groups=proof.groups,
                        window=len(proof.recent),
                        from_share=proof.expected / SIZE,
                        to_share=proof.average / SIZE,
                    )
                    artifact(base, "drift", current)
            else:
                require(
                    state.alerts == 1
                    and not state.open_alert
                    and state.last.phase == "normal"
                    and any(row.phase == "recovered" for row in state.history)
                )
                artifact(base, "normal", current)
            if end % 64 == 0 or end in (BASE, BASE + SHIFT):
                print(f"Групп {end} · тревог {state.alerts} · заказов {end}", flush=True)
        same_installation(command, info)
    same_installation(compose, info)
    info.update(complete=True, stage="complete")


def main():
    name = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    base = ROOT / "reports" / "measurements" / name
    base.mkdir(mode=0o700, parents=True)
    print(f"Артефакты: {base}", flush=True)
    info = {"stage": "images", "complete": False}
    try:
        run(base, info)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        info["error"] = type(error).__name__
        if isinstance(error, StepMismatch):
            info["mismatch"] = error.details
        print(f"Не завершён этап «{info['stage']}».", file=sys.stderr)
    write_json(base / "weak-shop.json", info)
    return 0 if info["complete"] else 2


if __name__ == "__main__":
    from examples.myshop.live.isolated import benchmark

    sys.exit(benchmark(main))
