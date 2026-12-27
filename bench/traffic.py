"""Existing paired report benchmark with a fresh, isolated MyShop observer."""

import subprocess
import sys
from datetime import UTC, datetime
from uuid import uuid4

from examples.myshop.live.defense.lab import checked, reference, running_image
from examples.myshop.live.gateway import compose
from examples.myshop.live.runner import ROOT, write_json
from examples.myshop.live.traffic.runner import isolated, require, same_installation
from panicless.inputs import unique_json
from panicless.stream.monitor import Snapshot


def observed(command):
    raw = checked(command("exec", "-T", "shop", "python", "-B", "journey.py", "read"))
    s = Snapshot.model_validate(unique_json(raw))
    return s


def delivery(result: Snapshot):
    """Report observable counters together, keeping a raw sanitized snapshot for review."""
    return dict(
        partial=result.partial,
        delivery=result.delivery,
        storage_ok=result.storage_ok,
        received=result.total,
        groups=result.state.groups,
        gaps=result.state.gaps,
        invalid=result.state.invalid,
        excluded=result.state.excluded,
        alerts=result.state.alerts,
        guard=result.guard,
        orders_guard=result.orders_guard,
        sequenced=result.sequenced,
        paused_exports=result.paused_exports,
        paused_order_reads=result.paused_order_reads,
        paused_checkouts=result.paused_checkouts,
        discarded=result.state.discarded,
    )


def healthy(result: Snapshot) -> bool:
    return (
        result.total == 10200
        and result.state.groups == 510
        and result.delivery == "live"
        and result.guard is True
        and result.orders_guard is True
        and result.sequenced
        and not result.paused_total
        and result.storage_ok
        and not result.interrupted
        and not (
            result.state.invalid
            or result.state.gaps
            or result.state.discarded
            or result.state.alerts
            or result.state.excluded
            or result.state.resets
            or result.partial
        )
    )


def main(*, directory=None):
    name = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    base = directory or (ROOT / "reports" / "measurements" / name)
    base.mkdir(mode=0o700, parents=True)
    print(f"Артефакты: {base}", flush=True)
    info = {"stage": "образы", "complete": False}
    try:
        info.update(reference=reference(), observer=running_image(compose, "observer"))
        info["stage"] = "запуск стенда"
        with isolated() as command:
            require(observed(command).total == 0)
            same_installation(command, info)
            info["stage"] = "каталог"
            proc = command("run", "--rm", "--no-deps", "-T", "measure", timeout=300)
            require(proc.returncode in (0, 1))
            report = unique_json(proc.stdout)
            write_json(base / "bench-shop.json", report)
            info["stage"] = "последний снимок"
            result = observed(command)
            write_json(base / "snapshot.json", result.model_dump())
            info["stage"] = "сверка манифестов и политики"
            same_installation(command, info)
            info["stage"] = "завершение стенда"
        success = sum(row["success"] for row in [*report["warmup"], *report["runs"]])
        info.update(
            stage="сверка результатов",
            responses=success,
            **delivery(result),
            median_p95_ms=report["median_p95_ms"],
            complete=bool(success == result.total and healthy(result) and report["complete"]),
        )
        write_json(base / "traffic.json", info)
        print(
            f"MyShop · ответов {success} · наблюдений {result.total} · "
            f"групп {result.state.groups} · отклонений {result.state.alerts}"
        )
        return 0 if info["complete"] and not proc.returncode else 1
    except (OSError, ValueError, subprocess.SubprocessError, KeyError) as exc:
        info["error"] = type(exc).__name__
        write_json(base / "traffic.json", info)
        print(f"Не завершён этап «{info['stage']}».", file=sys.stderr)
        return 2


if __name__ == "__main__":
    from examples.myshop.live.isolated import benchmark

    sys.exit(benchmark(main, measure=True))
