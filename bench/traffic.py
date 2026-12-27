"""Existing paired report benchmark with a fresh, isolated MyShop observer."""

import subprocess
import sys
from datetime import UTC, datetime
from uuid import uuid4

from bench.groups import summarize
from examples.myshop.live.defense.lab import checked, reference, running_image
from examples.myshop.live.gateway import compose
from examples.myshop.live.isolated import LIVE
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


def observation_problems(result: Snapshot) -> list[str]:
    """Explain the very same delivery and learning checks used by qualification."""
    state = result.state
    checks = [
        (result.total != 10200, "ожидалось 10 200 наблюдений"),
        (state.groups != 510, "ожидалось 510 полных групп"),
        (result.delivery != "live", "нет живого потока событий"),
        (result.guard is not True, "не подтверждена защита выгрузки"),
        (result.orders_guard is not True, "не подтверждена защита заказов"),
        (not result.sequenced, "нет нумерации событий"),
        (not result.storage_ok, "не подтверждено сохранение профиля"),
        (result.interrupted, "не подтверждена непрерывность наблюдения"),
    ]
    problems = [explanation for failed, explanation in checks if failed]
    for label, count in (
        ("пауз", result.paused_total),
        ("некорректных событий", state.invalid),
        ("перерывов", state.gaps),
        ("отброшенных событий", state.discarded),
        ("тревог", state.alerts),
        ("групп вне обучения", state.excluded),
        ("сбросов профиля", state.resets),
        ("событий в неполной группе", result.partial),
    ):
        if count:
            problems.append(f"{label} {count}")
    return problems


def healthy(result: Snapshot) -> bool:
    return not observation_problems(result)


def main(*, directory=None, diagnose=False):
    name = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    base = directory or (ROOT / "reports" / "measurements" / name)
    base.mkdir(mode=0o700, parents=True)
    print(f"Артефакты: {base}", flush=True)
    info = {"stage": "образы", "complete": False}
    try:
        if diagnose:
            info["diagnostic"] = True
            require(LIVE.get() is not None)
        info.update(reference=reference(), observer=running_image(compose, "observer"))
        info["stage"] = "запуск стенда"
        with isolated() as command:
            require(observed(command).total == 0)
            same_installation(command, info)
            info["stage"] = "каталог"
            extra = ("python", "-m", "bench.groups") if diagnose else ()
            proc = command("run", "--rm", "--no-deps", "-T", "measure", *extra, timeout=300)
            require(proc.returncode in (0, 1))
            report = unique_json(proc.stdout)
            require(isinstance(report, dict) and ("diagnostic" in report) == diagnose)
            if diagnose:
                rows = report.pop("diagnostic")
                report["diagnostic"] = True
            write_json(base / "bench-shop.json", report)
            info["stage"] = "последний снимок"
            result = observed(command)
            write_json(base / "snapshot.json", result.model_dump())
            info["stage"] = "сверка манифестов и политики"
            same_installation(command, info)
            info["stage"] = "завершение стенда"
        success = sum(row["success"] for row in [*report["warmup"], *report["runs"]])
        require(isinstance(report["complete"], bool) and isinstance(report["within_budget"], bool))
        problems = observation_problems(result)
        if diagnose:
            info["stage"] = "сверка групп"
            trace = summarize(rows, result)
            write_json(base / "groups.json", trace)
            print(
                f"Диагностика · групп {trace['seen']} из {trace['expected']} · отдельно от приёмки",
                flush=True,
            )
            for row in trace["excluded"][:3]:
                signals = ", ".join(row["metrics"]) or "без отдельной метрики"
                print(f"Вне обучения · группа {row['index']} · {row['phase']} · {signals}")
            if not trace["complete"]:
                problems.append("не подтверждена история групп")
        if success != result.total:
            problems.append("ответы и наблюдения не совпали")
        if not report["complete"]:
            problems.append("не все серии завершены")
        info.update(
            stage="сверка результатов",
            responses=success,
            **delivery(result),
            median_p95_ms=report["median_p95_ms"],
            complete=not problems,
        )
        write_json(base / "traffic.json", info)
        print(
            f"MyShop · ответов {success} · наблюдений {result.total} · "
            f"групп {result.state.groups} · тревог {result.state.alerts}",
            flush=True,
        )
        if not report["within_budget"]:
            problems.append("превышен бюджет задержки")
        if proc.returncode and not problems:
            problems.append("измеритель вернул ошибку")
        if problems:
            print("Проверка каталога не пройдена · " + " · ".join(problems), file=sys.stderr)
            return 1
        return 0
    except (OSError, ValueError, subprocess.SubprocessError, KeyError) as exc:
        info["error"] = type(exc).__name__
        write_json(base / "traffic.json", info)
        print(f"Не завершён этап «{info['stage']}».", file=sys.stderr)
        return 2


if __name__ == "__main__":
    from examples.myshop.live.isolated import benchmark

    sys.exit(benchmark(main, measure=True, diagnostic=lambda: main(diagnose=True)))
