"""Reconcile routine sessions against the isolated shop, gateway and WAF. No target option."""

import argparse
import subprocess
import sys
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from pydantic import NonNegativeInt

from examples.myshop.live import isolated
from examples.myshop.live.defense.evidence import Status, Trace, audits, validate_route
from examples.myshop.live.defense.lab import checked, reference, snapshot, temporary_shop
from examples.myshop.live.runner import ROOT
from panicless.inputs import unique_json
from panicless.models import Record
from panicless.stack.settings import SetupError, encode, save_file

VISITS = 1000
STEPS = ("login", "checkout", "session", "logout")
CODES = (200, 201, 200, 200)


@dataclass(slots=True)
class Progress:
    """The last stage reached and the first known failure. No subprocess output."""

    stage: str = "lab_start"
    batch: int | None = None
    failure: dict | None = None

    @contextmanager
    def track(self):
        try:
            yield
        except isolated.LAB_ERRORS as error:
            if self.failure is None:
                if isinstance(error, (subprocess.TimeoutExpired, TimeoutError)):
                    kind = "timeout"
                elif isinstance(error, (isolated.CommandFailed, subprocess.SubprocessError)):
                    kind = "command"
                elif isinstance(error, OSError):
                    kind = "io"
                else:
                    kind = "invalid"
                self.failure = dict(stage=self.stage, batch=self.batch, kind=kind)
            raise


class Batch(Record):
    statuses: list[Status]
    arrivals: NonNegativeInt


def reconcile(raw, trace_log, audit_log):
    result = Batch.model_validate(unique_json(raw))
    traces = [Trace.model_validate(unique_json(line)) for line in trace_log.splitlines()]
    records = audits(audit_log)
    size = len(traces)
    if (
        not VISITS <= size <= VISITS * len(STEPS)
        or len(result.statuses) != size
        or len(records) != size
        or {t.tx for t in traces} != set(records)
        or result.arrivals != sum(bool(t.upstream) for t in traces)
    ):
        raise ValueError("Incomplete visit evidence")
    failures = Counter()
    affected = set()
    visit = offset = 0
    for i, trace in enumerate(traces):
        audit = records[trace.tx]
        validate_route(trace, audit)
        if trace.status != result.statuses[i] or trace.op or trace.evidence:
            raise ValueError("Unrelated transaction")
        if trace.status != CODES[offset] or audit.interrupted:
            affected.add(visit)
            role = "viewer" if visit % 2 == 0 else "manager"
            source = "gateway" if audit.interrupted else "app"
            failures[role, STEPS[offset], trace.status, source] += 1
        # After a refused login no credential exists for the other three steps.
        if offset == len(STEPS) - 1 or (offset == 0 and trace.status != 200):
            visit += 1
            offset = 0
        else:
            offset += 1
    if visit != VISITS or offset:
        raise ValueError("Incomplete visit sequence")
    return dict(
        visits=VISITS,
        complete_visits=VISITS - len(affected),
        receipts=size,
        arrivals=result.arrivals,
        unexpected=sum(failures.values()),
        failures=[
            dict(role=role, step=step, status=status, source=source, count=n)
            for (role, step, status, source), n in failures.items()
        ],
    )


def batch(expected, progress):
    if not isolated.LIVE.get():
        raise ValueError("Disposable shop required")
    progress.stage = "shop_start"
    with temporary_shop() as command, progress.track():
        progress.stage = "visits"
        raw = checked(command("exec", "-T", "shop", "python", "-B", "workload.py", "ordinary"))
        progress.stage = "policy"
        if snapshot(command, audit="On") != expected:
            raise ValueError("Unexpected lab images or filtering policy")
        progress.stage = "trace"
        trace = checked(command("exec", "-T", "waf", "cat", "/tmp/defense.trace"))
        progress.stage = "audit"
        audit = checked(command("exec", "-T", "waf", "cat", "/tmp/defense.audit"))
        progress.stage = "reconcile"
        result = reconcile(raw, trace, audit)
        progress.stage = "shop_stop"
        return result


def initial(limit):
    return dict(format="panicless.ordinary.v1", planned=limit, complete=False, ok=False, batches=[])


def run(data, file, progress):
    limit = data["planned"]
    if not isolated.LIVE.get() or limit not in (1, 30):
        raise ValueError("Disposable shop and a fixed run size required")
    progress.stage = "baseline"
    expected = reference()
    rows = data["batches"]
    for i in range(1, limit + 1):
        progress.batch = i
        row = batch(expected, progress)
        progress.stage = "checkpoint"
        rows.append(row)
        data["total"] = {
            key: sum(r[key] for r in rows)
            for key in ("visits", "complete_visits", "receipts", "arrivals", "unexpected")
        }
        print(
            f"Серия {i}/{limit} · завершено {row['complete_visits']}/{VISITS} · "
            f"неожиданных ответов {row['unexpected']}",
            flush=True,
        )
        save_file(file, encode(data))
        if row["unexpected"]:
            break
    progress.batch = None
    progress.stage = "baseline_after"
    if reference() != expected:
        raise ValueError("Changed installation")
    return 0 if len(rows) == limit and data["total"]["unexpected"] == 0 else 1


def main():
    parser = argparse.ArgumentParser(
        description="Сверка обычных визитов на временном MyShop", allow_abbrev=False
    )
    parser.add_argument(
        "--extended",
        action="store_true",
        help="30 серий по 1 000 визитов, до первой серии с отказами",
    )
    args = parser.parse_args()
    name = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + uuid4().hex[:8]
    base = ROOT / "reports" / "measurements" / name
    data = initial(30 if args.extended else 1)
    file = base / "ordinary.json"
    try:
        base.mkdir(mode=0o700, parents=True)
        save_file(file, encode(data), create=True)
        print(f"Отчёт · {file}", flush=True)
        progress = Progress()
        try:
            # Preserve the first failure if stopping the lab also fails.
            with progress.track(), isolated.disposable(), progress.track():
                code = run(data, file, progress)
                progress.stage = "lab_stop"
        except isolated.LAB_ERRORS:
            code = 2
            data["failure"] = failure = progress.failure
            number = f" · серия {failure['batch']}" if failure["batch"] else ""
            print(
                f"Проверка прервана{number} · этап {failure['stage']} · {failure['kind']}. "
                "Проверьте состояние Docker и завершение очистки.",
                file=sys.stderr,
            )
        # Never publish success before the isolated lab has also been removed.
        data["complete"] = code in (0, 1) and len(data["batches"]) == data["planned"]
        data["ok"] = code == 0 and data["complete"]
        save_file(file, encode(data))
        return code
    except (OSError, SetupError):
        print("Не удалось сохранить отчёт об обычных визитах.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
