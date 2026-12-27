"""Reconcile local, one-use test IDs across HTTP, the app counter and the Nginx log."""

import subprocess
from pathlib import Path
from typing import Literal

from pydantic import Field, NonNegativeInt, TypeAdapter

from panicless.inputs import unique_json
from panicless.models import Decision, Record
from panicless.waf import Control, WafEvidence

from . import isolated

HERE = Path(__file__).resolve().parent


class Measurement(Record):
    id: str = Field(pattern=r"^[a-f0-9]{32}$")
    status: Literal[200, 403]
    before: NonNegativeInt
    after: NonNegativeInt


class ProxyLog(Record):
    id: str = Field(pattern=r"^[a-f0-9]{32}$")
    policy: Literal["shop-v1", "shop-control-v1"]
    status: Literal[200, 403]
    decision: Decision
    upstream: Literal["", "200"]


def matching_records(ids: set[str], log: str) -> dict[str, ProxyLog]:
    records = {}
    for line in log.splitlines():
        # Ignore unrelated earlier or simultaneous runs in the bounded log tail.
        item = unique_json(line)
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError("Malformed WAF record")
        if item["id"] not in ids:
            continue
        row = ProxyLog.model_validate(item)
        if row.id in records:
            raise ValueError("Ambiguous WAF evidence")
        records[row.id] = row
    return records


def match_controls(raw: str, log: str) -> list[dict]:
    operations = TypeAdapter(list[Measurement]).validate_python(unique_json(raw))
    if len(operations) != 3:
        raise ValueError("Expected three local control operations")
    ids = {op.id for op in operations}
    records = matching_records(ids, log)
    controls = []
    for op in operations:
        record = records.get(op.id)
        upstream = "200" if op.status == 200 else ""
        if not record or record.status != op.status or record.upstream != upstream:
            raise ValueError("Missing or inconsistent WAF record")
        controls.append({**op.model_dump(), "policy": record.policy, "decision": record.decision})
    WafEvidence.check_controls([Control.model_validate(row) for row in controls])
    return controls


def compose(*args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*isolated.command(isolated.PERMANENT, ["-f", str(HERE / "compose.yaml")]), *args],
        cwd=HERE,
        env=isolated.environment(),
        input=stdin,
        stdout=subprocess.PIPE,
        text=True,
        timeout=90,
    )


def measure_controls() -> list[dict]:
    counts = compose("exec", "-T", "shop", "python", "control.py")
    log = compose("exec", "-T", "waf", "tail", "-n", "32", "/tmp/shop-controls.jsonl")
    if counts.returncode or log.returncode:
        raise ValueError("Missing local WAF evidence")
    return match_controls(counts.stdout, log.stdout)
