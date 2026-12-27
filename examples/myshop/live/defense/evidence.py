"""Reconcile HTTP, Nginx, ModSecurity and MyShop independently of the expected outcome."""

import json
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, NonNegativeInt

from panicless.activity import BusinessCheck
from panicless.inputs import unique_json
from panicless.models import Record

from ..gateway import Measurement, match_controls
from ..runner import Result, parse_result
from .cases import CASES, Case
from .commerce import CHECKS, SAMPLE_SIZE

type Identifier = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
type Status = Annotated[int, Field(ge=100, le=599)]
CRS = "OWASP_CRS/4.32.0"


class Reading(Record):
    id: Identifier
    status: Status
    arrivals: NonNegativeInt


class FilterReading(Reading):
    asset: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class Trace(Record):
    op: Identifier | Literal[""]
    tx: Identifier
    status: Status
    upstream: str = Field(pattern=r"^([1-5][0-9]{2})?$")
    evidence: Identifier | Literal[""]


class Audit(Record):
    tx: Identifier
    status: Status
    interrupted: bool
    rules: list[int]


class CheckoutReading(Reading):
    body_ok: bool
    large: bool | None = None
    evidence: Identifier | Literal[""] = ""


class Run(Record):
    application: Result
    code: Literal[0, 1]
    controls: list[Measurement]
    readings: dict[str, FilterReading]
    business_arrivals: NonNegativeInt
    commerce: dict[str, CheckoutReading]


def audits(text: str) -> dict[str, Audit]:
    """Only keep opaque IDs, status, intervention flag and numerical rule IDs."""
    index = {}
    try:
        for line in text.splitlines():
            tx = unique_json(line)["transaction"]
            messages = tx["messages"]
            if not isinstance(messages, list):
                raise ValueError("Malformed ModSecurity record")
            rules = []
            for item in messages:
                rule = item["details"]
                raw = rule["ruleId"]
                if not isinstance(raw, str) or not raw.isascii() or not raw.isdecimal():
                    raise ValueError("Invalid rule ID")
                number = int(raw)
                if 900000 <= number <= 999999 and rule["ver"] != CRS:
                    raise ValueError("Unexpected CRS version")
                rules.append(number)
            audit = Audit(
                tx=tx["unique_id"],
                status=tx["response"]["http_code"],
                interrupted=tx["is_interrupted"],
                rules=rules,
            )
            if audit.tx in index:
                raise ValueError("Duplicate ModSecurity receipt")
            index[audit.tx] = audit
    except (TypeError, KeyError) as error:
        raise ValueError("Incomplete ModSecurity receipt") from error
    return index


def validate_route(trace: Trace, audit: Audit, *, asset: bool = False):
    if (
        trace.tx != audit.tx
        or trace.status != audit.status
        or trace.upstream != ("" if audit.interrupted or asset else str(trace.status))
    ):
        raise ValueError("Mismatched proxy and ModSecurity records")


def assess(case: Case, reading: Reading, trace: Trace, audit: Audit) -> dict:
    asset = case.key == "client" and not audit.interrupted
    validate_route(trace, audit, asset=asset)
    if asset and reading.status == 200:
        script = Path(__file__).resolve().parents[1] / "public" / "shop.js"
        if (
            not isinstance(reading, FilterReading)
            or reading.asset != sha256(script.read_bytes()).hexdigest()
        ):
            raise ValueError("Unexpected storefront asset")
    elif isinstance(reading, FilterReading) and reading.asset is not None:
        raise ValueError("Unexpected asset digest")
    if (
        trace.op != reading.id
        or trace.evidence
        or trace.status != reading.status
        or reading.arrivals != int(not audit.interrupted and not asset)
    ):
        raise ValueError("Missing or inconsistent application receipt")

    rules = audit.rules
    if asset:
        action = "edge_asset"
    elif not audit.interrupted:
        action = "application"
    elif reading.status == 400 and 200002 in rules:
        action = "body_parser"
    elif reading.status == 403 and 949110 in rules and any(900000 <= i < 949000 for i in rules):
        action = "crs_block"
    else:
        action = "unclassified"

    match case.group:
        case "ordinary":
            expected = "edge_asset" if case.key == "client" else "application"
            met = action == expected and reading.status == 200 and not rules
        case "parser":
            met = action == "body_parser"
        case "observation":
            # A marker that is not scored must not mask a server failure.
            met = (
                None
                if (action == "application" and reading.status == 200) or action == "crs_block"
                else False
            )
        case "policy" | "signal":
            met = action == "crs_block" and any(str(i).startswith(case.family) for i in rules)
    return {
        "case": case.key,
        "group": case.group,
        "action": action,
        "met": met,
        **reading.model_dump(exclude_none=True),
        "tx": trace.tx,
        "upstream": trace.upstream,
        "interrupted": audit.interrupted,
        "rules": rules,
    }


def check_business(app: Result, arrivals: int, traces: list[Trace]) -> dict:
    # collect() makes sequential requests with one connection per step. Check both exports
    # by their original application audit IDs as well as their position in the sequence.
    viewer, manager = app.checks
    expected = [200, 401, 200]
    for check in app.checks:
        expected.extend([200, 201, 200, check.status, 200])
    if (
        arrivals != len(expected)
        or [r.status for r in traces] != expected
        or any(r.upstream != str(r.status) for r in traces)
        or {i: r.evidence for i, r in enumerate(traces) if r.evidence}
        != {6: viewer.id, 11: manager.id}
    ):
        raise ValueError("Could not reconcile the complete shop workflow")
    return {
        "arrivals": arrivals,
        "guest": traces[1].status,
        "exports": {
            c.role: {"status": c.status, "evidence": c.id, "tx": t.tx}
            for c, t in ((viewer, traces[6]), (manager, traces[11]))
        },
    }


def check_commerce(data: Run, tagged: dict[str, Trace], index: dict[str, Audit]) -> dict:
    samples = {f"sample.{i}" for i in range(SAMPLE_SIZE)}
    if data.commerce.keys() != CHECKS.keys() | samples:
        raise ValueError("Incomplete checkout suite")
    assertions = {}
    observed = []
    events = {}
    for key, reading in data.commerce.items():
        trace = tagged[reading.id]
        audit = index[trace.tx]
        if (
            reading.status != trace.status
            or reading.arrivals != int(not audit.interrupted)
            or trace.evidence != reading.evidence
            or (key != "manager.csv" and trace.evidence)
            or (
                key == "manager.csv"
                and reading.status == 200
                and (
                    not trace.evidence or trace.evidence in {c.id for c in data.application.checks}
                )
            )
        ):
            raise ValueError("Conflicting shop evidence")
        check = BusinessCheck(
            id=reading.id,
            expected=CHECKS.get(key, 201),
            status=reading.status,
            reached=reading.arrivals == 1,
            body_ok=reading.body_ok,
        )
        events[key] = {"tx": trace.tx, "arrivals": reading.arrivals, "rules": audit.rules}
        if key in samples:
            if check.passed != (reading.large is not None):
                raise ValueError("Missing or invalid sample classification")
            observed.append(reading.large)
            events[key].update(check.model_dump(), large=reading.large)
        else:
            if reading.large is not None:
                raise ValueError("A control was counted as an order")
            assertions[key] = check
    accepted = [large for large in observed if large is not None]
    confirmed = assertions["orders.batch"].passed and assertions["manager.csv"].passed
    viewer = data.application.checks[0]
    metrics = {
        "orders.large": {
            "hits": sum(accepted) if confirmed else 0,
            "total": len(accepted) if confirmed else 0,
        },
        "orders.failed": {"hits": len(observed) - len(accepted), "total": len(observed)},
        "export.viewer": {"hits": int(viewer.decision == "allow"), "total": 1},
    }
    return {
        "checks": {key: assertions[key].model_dump() for key in CHECKS},
        "metrics": metrics,
        "receipts": events,
    }


def reconcile(build: str, raw: str, proxy: str, audit_log: str, control_log: str):
    data = Run.model_validate(unique_json(raw))
    app = parse_result(build, "web", data.code, data.application.model_dump_json())
    controls = match_controls(json.dumps([op.model_dump() for op in data.controls]), control_log)
    traces = [Trace.model_validate(unique_json(line)) for line in proxy.splitlines()]
    index = audits(audit_log)
    tagged = {r.op: r for r in traces if r.op}
    business = [r for r in traces if not r.op]
    ids = [r.id for r in (*data.readings.values(), *data.commerce.values())] + [
        op["id"] for op in controls
    ]
    if (
        set(data.readings) != {case.key for case in CASES}
        or len(set(ids)) != len(ids)
        or set(ids) != set(tagged)
        or len(traces) != len(business) + len(tagged)
        or len(traces) != len(index)
        or {r.tx for r in traces} != set(index)
    ):
        raise ValueError("Incomplete or ambiguous run")
    for row in traces:
        validate_route(row, index[row.tx], asset=row.op == data.readings["client"].id)
    for op in controls:
        row = tagged[op["id"]]
        if (
            row.status != op["status"]
            or row.evidence
            or index[row.tx].rules
            or index[row.tx].interrupted != (op["status"] == 403)
        ):
            raise ValueError("Local control cannot be attributed to CRS")
    decisions = []
    for case in CASES:
        reading = data.readings[case.key]
        row = tagged[reading.id]
        decisions.append(assess(case, reading, row, index[row.tx]))
    return (
        app,
        controls,
        {
            "transactions": len(traces),
            "receipts": {
                "shop": [r.tx for r in business],
                "control": [tagged[op["id"]].tx for op in controls],
            },
            "controls": [op["status"] for op in controls],
            "cases": decisions,
            "business": check_business(app, data.business_arrivals, business),
            "commerce": check_commerce(data, tagged, index),
            "business_alerts": [
                index[r.tx].model_dump()
                for r in [*business, *(tagged[c.id] for c in data.commerce.values())]
                if index[r.tx].rules
            ],
        },
    )
