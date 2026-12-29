"""Prove the local path. Never follow redirects, forward credentials, or call other hosts."""

import re
import time
from contextlib import suppress
from http.client import HTTPConnection, HTTPException
from uuid import uuid4

from ..inputs import unique_json
from ..stream.monitor import STALE, Snapshot
from .bundle import CRS, canary, shop, tag
from .compose import Deployment
from .engine import Engine
from .mode import Policy, initial
from .pulse import remember
from .settings import Installation, SetupError

PROXY = "modsecurity-crs/" + CRS
MAX = 1024 * 1024


def read_response(response, limit: int) -> tuple[dict, bytes]:
    values = {}
    for name, value in response.getheaders():
        name = name.lower()
        if name in values and (
            name.startswith("x-panicless-") or name in ("x-content-type-options", "content-type")
        ):
            raise ValueError("Duplicate proof")
        values[name] = value
    data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("Excessive response")
    return values, data


def fetch(port: int, path: str, *, nonce: str | None = None) -> tuple[int, dict, bytes]:
    headers = {"X-Panicless-Operation": nonce} if nonce else {}
    client = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        values, data = read_response(response, MAX)
        return response.status, values, data
    finally:
        client.close()


def snapshot(port: int) -> tuple[int, Snapshot]:
    code, h, body = fetch(port, "/snapshot.json")
    if code != 200 or h.get("content-type") != "application/json":
        raise ValueError("Missing signal")
    raw = h.get("x-panicless-pulses", "")
    if not re.fullmatch(r"0|[1-9][0-9]{0,18}", raw) or int(raw) > 2**63 - 1:
        raise ValueError("Invalid pulse count")
    return int(raw), Snapshot.model_validate(unique_json(body))


def live(
    s: Snapshot,
    config: Installation,
    ingress: str,
    policy: Policy | None = None,
    scope: str | None = None,
) -> bool:
    enabled = (policy or initial(config)).legacy(config)
    if policy and (s.mode != policy.mode or s.rules != len(policy.approved)):
        return False
    return (
        s.state.scope == (scope or config.scope(ingress))
        and s.storage_ok
        and s.sequenced
        and s.delivery == "live"
        and s.last_signal is not None
        and 0 <= s.at - s.last_signal <= STALE
        and abs(time.time() - s.at) <= STALE
        and s.guard is enabled
        and s.orders_guard is enabled
    )


ERRORS = (HTTPException, OSError, ValueError, RecursionError)


def examine(
    config: Installation,
    ingress: str,
    ports: dict,
    *,
    active=True,
    crs: str = CRS,
    policy: Policy | None = None,
    scope: str | None = None,
) -> dict:
    proxy = "modsecurity-crs/" + crs
    item = dict(
        ingress=ingress,
        local_only=True,
        ports=ports,
        gateway=False,
        events=False,
        storage=False,
        learning="unknown",
        application=False if active else None,
        control=False if active else None,
    )
    if "gateway" in ports:
        item["gateway"] = True
    initial = None
    before = -1
    if "observer" in ports:
        with suppress(*ERRORS):
            before, initial = snapshot(ports["observer"])
    if active and item["gateway"]:
        try:
            port = ports["gateway"]
            code, h, health = fetch(port, config.application.health)
            item["application"] = (
                code == 200
                and h.get("x-panicless-proxy") == proxy
                and h.get("x-panicless-upstream") == "1"
                and h.get("x-content-type-options") == "nosniff"
                and (
                    not config.application.example
                    or unique_json(health) == {"ingress": ingress, "build": "C"}
                )
            )
            nonce = uuid4().hex
            code, h, _ = fetch(port, canary(config), nonce=nonce)
            item["control"] = (
                code == 403
                and h.get("x-panicless-proxy") == proxy
                and h.get("x-panicless-upstream") == "0"
                and h.get("x-panicless-proof") == nonce
            )
        except ERRORS:
            pass
    if initial:
        s = initial
        try:
            newer = before
            if active and item["application"]:
                until = time.monotonic() + 3
                while newer <= before and time.monotonic() < until:
                    newer, s = snapshot(ports["observer"])
                    if newer <= before:
                        time.sleep(0.10)
            item["events"] = live(s, config, ingress, policy, scope) and (
                not active or newer > before
            )
            item["storage"] = s.storage_ok and s.state.scope == (scope or config.scope(ingress))
            if item["events"]:
                item.update(
                    mode=s.mode,
                    rules=s.rules,
                    learning="off"
                    if s.mode == "observe"
                    else "ready"
                    if s.state.initial
                    else "warming",
                    requests=s.total,
                    partial=s.partial,
                    discarded=s.state.discarded,
                    pauses=s.paused_total,
                    paused_exports=s.paused_exports,
                    paused_order_reads=s.paused_order_reads,
                    paused_checkouts=s.paused_checkouts,
                    minute=s.minute,
                    rejected=s.recent.rejected,
                    edge=s.recent.edge,
                    failed=s.recent.failed,
                    groups=s.state.groups,
                    excluded=s.state.excluded,
                    warmup_remaining=s.warmup_remaining,
                    recovery_remaining=s.recovery_remaining,
                    timing_only=s.timing_only,
                    timing_signal=s.timing_signal,
                    alerts=s.state.alerts,
                    open_alert=s.state.open_alert,
                    gaps=s.state.gaps,
                    invalid=s.state.invalid,
                    conflicts=sum(x.mismatched for x in s.state.survey.actions.values())
                    if s.state.survey
                    else 0,
                )
        except ERRORS:
            pass
    item["ok"] = all(item[k] for k in ("gateway", "events", "storage")) and (
        not active or item["application"] and item["control"]
    )
    return item


def report(engine: Engine, deployment: Deployment, *, active=True) -> dict:
    config = deployment.config
    if config != engine.site.config:
        raise SetupError("Настройки изменились. Примените их через up или верните предыдущий JSON.")
    results = [
        examine(
            config,
            i,
            engine.ports(deployment, i),
            active=active,
            crs=deployment.crs,
            policy=deployment.policy(i),
            scope=deployment.scope(i),
        )
        for i in sorted(config.listeners)
    ]
    if active:
        remember(engine.site, deployment, results)
    data = dict(
        ok=all(r["ok"] for r in results),
        project=config.project,
        kind="doctor" if active else "status",
        listeners=results,
        deployment=deployment.cycle.deployment if deployment.cycle else None,
    )
    if config.application.example:
        data["example_update_pending"] = deployment.builds["app"] != tag(shop())
    return data
