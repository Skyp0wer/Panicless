"""Check bounded observer backlog and two controlled component faults on a fresh MyShop.

This is separate from the uninterrupted-purchase checks. No target arguments.
Only stop or restart verified container IDs created in this temporary installation.
"""

import json
import socket
import sys
import time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

if __package__:
    from . import continuity_check as trial
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import continuity_check as trial

from panicless.stack import health, revision, watch
from panicless.stack.engine import Engine, activate, receipt
from panicless.stack.settings import SetupError, Site

require = trial.require
ENTRY = "onion"
DUPLICATE = """
import os
from pathlib import Path
from panicless.stream.receiver import channel
try:
    with channel(Path("/run/panicless/events.sock"), scope=os.environ["PANICLESS_SCOPE"]):
        raise SystemExit(2)
except TimeoutError:
    print("busy")
"""


def owned(engine, deployment, key):
    result = engine.owned(deployment, key, ENTRY)
    require(result and len(result[0]) == 64, "Unconfirmed trial service")
    return result[0]


def confirmed(engine, deployment, port):
    result = health.report(engine, deployment)
    (row,) = result["listeners"]
    require(result["ok"] and row["ports"]["gateway"] == port, "Unconfirmed shop")
    return row


def backlog(engine, initial, flow):
    """No other consumer may read the signal stream. Stop only the verified one."""
    reader = owned(engine, initial, "observer")
    require(
        engine.run("exec", reader, "python", "-B", "-c", DUPLICATE) == "busy",
        "Unexpected second reader",
    )
    for _ in range(12):
        flow.read()
    rows = confirmed(engine, initial, flow.port)
    require(
        rows["requests"] == len(flow.times) == 26 and rows["groups"] == 1 and rows["partial"] == 6,
        "Expected a full group and six pending operations before replacement",
    )
    require(engine.run("container", "stop", "-t", "10", reader) == reader, "Observer stop")
    for n in range(180):
        flow.read()
        if n % 9 in (0, 4):
            flow.buy()
    require(len(flow.times) == 426 and len(flow.orders) == 40, "Incomplete shopping stream")
    with engine.site.lock():
        stats = watch.tick(engine.site, repair=True)
    require(stats["repaired"], "No confirmed repair")
    row = confirmed(engine, initial, flow.port)
    require(
        row["requests"] == 426
        and row["groups"] == 21
        and row["partial"] == 6
        and row["gaps"] == 1
        and not row["discarded"]
        and not row["invalid"],
        f"Queued observations · {row.get('requests')} / 426 · "
        f"pending={row.get('partial')} discarded={row.get('discarded')}",
    )
    for _ in range(7):
        flow.read()
    end = confirmed(engine, initial, flow.port)
    require(
        end["requests"] == len(flow.times) == 440
        and end["groups"] == 22
        and end["gaps"] == 1
        and not end["partial"]
        and not end["discarded"]
        and not end["invalid"],
        "The transferred group did not close exactly once",
    )
    return dict(
        offline_operations=400,
        purchases=40,
        repaired=True,
        sole_reader=True,
        pending_before=6,
        pending_after=row["partial"],
        complete_groups=end["groups"],
        discarded=end["discarded"],
    )


def reconnect(engine, initial, port):
    """No purchase during the deliberate outage. Require the same reader after restart."""
    listener = owned(engine, initial, "relay")
    reader = owned(engine, initial, "observer")
    require(engine.run("container", "restart", "-t", "5", listener) == listener, "Relay restart")
    start = time.monotonic()
    while time.monotonic() - start < 15:
        try:
            if engine.relay(initial, ENTRY, "current") == initial.lane(ENTRY):
                break
        except SetupError:
            pass
        time.sleep(0.25)
    else:
        raise ValueError("Selected gateway did not return")
    row = confirmed(engine, initial, port)
    require(
        row["requests"] == 440
        and row["gaps"] == 2
        and row["events"]
        and owned(engine, initial, "observer") == reader,
        "Reader did not return to live traffic",
    )
    return {"reader_kept": True, "ready_after_restart_s": round(time.monotonic() - start, 2)}


def lost_candidate(root, engine, initial, flow):
    """Lose the selected gateway after a CLI interruption. Never repeat a purchase."""
    site = engine.site
    control = engine.relay

    def stop_after_selection(d, ingress, action, *args):
        data = control(d, ingress, action, *args)
        if action == "move" and data == "ok":
            raise KeyboardInterrupt
        return data

    with site.lock(), patch.object(engine, "relay", stop_after_selection):
        target = engine.prepare(offline=True, keep_example=True)
        try:
            revision.switch(engine, initial, target)
        except KeyboardInterrupt:
            require(revision.read(site).pending, "Missing interrupted update")
        else:
            raise ValueError("Expected an interrupted change")
    require(control(target, ENTRY, "current") == target.lane(ENTRY), "Candidate not selected")
    flow.buy()
    flow.read()
    before = confirmed(engine, target, flow.port)
    require(before["requests"] == len(flow.times), "Missing purchase before fault")
    candidate = owned(engine, target, "gateway")
    require(candidate != owned(engine, initial, "gateway"), "Gateway unchanged")
    require(engine.run("container", "stop", "-t", "2", candidate) == candidate, "Gateway stop")
    start = time.monotonic()
    recovery = trial.command(root, "refresh", "--recover")
    elapsed = time.monotonic() - start
    require(
        recovery["change"] == "recovered"
        and recovery.get("lost_gateway") == [ENTRY]
        and receipt(site) == initial
        and not revision.read(site).pending,
        "Unconfirmed restoration after worker loss",
    )
    flow.read()
    flow.buy()
    return {"recovered": True, "recover_s": round(elapsed, 2), "fault_reported": True}


def check(root):
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    trial.command(
        root, "init", "--example", "myshop", "--ingress", ENTRY, "--yes", "--onion-port", str(port)
    )
    site = Site(root / "panicless.json")
    engine = Engine(site)
    created = []
    try:
        with site.lock():
            engine.connect()
            starting = engine.prepare()
            initial = trial.marked(engine, starting, uuid4().hex, created, gateway_only=True)
            activate(engine, initial)
            watch.store_switch(site, True)
            confirmed(engine, initial, port)
            keep = trial.running(engine, initial)
            require(len(keep) == 2 and all(keep.values()), "Missing owned service")
        flow = trial.Flow(port)
        held = backlog(engine, initial, flow)
        restarted = reconnect(engine, initial, port)
        lost = lost_candidate(root, engine, initial, flow)
        final = flow.verify(confirmed(engine, initial, port))
        require(
            final["purchases"] == 42
            and trial.matches(final["gateways"], 42, 3)
            and [part["purchases"] for part in final["gateways"]] == [40, 1, 1]
            and not final["paused"]
            and trial.running(engine, initial) == keep,
            "Unconfirmed shop after recovery",
        )
        return dict(
            ok=True,
            tor_transport="not-tested",
            expected_outages=True,
            orders_during_forced_outage=False,
            retries=0,
            backlog=held,
            listener=restarted,
            gateway=lost,
            final=final,
        )
    finally:
        if receipt(site):
            trial.command(root, "down", "--purge")
            engine.confirm_down(receipt(site))
        trial.cleanup(engine, created)


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit(2)
    with TemporaryDirectory(prefix="panicless-component-recovery-") as directory:
        print(json.dumps(check(Path(directory)), indent=2))
