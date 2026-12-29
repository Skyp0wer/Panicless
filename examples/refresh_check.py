"""Verify transitions from a trusted previous wheel on an isolated local stack."""

import argparse
import json
import re
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import command, request, require
from packages_check import BASELINES
from upgrade_check import generate, installed, signed

from panicless.distribution import statement
from panicless.stack import health, revision
from panicless.stack import watch as supervisor
from panicless.stack.engine import Engine, receipt
from panicless.stack.settings import Site
from panicless.stream.signals import SIZE


def test_cli(root, previous):
    baseline = statement(previous).version
    require(baseline in BASELINES, "Choose a trusted supported baseline")
    key = root / "ephemeral"
    generate(key)
    bundle = signed(root, key, previous, "baseline")
    command(root, "upgrade", "trust", "--public-key", str(key) + ".pub")
    code = command(root, "upgrade", "inspect", "--bundle", bundle)["approval"]
    result = command(root, "upgrade", "apply", "--bundle", bundle, "--approve", code)
    require(installed(root) == baseline, "Wrong installed baseline")
    return result["executable"], baseline


def interrupt(site):
    with site.lock():
        engine = Engine(site)
        engine.connect()
        target = engine.prepare(offline=True, keep_example=True)
        try:
            # Stop the control process after the Compose change, before HTTP confirmation.
            with patch.object(revision, "report", side_effect=KeyboardInterrupt):
                revision.switch(engine, receipt(site), target, allow_rebind=True)
        except KeyboardInterrupt:
            require(receipt(site) == target and revision.read(site).pending, "Missing journal")
        else:
            raise ValueError("Did not hit the interruption")


def trained(listener):
    # Compare learned data, not just counters. Restarts deliberately clear flow continuity.
    _, sample = health.snapshot(listener["ports"]["observer"])
    state = sample.state
    require(
        listener["ok"]
        and sample.storage_ok
        and sample.delivery == "live"
        and state.initial
        and state.active
        and state.groups == 8
        and state.alerts == 1
        and state.open_alert
        and state.last_alert
        and any(c.direction == ("session", True) for c in state.last_alert.changes),
        "Missing trained profile or pending alert",
    )
    return (state.scope, state.initial, state.active, state.history, state.last_alert)


def check(root, previous):
    old, baseline = test_cli(root, previous)
    changing_app = baseline != "0.1.1rc3"
    command(root, "init", "--example", "myshop", "--yes", executable=old)
    site = Site(root / "panicless.json")

    def refresh(*args, expected):
        value = command(root, "refresh", "--allow-rebind", *args)
        require(value["change"] == expected, "Unexpected transition")
        require(value["example_update_pending"] is changing_app, "Wrong demo upgrade notice")
        return value["listeners"][0]

    try:
        initial = command(root, "up", executable=old)["listeners"][0]
        before = receipt(site)
        port = initial["ports"]["gateway"]
        # Learn the catalog, then make a visible change with harmless session reads.
        for _ in range(6 * SIZE):
            request(port, "/api/products", 200)
        for _ in range(2 * SIZE):
            request(port, "/api/me", 200)
        _, viewer = request(port, "/api/login", 200, {"role": "viewer"})
        token = r"[A-Za-z0-9_-]{43}" if changing_app else r"[a-f0-9]{64}"
        require(re.fullmatch("myshop_session=" + token, viewer), "Wrong original session")
        request(port, "/api/orders", 201, {"product_id": 1, "quantity": 2}, viewer)
        diagnosed = command(root, "doctor")["listeners"][0]
        reference = trained(diagnosed)
        refused = command(root, "refresh", "--build", expected=2)
        require(
            "--allow-rebind" in refused["error"] and receipt(site) == before,
            "A legacy deployment was silently rebound",
        )
        start = time.monotonic()
        after = refresh("--build", expected="updated")
        applied = round(time.monotonic() - start, 2)
        current = receipt(site)
        observer_changed = before.images["observer"] != current.images["observer"]
        require(observer_changed, "No observer upgrade")
        require(before.images["gateway"] != current.images["gateway"], "No gateway upgrade")
        require(before.same_example(current), "Live shop replaced")
        require(trained(after) == reference and after["events"], "Lost profile on upgrade")
        require(after["gaps"] == diagnosed["gaps"] + 1, "Missing observation boundary")
        unchanged = refresh(expected="unchanged")
        require(
            trained(unchanged) == reference and unchanged["gaps"] == after["gaps"],
            "Changed on no-op",
        )
        warm_port = unchanged["ports"]["gateway"]
        for code in (403, 403, 403, 429):
            request(warm_port, "/api/orders/export", code, cookie=viewer)
        request(warm_port, "/api/orders", 200, cookie=viewer)
        command(root, "mode", "learn")
        start = time.monotonic()
        back = refresh("--rollback", expected="rollback")
        elapsed = round(time.monotonic() - start, 2)
        require(receipt(site).images == before.images, "Old images missing")
        old_report = command(root, "doctor", executable=old)
        require(old_report["listeners"][0]["application"], "Old CLI lost the restored deployment")
        require(back["mode"] == "learn" and trained(back) == reference, "Old mode restored")
        interrupt(site)
        held = command(root, "watch", "--once", "--repair", expected=2)
        require(
            not held["repaired"] and "unavailable" in held["active"]["service"],
            "Watcher interfered during transition",
        )
        rejected = command(root, "doctor", expected=2)
        require("--recover" in rejected["error"], "Incomplete change returned a positive status")
        start = time.monotonic()
        recovered = refresh("--recover", expected="recovered")
        recovery = round(time.monotonic() - start, 2)
        require(receipt(site).images == before.images, "Interrupted change not reversed")
        require(
            trained(recovered) == reference and recovered["mode"] == "learn", "Lost after recovery"
        )
        final = refresh(expected="updated")
        require(
            receipt(site).images == current.images and trained(final) == reference,
            "Lost on reapply",
        )
        latest = final["ports"]["gateway"]
        request(latest, "/api/orders", 201, {"product_id": 2, "quantity": 1}, viewer)
        _, manager = request(latest, "/api/login", 200, {"role": "manager"})
        csv, _ = request(latest, "/api/orders/export", 200, cookie=manager)
        require(len(csv.splitlines()) == 4, "Expected both valid purchases and the fixture order")
        watch = command(root, "watch", "--once", expected=2)
        require(
            watch["active"] == {"web": ["drift"], "onion": [], "service": []}
            and not watch["repaired"]
            and not watch["pending"]
            and not watch["processed"],
            "Expected only the pre-existing traffic alert",
        )

        # A deliberate stop during a second interruption must take priority over recovery.
        refresh("--rollback", expected="rollback")
        interrupt(site)
        # Reproduce a down interrupted after recording the owner's intent, while
        # Compose still has live containers. No destructive operation is requested.
        with site.lock():
            supervisor.store_switch(site, False)
            recorded = receipt(site)
        incomplete = command(root, "refresh", "--recover", expected=2)
        require(
            "panicless down" in incomplete["error"]
            and revision.read(site).pending
            and receipt(site) == recorded,
            "A stop request was mistaken for a completed shutdown",
        )
        command(root, "down")
        stopped = command(root, "refresh", "--recover")
        require(stopped["change"] == "stopped" and not stopped["listeners"], "Unwanted start")
        with site.lock():
            engine = Engine(site)
            engine.connect()
            require(not engine.invoke(receipt(site), "ps", "--quiet"), "Still running")
            require(not revision.read(site).pending, "Unfinished rollback")
            require(receipt(site).images == before.images, "Wrong stopped images")
        cold = command(root, "up", "--offline")
        require(cold["example_update_pending"] is False, "Previous shop resumed after down")
        resumed = cold["listeners"][0]
        require(
            trained(resumed) == reference and resumed["mode"] == "learn", "Lost after explicit up"
        )
        fresh = receipt(site)
        require(
            (fresh.images["app"] != before.images["app"]) is changing_app
            and fresh.images == current.images | {"app": fresh.images["app"]},
            "Wrong images after restart",
        )
        latest = resumed["ports"]["gateway"]
        request(latest, "/api/orders", 401, cookie=viewer)
        _, buyer = request(latest, "/api/login", 200, {"role": "viewer"})
        require(re.fullmatch(r"myshop_session=[a-f0-9]{64}", buyer), "Wrong new session")
        request(latest, "/api/orders", 201, {"product_id": 1, "quantity": 1}, buyer)
        mixed = command(root, "refresh", "--rollback", expected=2 if changing_app else 0)
        require(
            (("MyShop" in mixed["error"]) if changing_app else mixed["change"] == "unchanged")
            and receipt(site) == fresh
            and not revision.read(site).pending,
            "An incompatible gateway was allowed to replace a working one",
        )
        orders, _ = request(latest, "/api/orders", 200, cookie=buyer)
        require(len(json.loads(orders)) == 2, "Unexpected cold-start order history")
        request(latest, "/api/logout", 200, {}, buyer)
        request(latest, "/api/orders", 401, cookie=buyer)
        return dict(
            ok=True,
            baseline=baseline,
            incomplete_stop_rejected=True,
            stopped_recovery=True,
            explicit_restart=True,
            different_observer=observer_changed,
            different_gateway=True,
            application_kept_until_stop=True,
            legacy_guard_verified=True,
            fresh_session_verified=True,
            implicit_rebind_rejected=True,
            cold_rollback="incompatible" if changing_app else "unchanged",
            cycle=["updated", "unchanged", "rollback", "interrupted", "recovered", "updated"],
            groups=8,
            learned_profile_unchanged=True,
            restart_boundary_counted_once=True,
            open_alert_preserved=True,
            watch_flags=watch["active"]["web"],
            preserved_mode="learn",
            normal_purchases=2,
            preserved_session=True,
            repair_suspended=True,
            update_seconds=applied,
            rollback_seconds=elapsed,
            recovery_seconds=recovery,
        )
    finally:
        command(root, "down", "--purge")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, required=True)
    params = parser.parse_args()
    with TemporaryDirectory(prefix="panicless-refresh-") as work:
        print(json.dumps(check(Path(work), params.previous.resolve(strict=True)), indent=2))
