"""Verify transitions from a trusted dev8 wheel on an isolated local stack."""

import argparse
import json
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import command, request, require
from upgrade_check import generate, installed, signed

from panicless.distribution import statement
from panicless.stack import revision
from panicless.stack.engine import Engine, receipt
from panicless.stack.settings import Site


def test_cli(root, previous):
    require(statement(previous).version == "0.1.0.dev8", "Choose the trusted dev8 baseline")
    key = root / "ephemeral"
    generate(key)
    bundle = signed(root, key, previous, "baseline")
    command(root, "upgrade", "trust", "--public-key", str(key) + ".pub")
    code = command(root, "upgrade", "inspect", "--bundle", bundle)["approval"]
    result = command(root, "upgrade", "apply", "--bundle", bundle, "--approve", code)
    require(installed(root) == "0.1.0.dev8", "Wrong installed baseline")
    return result["executable"]


def interrupt(site):
    with site.lock():
        engine = Engine(site)
        engine.connect()
        target = engine.prepare(offline=True)
        try:
            # Stop the control process after the Compose change, before HTTP confirmation.
            with patch.object(revision, "report", side_effect=KeyboardInterrupt):
                revision.switch(engine, receipt(site), target)
        except KeyboardInterrupt:
            require(receipt(site) == target and revision.read(site).pending, "Missing journal")
        else:
            raise ValueError("Did not hit the interruption")


def check(root, previous):
    old = test_cli(root, previous)
    command(root, "init", "--example", "myshop", "--yes", executable=old)
    site = Site(root / "panicless.json")

    def refresh(*args, expected):
        value = command(root, "refresh", *args)
        require(value["change"] == expected, "Unexpected transition")
        return value["listeners"][0]

    try:
        initial = command(root, "up", executable=old)["listeners"][0]
        before = receipt(site)
        port = initial["ports"]["gateway"]
        for _ in range(40):
            request(port, "/api/products", 200)
        _, viewer = request(port, "/api/login", 200, {"role": "viewer"})
        request(port, "/api/orders", 201, {"product_id": 1, "quantity": 2}, viewer)
        require(command(root, "doctor")["listeners"][0]["groups"] == 2, "Missing observations")
        start = time.monotonic()
        after = refresh("--build", expected="updated")
        applied = round(time.monotonic() - start, 2)
        current = receipt(site)
        require(before.images["observer"] != current.images["observer"], "No real upgrade")
        require(after["groups"] == 2 and after["events"], "Lost profile on upgrade")
        refresh(expected="unchanged")
        command(root, "mode", "learn")
        start = time.monotonic()
        back = refresh("--rollback", expected="rollback")
        elapsed = round(time.monotonic() - start, 2)
        require(receipt(site).images == before.images, "Old images missing")
        require(back["mode"] == "learn" and back["groups"] == 2, "Old mode restored")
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
        require(recovered["groups"] == 2 and recovered["mode"] == "learn", "Lost after recovery")
        final = refresh(expected="updated")
        require(receipt(site).images == current.images and final["groups"] == 2, "Lost on reapply")
        latest = final["ports"]["gateway"]
        request(latest, "/api/orders", 201, {"product_id": 2, "quantity": 1}, viewer)
        _, manager = request(latest, "/api/login", 200, {"role": "manager"})
        csv, _ = request(latest, "/api/orders/export", 200, cookie=manager)
        require(len(csv.splitlines()) == 4, "Expected both valid purchases and the fixture order")
        command(root, "watch", "--once")
        return dict(
            ok=True,
            baseline="0.1.0.dev8",
            different_observer=True,
            cycle=["updated", "unchanged", "rollback", "interrupted", "recovered", "updated"],
            groups=2,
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
