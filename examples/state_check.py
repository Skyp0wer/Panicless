"""Back up, corrupt a spare copy, restore and re-check an isolated two-entry shop."""

import json
import shutil
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import command, request, require, services
from rollout_check import reference

from panicless.stack.rollout import latest, storage
from panicless.stack.settings import Site
from panicless.workspace import database


def run(root):
    source = root / "original"
    vault = root / "backup"
    other = root / "new"
    source.mkdir(mode=0o700)
    command(source, "init", "--example", "myshop", "--yes", "--ingress", "both")
    real = Site(source / "panicless.json")
    try:
        command(source, "up")
        command(source, *reference(1, "C1"), expected=2)
        active = services(command(source, "mode", "learn", "--ingress", "onion"))
        for k, n in (("web", 120), ("onion", 40)):
            for _ in range(n):
                request(active[k]["ports"]["gateway"], "/api/products", 200)
        rows = services(command(source, "doctor"))
        groups = {k: r["groups"] for k, r in rows.items()}
        require(groups == {"web": 6, "onion": 2}, "Unexpected traffic groups")
        command(source, *reference(2, "C2"), "--queue")
        before = latest(real)
        start = time.monotonic()
        result = command(source, "snapshot", "--out", str(vault))
        saved = round(time.monotonic() - start, 2)
        digest = result["sha256"]
        require(
            result["profiles"] == 2 and result["deployment"] == "release-1", "Snapshot missing data"
        )
        bad = root / "damaged"
        shutil.copytree(vault, bad)
        profile = bad / "profiles/web.json"
        profile.write_bytes(profile.read_bytes() + b" ")

        def recover(path, checksum=digest, expected=0):
            return command(
                root,
                "reinstate",
                "--source",
                str(path),
                "--sha256",
                checksum,
                "--to",
                str(other),
                expected=expected,
            )

        recover(bad, expected=2)
        recover(vault, "0" * 64, expected=2)
        require(not other.exists(), "Untrusted restore created a site")
        command(source, "down")
        start = time.monotonic()
        require(recover(vault)["running"] is False, "Restore started unreviewed traffic")
        clone = Site(other / "panicless.json")
        recover(vault, expected=2)
        require(
            real.project != clone.project and latest(clone) == before, "Wrong history or project"
        )
        require(not (clone.data / "pulse.json").exists(), "Restored a stale positive status")
        require(
            "stopped"
            in command(other, "watch", "--once", "--repair", expected=2)["active"]["service"],
            "Restore was not stopped",
        )
        try:
            restored = services(command(other, "up", "--offline"))
            elapsed = round(time.monotonic() - start, 2)
            require({k: r["groups"] for k, r in restored.items()} == groups, "Lost trained data")
            require(
                restored["onion"]["mode"] == "learn" and restored["web"]["mode"] == "protect",
                "Lost an activation policy",
            )
            repeated = command(other, *reference(1, "C1"), expected=2)
            require(
                repeated["revision"] == 1 and repeated["roles_passed"] == 2, "Replayed evidence"
            )
            done = command(other, "watch", "--once", expected=2)
            require(done["processed"] == 1 and done["deployment"] == "release-2", "Lost pending CI")
            require(latest(real) == before, "The other installation changed")
            with database(storage(clone)) as db:
                require(
                    db.execute("SELECT COUNT(*) FROM releases").fetchone()[0] == 2,
                    "Duplicated deployment",
                )
            return dict(
                ok=True,
                active_groups=groups,
                web="protect",
                onion="learn",
                profiles=2,
                corrupt_rejected=True,
                checksum_rejected=True,
                stopped_until_up=True,
                replay_safe=True,
                queue_recovered=True,
                original_preserved=True,
                snapshot_seconds=saved,
                offline_restore_seconds=elapsed,
            )
        finally:
            command(other, "down", "--purge")
    finally:
        command(source, "down", "--purge")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="panicless-state-") as work:
        print(json.dumps(run(Path(work))))
