"""Opt-in local export. No uploader, installation identifier or event-level data."""

import json
from hashlib import sha256
from pathlib import Path

from .decisions import reviews
from .workspace import Grant, database, lookup, recent


def preview(state: Path, actor: Grant) -> tuple[dict, str]:
    actor.require("owner")
    with database(state) as db:
        scope = lookup(db, actor)
        releases = recent(db, scope, limit=100)
        if (
            not releases
            or not db.execute(
                "SELECT 1 FROM events WHERE scope=? AND ingress='web' LIMIT 1", (scope,)
            ).fetchone()
        ):
            raise ValueError("No web diagnostic available")
        episodes = {e["id"] for e in releases[0]["episodes"] if e["ingress"] == "web"}
        labels = {}
        for note in reviews(db, scope, limit=-1):
            if note["episode"] in episodes:
                labels.setdefault(note["episode"], note["body"]["decision"])
        checks = [r for entry in releases for r in entry["checks"] if r["ingress"] == "web"]
        # Never pass through owner-authored IDs, versions, timestamps or labels.
        builtin = releases[0]["package"] == "example/export-access@0.1.0"
        data = {
            "format": "panicless.diagnostics.v1",
            "package": "export-access@0.1.0" if builtin else "custom",
            "release_count": len(releases),
            "checks": len(checks),
            "incomplete": sum(c["status"] not in ("passed", "violation") for c in checks),
            "episodes": len(episodes),
            "reviewed": len(labels),
            "false_positives": sum(v == "false-positive" for v in labels.values()),
        }
    receipt = sha256(json.dumps([actor.project, actor.environment, data], sort_keys=True).encode())
    return data, receipt.hexdigest()
