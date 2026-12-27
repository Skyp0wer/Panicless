"""Offline, data-only policy installation with owner confirmation and rollback."""

import json
import re
import sqlite3
import subprocess
from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from .controls import Controls, evaluate
from .inputs import read_input, unique_json
from .workspace import Grant, lookup, recent

SCHEMA = """
CREATE TABLE IF NOT EXISTS policy_revisions (
    scope INTEGER NOT NULL REFERENCES scopes(id), version TEXT, digest TEXT, body TEXT NOT NULL,
    PRIMARY KEY (scope, version), UNIQUE(scope, digest)
);
CREATE TABLE IF NOT EXISTS installations (
    id INTEGER PRIMARY KEY, scope INTEGER NOT NULL REFERENCES scopes(id),
    active TEXT NOT NULL, previous TEXT, action TEXT NOT NULL, signer TEXT,
    at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS proposals (
    scope INTEGER PRIMARY KEY REFERENCES scopes(id),
    candidate TEXT NOT NULL, summary TEXT NOT NULL
);
"""
NAMESPACE = "panicless-policy"


def public_key(public: bytes) -> bytes:
    if b"\n" in public.strip() or b"\r" in public.strip():
        raise ValueError("Only one key is accepted")
    fields = public.strip().split(maxsplit=2)
    if (
        len(fields) < 2
        or fields[0] != b"ssh-ed25519"
        or not re.fullmatch(rb"[A-Za-z0-9+/]{64,100}={0,2}", fields[1])
    ):
        raise ValueError("A trusted Ed25519 public key is required")
    return b" ".join(fields[:2])


def verify(payload: bytes, signature: bytes, public: bytes, *, namespace=NAMESPACE) -> str:
    """Use only the selected host verifier, signer and protocol. Never contact an agent."""
    key = public_key(public)
    with TemporaryDirectory() as tmp:
        allowed, sig = Path(tmp, "allowed"), Path(tmp, "package.sig")
        allowed.write_bytes(b"publisher " + key + b"\n")
        sig.write_bytes(signature)
        try:
            status = subprocess.run(
                [
                    "/usr/bin/ssh-keygen",
                    "-Y",
                    "verify",
                    "-I",
                    "publisher",
                    "-n",
                    namespace,
                    "-f",
                    str(allowed),
                    "-s",
                    str(sig),
                ],
                input=payload,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            ).returncode
        except subprocess.TimeoutExpired as exc:
            raise ValueError("Cannot verify package") from exc
    if status != 0:
        raise ValueError("Signature is not trusted")
    return sha256(key).hexdigest()


def remember(db: sqlite3.Connection, scope: int, controls: Controls):
    db.execute(
        "INSERT OR IGNORE INTO policy_revisions(scope,version,digest,body) VALUES (?,?,?,?)",
        (scope, controls.version, controls.digest, controls.model_dump_json()),
    )
    if load(db, scope, controls.digest) != controls:
        raise ValueError("Policy version already in use")


def load(db, scope, digest) -> Controls:
    entry = db.execute(
        "SELECT body FROM policy_revisions WHERE scope=? AND digest=?", (scope, digest)
    ).fetchone()
    if not entry:
        raise ValueError("Missing or conflicting policy revision")
    controls = Controls.model_validate_json(entry["body"])
    if controls.digest != digest:
        raise ValueError("Policy revision is damaged")
    return controls


def installation(db, scope):
    return db.execute(
        "SELECT * FROM installations WHERE scope=? ORDER BY id DESC LIMIT 1", (scope,)
    ).fetchone()


def for_import(db, scope: int, bundled: Controls, previous: dict) -> Controls:
    """Pin initial policy. A saved deployment always keeps its own original rules."""
    record = installation(db, scope)
    if not record:
        remember(db, scope, bundled)
        db.execute(
            "INSERT INTO installations(scope,active,action) VALUES (?,?,'initial')",
            (scope, bundled.digest),
        )
        return bundled
    initial = db.execute(
        "SELECT active FROM installations WHERE scope=? ORDER BY id LIMIT 1", (scope,)
    ).fetchone()
    if initial["active"] != bundled.digest:
        raise ValueError("Use a signed proposal instead of replacing the pinned policy")
    return load(db, scope, previous.get("digest", record["active"]))


def _preview(db, scope, candidate, signer, action):
    record = installation(db, scope)
    if not record:
        raise ValueError("A local policy and release are required")
    active = load(db, scope, record["active"])
    if candidate.id != active.id or set(candidate.profiles) != set(active.profiles):
        raise ValueError("Incompatible policy")
    if action == "activate":
        version = tuple(map(int, candidate.version.split(".")))
        prior = db.execute("SELECT version FROM policy_revisions WHERE scope=?", (scope,))
        if any(version <= tuple(map(int, r["version"].split("."))) for r in prior):
            raise ValueError("Only a new version can be staged")
    elif action != "rollback" or candidate.digest != record["previous"]:
        raise ValueError("Rollback must target the previous working revision")
    history = recent(db, scope, limit=100)
    if not history:
        raise ValueError("No evidence for a comparison")
    different = Counter()
    before = Counter()
    after = Counter()

    def replay(policy, report):
        data = report["controls"]["samples"]
        return {
            (r["id"], r["ingress"]): r["status"] for r in evaluate(policy, report, data)["results"]
        }

    for report in history:
        old, new = replay(active, report), replay(candidate, report)
        before.update(old.values())
        after.update(new.values())
        for key in old.keys() | new.keys():
            if old.get(key) != new.get(key):
                different[key] += 1
    old = {r.id: r.model_dump() for r in active.rules}
    new = {r.id: r.model_dump() for r in candidate.rules}
    summary = {
        "action": action,
        "from": active.version,
        "to": candidate.version,
        "digest": candidate.digest,
        "signer": signer,
        "deployments": len(history),
        "before": dict(before),
        "after": dict(after),
        "differences": [
            {"id": k, "ingress": p, "count": n} for (k, p), n in sorted(different.items())
        ],
        "rules": [
            {"id": k, "before": old.get(k), "after": new.get(k)}
            for k in sorted(old.keys() | new.keys())
            if old.get(k) != new.get(k)
        ],
    }
    # Bind approval to the actual observations and current generation, not just a version.
    proof = json.dumps([scope, record["id"], record["active"], summary, history], sort_keys=True)
    return summary | {"approval": sha256(proof.encode()).hexdigest()}


def propose(db, actor: Grant, *, package: Path, signature: Path, public_key: Path) -> dict:
    actor.require("owner")
    scope = lookup(db, actor)
    payload = read_input(package)
    signer = verify(payload, read_input(signature, 16384), read_input(public_key, 4096))
    candidate = Controls.model_validate(unique_json(payload))
    return _stage(db, scope, candidate, signer, "activate")


def revert(db, actor: Grant) -> dict:
    actor.require("owner")
    scope = lookup(db, actor)
    record = installation(db, scope)
    if not record or not record["previous"]:
        raise ValueError("No previous policy")
    candidate = load(db, scope, record["previous"])
    signer = db.execute(
        "SELECT signer FROM installations WHERE scope=? AND active=? ORDER BY id LIMIT 1",
        (scope, candidate.digest),
    ).fetchone()
    return _stage(db, scope, candidate, signer["signer"], "rollback")


def _stage(db, scope, candidate, signer, action) -> dict:
    summary = _preview(db, scope, candidate, signer, action)
    db.execute(
        """INSERT INTO proposals VALUES (?,?,?) ON CONFLICT(scope)
           DO UPDATE SET candidate=excluded.candidate,summary=excluded.summary""",
        (scope, candidate.model_dump_json(), json.dumps(summary)),
    )
    return summary


def decide(db, actor: Grant, receipt: str, *, accept: bool) -> dict:
    actor.require("owner")
    scope = lookup(db, actor)
    entry = db.execute("SELECT * FROM proposals WHERE scope=?", (scope,)).fetchone()
    if not entry:
        raise ValueError("No pending proposal")
    summary = json.loads(entry["summary"])
    if receipt != summary["approval"]:
        raise ValueError("Different proposal")
    if accept:
        candidate = Controls.model_validate_json(entry["candidate"])
        if summary != _preview(db, scope, candidate, summary["signer"], summary["action"]):
            raise ValueError("Evidence changed. Repeat the comparison.")
        remember(db, scope, candidate)
        current = installation(db, scope)
        db.execute(
            """INSERT INTO installations(scope, active, previous, action, signer)
               VALUES (?,?,?,?,?)""",
            (scope, candidate.digest, current["active"], summary["action"], summary["signer"]),
        )
    db.execute("DELETE FROM proposals WHERE scope=?", (scope,))
    return {"decision": "approved" if accept else "rejected", "proposal": receipt}
