"""Verify the offline upgrade path using two trusted local builds and a throwaway key."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import command, require

from panicless.distribution import NAMESPACE, order, statement

KEYGEN = "/usr/bin/ssh-keygen"


def generate(key):
    subprocess.run(
        [KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "local-test", "-f", str(key)],
        cwd=key.parent,
        timeout=10,
        check=True,
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )


def signed(root, key, wheel, name):
    folder = root / name
    folder.mkdir(mode=0o700)
    path = folder / wheel.name
    shutil.copyfile(wheel, path)
    command(root, "upgrade", "manifest", "--wheel", str(path))
    subprocess.run(
        [KEYGEN, "-Y", "sign", "-n", NAMESPACE, "-f", str(key), "release.json"],
        cwd=folder,
        check=True,
        timeout=10,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    return str(folder)


def installed(root):
    directory = root / ".panicless-runtime/current/bin"
    output = subprocess.run(
        [
            str(directory / "python"),
            "-I",
            "-B",
            "-c",
            "from importlib.metadata import version;print(version('panicless-release-core'))",
        ],
        capture_output=True,
        check=True,
        timeout=10,
        cwd=root,
    )
    env = {k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}
    run = subprocess.run(
        [str(directory / "panicless"), "catalog"],
        cwd=root,
        env=env,
        capture_output=True,
        check=True,
        timeout=10,
    )
    require(b"export-access" in run.stdout, "Selected CLI cannot read the package")
    return output.stdout.decode().strip()


def check(root, first, second):
    v1 = statement(first).version
    v2 = statement(second).version
    require(order(v1) < order(v2), "Choose increasing, trusted versions")

    def update(*argv, expected=0):
        return command(root, "upgrade", *argv, expected=expected)

    key = root / "ephemeral"
    generate(key)
    other = root / "second"
    generate(other)
    a = signed(root, key, first, "first")
    b = signed(root, key, second, "next")
    foreign = signed(root, other, second, "foreign")
    update("trust", "--public-key", str(key) + ".pub")
    update("trust", "--public-key", str(other) + ".pub", expected=2)
    update("inspect", "--bundle", foreign, expected=2)
    verify = update("inspect", "--bundle", a)
    update("apply", "--bundle", a, "--approve", verify["approval"])
    require(installed(root) == v1, "Initial version mismatch")
    valid = update("inspect", "--bundle", b)
    update("apply", "--bundle", b, "--approve", verify["approval"], expected=2)
    for name in (second.name, "release.json.sig", "release.json"):
        path = Path(b) / name
        data = path.read_bytes()
        path.write_bytes(data[: len(data) // 2])
        update("apply", "--bundle", b, "--approve", valid["approval"], expected=2)
        require(installed(root) == v1, "Failed update replaced active CLI")
        path.write_bytes(data)
    start = time.monotonic()
    value = update("apply", "--bundle", b, "--approve", valid["approval"])
    elapsed = round(time.monotonic() - start, 3)
    require(installed(root) == v2 and value["rollback"], "New CLI not active")
    require(update("status")["version"] == v2, "Unverified active CLI")
    env = root / ".panicless-runtime/current"
    package = next((env / "lib").glob("python*/site-packages/panicless/__main__.py"))
    for path in (package, env / "bin/panicless"):
        raw = path.read_bytes()
        path.write_bytes(raw + b"\n")
        update("status", expected=2)
        path.write_bytes(raw)
        update("status")
    update("inspect", "--bundle", a, expected=2)
    update("apply", "--bundle", b, "--approve", valid["approval"], expected=2)
    start = time.monotonic()
    update("rollback")
    duration = round(time.monotonic() - start, 3)
    require(installed(root) == v1 and update("status")["high"] == v2, "Rollback failed")
    update("rollback", expected=2)
    update("apply", "--bundle", b, "--approve", valid["approval"], expected=2)
    final = update("inspect", "--bundle", b)
    update("apply", "--bundle", b, "--approve", final["approval"])
    require(installed(root) == v2, "Return to signed current release failed")
    return dict(
        ok=True,
        versions=[v1, v2, v1, v2],
        offline=True,
        signer="ephemeral-test-only",
        trusted_key_pinned=True,
        damaged_components_rejected=3,
        installed_changes_detected=2,
        stale_rejected=True,
        rollback_seconds=duration,
        apply_seconds=elapsed,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", type=Path, required=True)
    parser.add_argument("--second", type=Path, required=True)
    params = parser.parse_args()
    with TemporaryDirectory(prefix="panicless-upgrade-") as work:
        print(
            json.dumps(
                check(
                    Path(work),
                    params.first.resolve(strict=True),
                    params.second.resolve(strict=True),
                )
            )
        )
