"""Run the three local M10 trials on an installed wheel. No release or network target."""

import argparse
import math
import os
import re
import subprocess
import sys
from pathlib import Path

if __package__:
    from . import packages_check
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import packages_check

from panicless.distribution import statement
from panicless.inputs import RECORD_LIMIT, present, unique_json
from panicless.stack.settings import SetupError, encode, fingerprint, save_file

TRIALS = {
    "upgrade": ("apply_seconds", "rollback_seconds"),
    "refresh": ("update_seconds", "rollback_seconds", "recovery_seconds"),
    "state": ("snapshot_seconds", "offline_restore_seconds", "resumed_offline_seconds"),
}


def outcomes(previous, version):
    """Fixed observations expected from our three deliberately small fixtures."""
    return {
        "upgrade": dict(
            ok=True,
            versions=[previous, version, previous, version],
            offline=True,
            signer="ephemeral-test-only",
            trusted_key_pinned=True,
            damaged_components_rejected=3,
            installed_changes_detected=2,
            stale_rejected=True,
        ),
        "refresh": dict(
            ok=True,
            baseline=previous,
            incomplete_stop_rejected=True,
            stopped_recovery=True,
            explicit_restart=True,
            different_observer=True,
            different_gateway=True,
            application_kept_until_stop=True,
            legacy_guard_verified=True,
            fresh_session_verified=True,
            implicit_rebind_rejected=True,
            cold_rollback="unchanged" if previous == "0.1.1rc3" else "incompatible",
            cycle=["updated", "unchanged", "rollback", "interrupted", "recovered", "updated"],
            groups=8,
            learned_profile_unchanged=True,
            restart_boundary_counted_once=True,
            open_alert_preserved=True,
            watch_flags=["drift"],
            preserved_mode="learn",
            normal_purchases=2,
            preserved_session=True,
            repair_suspended=True,
        ),
        "state": dict(
            ok=True,
            active_groups={"web": 6, "onion": 2},
            web="protect",
            onion="learn",
            profiles=2,
            corrupt_rejected=True,
            checksum_rejected=True,
            stopped_until_up=True,
            mode_while_stopped_rejected=True,
            interrupted_after_first_profile=True,
            doctor_confirmed=True,
            replay_safe=True,
            queue_recovered=True,
            original_preserved=True,
        ),
    }


def validate(data, package, previous):
    if previous.version not in packages_check.BASELINES:
        raise ValueError("Unexpected baseline")
    installed = data["package"]["installation_sha256"]
    if not re.fullmatch(r"[a-f0-9]{64}", installed):
        raise ValueError("Missing installation digest")
    expected = outcomes(previous.version, package["version"])
    for trial, fields in TRIALS.items():
        for key in fields:
            value = data[trial][key]
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError("Invalid trial time")
            expected[trial][key] = value
    expected.update(
        format="panicless.maintenance.v1",
        previous_sha256=previous.sha256,
        package={"installation_sha256": installed, **package, "installed": True},
    )
    # Compare canonical JSON including types. A numeric 1 is not a successful check.
    if fingerprint(data) != fingerprint(expected):
        raise ValueError("Mismatched installed trials")
    return dict(
        previous=previous.version,
        previous_sha256=previous.sha256,
        wheel_sha256=package["wheel_sha256"],
        archive_sha256=package["archive_sha256"],
        installation_sha256=installed,
        restored_groups=data["state"]["active_groups"],
        update_seconds=data["refresh"]["update_seconds"],
        rollback_seconds=data["refresh"]["rollback_seconds"],
        restore_seconds=data["state"]["offline_restore_seconds"],
        trained_before_update=True,
        open_alert_preserved=data["refresh"]["open_alert_preserved"],
        resumed_after_interruption=True,
        queue_recovered=True,
    )


def trial(name, *args):
    print("M10 · " + name, file=sys.stderr, flush=True)
    env = os.environ.copy()
    env["PATH"] = str(Path(sys.prefix) / "bin") + os.pathsep + env.get("PATH", os.defpath)
    script = Path(__file__).resolve().with_name(name + "_check.py")
    # Each child owns its temporary resources and enforces timeouts on individual operations.
    result = subprocess.run(
        [sys.executable, "-I", "-B", script, *args],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )
    if len(result.stdout) > RECORD_LIMIT:
        raise ValueError("Excessive evidence")
    return unique_json(result.stdout)


def run(archive, wheel, previous):
    package = packages_check.verify(archive, wheel, installed=True)
    old = statement(previous)
    if old.version not in packages_check.BASELINES:
        raise ValueError("Unsupported baseline")
    data = dict(
        format="panicless.maintenance.v1",
        package=package,
        previous_sha256=old.sha256,
        upgrade=trial("upgrade", "--first", previous, "--second", wheel),
        refresh=trial("refresh", "--previous", previous),
        state=trial("state"),
    )
    # Check source, wheel, installed files and predecessor again after Docker has stopped.
    validate(data, packages_check.verify(archive, wheel, installed=True), statement(previous))
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "wheel", "previous", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if present(args.out) or not args.out.parent.is_dir():
            raise ValueError("Choose a new file in an existing directory")
        data = run(args.archive, args.wheel, args.previous)
        save_file(args.out, encode(data), create=True)
        print(encode(data).decode().strip())
        return 0
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        OverflowError,
        SetupError,
        subprocess.SubprocessError,
    ):
        print(
            "Проверьте сборки, установленное окружение, путь и последний этап M10.", file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
