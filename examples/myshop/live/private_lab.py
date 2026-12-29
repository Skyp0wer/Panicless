"""One disposable, networkless Tor + WAF lab. Only sanitized measurements leave it."""

import json
import subprocess
from pathlib import Path
from uuid import uuid4

from panicless.inputs import unique_json

from . import isolated
from .gateway import HERE, match_controls
from .runner import Result, parse_result, write_json
from .traffic.onion import Incomplete, evidence


def run_private_lab(*, streaming: Path | None = None) -> tuple[Result, list[dict] | None]:
    project = "panicless-onion-" + uuid4().hex[:12]
    name = project + "-test"

    files = ["-f", str(HERE / "onion/compose.yaml")]
    services = ["waf"]
    if streaming is not None:
        files += ["-f", str(HERE / "onion/traffic.yaml")]
        services.append("observer")

    def run(*args, timeout=60):
        return subprocess.run(
            [*isolated.command(project, files), *args],
            cwd=HERE,
            env=isolated.environment(),
            stdout=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )

    try:
        if run("up", "-d", "--no-build", *services).returncode:
            raise ValueError("Isolated WAF unavailable")
        try:
            proc = run("run", "--rm", "--no-deps", "-T", "--name", name, "transport", timeout=600)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            # The disposable workload is the only container with private service data.
            subprocess.run(
                ["docker", "stop", "-t", "5", name], timeout=30, stdout=subprocess.DEVNULL
            )
            raise
        if proc.returncode not in (0, 1):
            raise ValueError("Transport test did not complete")
        data = unique_json(proc.stdout)
        keys = {"application", "measurements"}
        if streaming is not None:
            keys.add("traffic")
        if not isinstance(data, dict) or set(data) != keys:
            raise ValueError("Unexpected transport result")
        if streaming is not None:
            try:
                evidence(streaming, data["traffic"])
            except ValueError:
                failure = Incomplete.model_validate(data["traffic"])
                write_json(streaming / "incomplete.json", failure.model_dump())
                print(f"Onion · {failure.stage} · {failure.cause} · групп {failure.groups}")
                if failure.timing:
                    print(failure.timing.summary())
        app = parse_result("C", "onion", proc.returncode, json.dumps(data["application"]))
        try:
            log = run("exec", "-T", "waf", "tail", "-n", "32", "/tmp/shop-controls.jsonl")
            controls = (
                match_controls(json.dumps(data["measurements"]), log.stdout)
                if not log.returncode
                else None
            )
        except (ValueError, OSError, subprocess.TimeoutExpired):
            controls = None
        return app, controls
    finally:
        if run("down", "--timeout", "5", "--volumes").returncode:
            raise OSError("Temporary lab cleanup failed")
