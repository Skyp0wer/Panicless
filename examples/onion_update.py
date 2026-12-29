"""Run a real private onion purchase stream during two gateway/observer changes.

Only an ephemeral MyShop and a nine-node hs-v3-min network. No input parameters,
public circuits, user addresses, Docker socket mounts, public logs or saved keys.
"""

import json
import re
import select
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

if __package__:
    from . import continuity_check as trial
    from .myshop.live import isolated
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import continuity_check as trial
    from myshop.live import isolated

from panicless.inputs import unique_json
from panicless.stack import health, watch
from panicless.stack.engine import Engine, activate, receipt
from panicless.stack.settings import Site
from panicless.stream import connections

require = trial.require
RUN = [
    "--pull=never",
    "--read-only",
    "--security-opt=no-new-privileges:true",
    "--cap-drop=ALL",
    "--log-driver=none",
    "--init",
    "-e",
    "MYSHOP_INGRESS=onion",
]


def owns(engine, kind, name, project):
    prop = ".Config.Labels" if kind in ("container", "image") else ".Labels"
    actual = engine.run(
        kind,
        "inspect",
        "--format",
        "{{index " + prop + ' "io.panicless.acceptance"}}',
        name,
        optional=True,
    )
    return actual == project


@contextmanager
def bridge(engine, deployment, lab):
    """The trial volume contains one socket only. Neither helper mounts a production volume."""
    project = lab.project
    require(re.fullmatch(r"panicless-qa-[a-f0-9]{16}", project), "Wrong trial owner")
    owner = isolated.LABEL + "=" + project
    volume = project + "-channel"
    service = project + "-to-shop"
    customer = project + "-test"
    source = (isolated.HERE / "onion/update.py").read_text()
    # Both processes use the installed helper without mounting any host directory.
    source = Path(connections.__file__).read_text() + "\n" + source
    relay = engine.owned(deployment, "relay", "onion")
    require(relay and re.fullmatch(r"[a-f0-9]{64}", relay[0]), "Wrong listener")
    require(owns(engine, "image", lab.tag("transport"), project), "Wrong Tor image")
    require(not engine.run("volume", "inspect", volume, optional=True), "Volume name taken")
    mount = f"type=volume,source={volume},target=/run/panicless"
    args = [*RUN, "--label", owner]
    try:
        require(engine.run("volume", "create", "--label", owner, volume) == volume, "No volume")
        require(owns(engine, "volume", volume, project), "Unconfirmed volume")
        engine.run(
            "run",
            "--detach",
            "--name",
            service,
            *args,
            "--mount",
            mount,
            "--network",
            "container:" + relay[0],
            "--memory=64m",
            "--pids-limit=24",
            "--cpus=0.5",
            "sha256:" + deployment.images["relay"],
            "python",
            "-I",
            "-B",
            "-c",
            source,
            "service",
        )
        require(owns(engine, "container", service, project), "Wrong service owner")
        engine.run(
            "exec",
            service,
            "python",
            "-I",
            "-B",
            "-c",
            "from pathlib import Path; import time\n"
            "for _ in range(50):\n"
            " if Path('/run/panicless/trial.sock').is_socket(): raise SystemExit(0)\n"
            " time.sleep(.05)\n"
            "raise SystemExit(1)",
        )
        command = [
            "docker",
            "run",
            "--interactive",
            "--name",
            customer,
            *args,
            "--mount",
            mount + ",readonly,volume-nocopy",
            "--network",
            "none",
            "--tmpfs",
            "/tmp:rw,size=192m,mode=1777,noexec,nosuid,nodev",
            "--memory=1g",
            "--pids-limit=384",
            "--cpu-period=10000",
            "--cpu-quota=20000",
            lab.tag("transport"),
            "python",
            "-B",
            "-u",
            "-c",
            source,
            "purchases",
        ]
        client = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            cwd=engine.site.data,
            env=engine.env,
        )
        try:
            yield client
        finally:
            client.stdin.close()
            try:
                client.wait(timeout=5)
            except subprocess.TimeoutExpired:
                client.terminate()
                client.wait(timeout=10)
            client.stdout.close()
    finally:
        for name in (customer, service):
            if owns(engine, "container", name, project):
                engine.run("container", "rm", "--force", name)
        if owns(engine, "volume", volume, project):
            engine.run("volume", "rm", volume)


def distribution(value, limit):
    fields = ("p50_ms", "p95_ms", "p99_ms", "maximum_ms")
    if (
        not isinstance(value, dict)
        or set(value) != {"samples", *fields}
        or type(value["samples"]) is not int
        or not 1 <= value["samples"] <= limit
        or not all(type(value[f]) in (int, float) for f in fields)
    ):
        return False
    return 0 < value["p50_ms"] <= value["p95_ms"] <= value["p99_ms"] <= value["maximum_ms"]


def measured(value, limit):
    parts = ("connect", "http", "inside")
    if not isinstance(value, dict):
        return False
    total = {k: v for k, v in value.items() if k not in (*parts, "slowest")}
    if not distribution(total, limit) or not all(
        distribution(value.get(k), limit) and value[k]["samples"] == total["samples"] for k in parts
    ):
        return False
    slow = value.get("slowest")
    fields = ("p50_ms", "p95_ms", "p99_ms", "maximum_ms")
    return (
        isinstance(slow, dict)
        and set(slow) == {k + "_ms" for k in parts}
        and all(
            type(slow[k + "_ms"]) in (int, float) and 0 < slow[k + "_ms"] <= value[k]["maximum_ms"]
            for k in parts
        )
        and all(
            value["inside"][f] <= value["http"][f] <= total[f] and value["connect"][f] <= total[f]
            for f in fields
        )
        and slow["inside_ms"] <= slow["http_ms"]
        and abs(slow["connect_ms"] + slow["http_ms"] - total["maximum_ms"]) <= 0.011
    )


def confirmed_gateways(data):
    rows = data["gateways"]
    return (
        isinstance(rows, list)
        and 1 <= len(rows) <= 3
        and trial.matches(rows, data["purchases"], len(rows))
    )


def sample(client, request=None):
    if request:
        client.stdin.write(request + b"\n")
        client.stdin.flush()
    ready = select.select([client.stdout], [], [], 45 if request else 715)[0]
    require(ready, "No purchase progress")
    raw = client.stdout.readline(2048)
    require(raw.endswith(b"\n"), "Closed network stopped before reporting purchases")
    data = unique_json(raw)
    finished = request == b"finish"
    require(
        isinstance(data, dict)
        and set(data)
        == {"requests", "purchases", "p99_ms", "maximum_ms", "checkout", "window", "gateways"}
        | ({"ledger_ok"} if finished else set())
        and type(data["purchases"]) is int
        and 0 < data["purchases"] <= 5000
        and confirmed_gateways(data)
        and type(data["requests"]) is int
        and data["requests"] == 2 + 3 * data["purchases"] + int(finished)
        and type(data["p99_ms"]) in (int, float)
        and type(data["maximum_ms"]) in (int, float)
        and measured(data["checkout"], data["purchases"])
        and measured(data["window"], data["purchases"])
        and data["checkout"]["samples"] == data["purchases"]
        and data["window"]["maximum_ms"] <= data["checkout"]["maximum_ms"] <= data["maximum_ms"]
        and 0 < data["p99_ms"] <= data["maximum_ms"] < 450000
        and (not finished or data["ledger_ok"] is True),
        "Invalid private client evidence",
    )
    return data


def exercise(root, engine, initial, lab):
    with engine.site.lock():
        activate(engine, initial)
        watch.store_switch(engine.site, True)
        entry = health.report(engine, initial)
        original = trial.running(engine, initial)
        require(
            len(set(original.values())) == 2 and all(original.values()) and entry["ok"],
            "Missing shop",
        )
    port = entry["listeners"][0]["ports"]["gateway"]
    stages = []
    with bridge(engine, initial, lab) as client:
        first = sample(client)
        require(first["purchases"] == 1, "Missing first purchase")
        time.sleep(10)
        for args, change in [(("--build",), "updated"), (("--rollback",), "rollback")]:
            before = sample(client, b"sample")
            previous_runs = 1 if change == "updated" else 2
            require(len(before["gateways"]) == previous_runs, "Unexpected gateway before command")
            if change == "updated":
                baseline = before["window"]
                require(baseline["samples"] == before["purchases"] - 1, "Wrong baseline")
            started = time.monotonic()
            result = trial.command(root, "refresh", *args)
            elapsed = time.monotonic() - started
            after = sample(client, b"sample")
            (row,) = result["listeners"]
            require(
                result["change"] == change
                and result["continuous_entry"]
                and len(after["gateways"]) == previous_runs + 1
                and after["gateways"][-1]["purchases"] <= after["purchases"] - before["purchases"]
                and row["events"]
                and row["control"]
                and row["ingress"] == "onion"
                and row["ports"]["gateway"] == port
                and trial.running(engine, receipt(engine.site)) == original
                and after["window"]["samples"] == after["purchases"] - before["purchases"] > 1,
                "Interrupted Tor stream",
            )
            print(
                f"Tor · {change} · purchases={after['purchases'] - before['purchases']} "
                f"boundaries={row['gaps']} discarded={row['discarded']} invalid={row['invalid']}",
                file=sys.stderr,
                flush=True,
            )
            stages.append(
                dict(
                    change=change,
                    boundaries=row["gaps"],
                    discarded=row["discarded"],
                    seconds=round(elapsed, 2),
                    purchases=after["purchases"] - before["purchases"],
                    checkout=after["window"],
                )
            )
        customer = sample(client, b"finish")
        require(len(customer["gateways"]) == 3, "Missing purchase on the restored gateway")
        customer.pop("window")
        require(client.wait(timeout=45) == 0, "Private client did not finish")
    require(receipt(engine.site) == initial, "Incorrect rollback")
    (row,) = trial.command(root, "doctor")["listeners"]
    _, end = health.snapshot(row["ports"]["observer"])
    require(
        end.total == customer["requests"]
        and end.state.gaps == 2
        and not end.state.invalid
        and not end.state.discarded
        and not end.paused_total
        and end.sequenced
        and end.delivery == "live",
        f"Unexpected observation boundary · requests={customer['requests']} events={end.total} "
        f"boundaries={end.state.gaps} discarded={end.state.discarded} "
        f"invalid={end.state.invalid} pauses={end.paused_total} "
        f"sequenced={end.sequenced} delivery={end.delivery}",
    )
    moves, longest, drains = map(int, engine.relay(initial, "onion", "timing").split())
    require(moves == 2, "Unconfirmed handovers")
    return dict(
        ok=True,
        transport="isolated-tor",
        nodes=9,
        baseline=baseline,
        stages=stages,
        **customer,
        events=end.total,
        boundaries=end.state.gaps,
        discarded=end.state.discarded,
        pauses=end.paused_total,
        retries=0,
        shop_kept=True,
        listener_kept=True,
        longest_hold_ms=longest / 1000,
        drain_attempts=drains,
    )


def check(root, lab):
    trial.command(root, "init", "--example", "myshop", "--ingress", "onion", "--yes")
    site = Site(root / "panicless.json")
    engine = Engine(site)
    created = []
    try:
        with site.lock():
            engine.connect()
            initial = trial.marked(engine, engine.prepare(), uuid4().hex, created)
        return exercise(root, engine, initial, lab)
    finally:
        if receipt(site):
            trial.command(root, "down", "--purge")
            engine.confirm_down(receipt(site))
        trial.cleanup(engine, created)


if __name__ == "__main__":
    if sys.argv[1:]:
        raise SystemExit(2)
    with (
        TemporaryDirectory(prefix="panicless-onion-update-") as directory,
        isolated.disposable(tor=True, transport_only=True) as lab,
    ):
        summary = check(Path(directory), lab)
    print(json.dumps(summary, indent=2))
