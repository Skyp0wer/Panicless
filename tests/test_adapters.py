"""Equivalent events across languages; owner mappings cannot redefine identity."""

import asyncio
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import get_args

import pytest

from panicless import sdk
from panicless.stack.adapters import nginx, write_sdk
from panicless.stack.bundle import gateway
from panicless.stack.routes import Bindings, Kind, Route
from panicless.stack.settings import Installation, Origin, SetupError, fingerprint
from panicless.stream.signals import ACTIONS, Event

FIXTURES = Path(__file__).resolve().parents[1] / "examples/integrations"


def config(bindings=None):
    return Installation(
        instance="1" * 32,
        project="test",
        application=Origin(upstream="http://tasks:8000", network="dedicated"),
        listeners={"web": {}},
        bindings=bindings or Bindings(),
    )


@pytest.mark.parametrize("name", ["booking", "tasks"])
def test_mapping(name):
    owner = Bindings.read(FIXTURES / name / "routes.json")
    c = config(owner)
    assert c.scope("web") != config().scope("web")
    generated = gateway(c)
    edge = generated["logging.conf.template"].decode()
    for r in c.bindings.routes:
        assert r.key in edge
        assert r.slot in ACTIONS
    for name in sdk.HEADERS:
        assert f'proxy_set_header {name} "";'.encode() in generated["cors.conf.template"]
        assert f"proxy_hide_header {name};" in edge
    assert not any(
        word in edge for word in ("operator", "reader", "tasks_session", "booking_session")
    )
    assert set(sdk.SLOTS) == set(get_args(Kind.__value__))
    assert set(sdk.SLOTS.values()) == set(ACTIONS)


def test_version4_unbound_profile_unchanged():
    c = config()
    assert c.scope("web") == "edge.web." + fingerprint(
        [c.instance, c.project, c.environment, c.application.model_dump(), "web"]
    )


@pytest.mark.parametrize(
    "change",
    [
        dict(operation="customer@example.org"),
        dict(path="/api?x=private"),
        dict(path="/metrics/nginx"),
        dict(operation="a.\n"),
        dict(path="/__panicless_check__"),
        dict(path="/orders;/"),
        dict(action="pulse"),
        dict(method="TRACE"),
        dict(roles={"user@domain": "allow"}),
        dict(roles={"user": "unknown"}),
        dict(roles={"user": "allow"}, secret="x"),
    ],
)
def test_closed_binding(change):
    fields = dict(operation="task.list", path="/tasks", method="GET", action="list") | change
    with pytest.raises(ValueError):
        Route.model_validate(fields)


def test_health_and_duplicate_claims_rejected():
    route = Route(operation="tasks.list", method="GET", path="/tasks", action="list")
    with pytest.raises(ValueError):
        config(Bindings(routes=[route.model_copy(update={"path": "/health"})]))
    for changed in ({"operation": "tasks.new"}, {"path": "/projects"}):
        with pytest.raises(ValueError):
            Bindings(routes=[route, route.model_copy(update=changed)])


@pytest.mark.parametrize(
    "action,status,elapsed",
    [
        ("other", True, 5),
        ("other", 600, 1),
        ("unknown", 200, 1),
        ("list", 200, True),
        ("read", 200, 86400001),
        ("login", -1, -1),
    ],
)
def test_row_is_bounded(action, status, elapsed):
    with pytest.raises(ValueError):
        sdk.row(action, status, elapsed)


def test_asgi_records_only_mapped_fields_and_survives_sink_failure():
    rows = []
    headers = []
    sent = []

    async def app(scope, receive, send):
        headers.extend(scope["headers"])
        scope["route"] = SimpleNamespace(path="/items/{id}")
        await send({"type": "http.response.start", "status": 201})
        await send({"type": "http.response.body", "body": b"private-value"})

    def sink(row):
        rows.append(row)
        raise OSError("collector offline")

    async def send(message):
        sent.append(message)

    traffic = sdk.Traffic(app, routes={("POST", "/items/{id}"): "write"}, sink=sink)
    scope = dict(
        type="http",
        method="POST",
        path="/items/private-value",
        headers=[(k.lower().encode(), b"private-value") for k in sdk.HEADERS],
    )
    asyncio.run(traffic(scope, None, send))
    assert not headers and len(rows) == 1 and b"private" not in rows[0]
    event = Event.model_validate_json(rows[0])
    assert (event.action, event.status) == ("checkout", 201)
    assert sent[-1]["body"] == b"private-value"


@pytest.mark.parametrize(
    "args",
    [
        ("task.export", "reader", "allow", 403),
        ("task.export", "reader", "deny", 200),
        ("task.export", "reader", "deny", 429),
        ("task.export", "user@host", "allow", 201),
        ("invalid\n", "operator", "allow", 201),
    ],
)
def test_claim_must_match_status(args):
    with pytest.raises(ValueError):
        sdk.decision_headers(*args)


def test_unique_decision_ids():
    ids = {
        sdk.decision_headers("tasks.export", "owner", "allow", 200)["X-Panicless-Ref"]
        for _ in range(20)
    }
    assert len(ids) == 20 and all(re.fullmatch("[a-f0-9]{32}", x) for x in ids)


def test_node_equivalence_and_no_overwrite(tmp_path):
    if not (node := shutil.which("node")):
        pytest.skip("Node.js is needed for SDK checks")
    path = tmp_path / "adapter.mjs"
    write_sdk("node", path)
    with pytest.raises(FileExistsError):
        write_sdk("python", path)
    test = """
import {row,decisionHeaders,observe} from './adapter.mjs';
import {EventEmitter} from 'node:events';
import assert from 'node:assert/strict';
for (const name of NAMES) process.stdout.write(row(name,403,17));
assert.throws(()=>row('pulse',200,1));
assert.throws(()=>row('list',true,1));
assert.throws(()=>decisionHeaders('task.export','owner','deny',200));
assert.throws(()=>decisionHeaders('task.export','user@host','allow',200));
const res = new EventEmitter();
res.statusCode = 200;
let count = 0;
observe(res,'read',s=>{count++;throw Error("offline")});
res.emit("finish");res.emit("finish");
assert.equal(count,1);
""".replace("NAMES", json.dumps(list(sdk.SLOTS)))
    out = subprocess.check_output(
        [node, "--input-type=module", "-e", test], cwd=tmp_path, timeout=10
    )
    assert out == b"".join(sdk.row(action, 403, 17) for action in sdk.SLOTS)


def test_existing_nginx_can_only_point_to_this_entrance():
    c = config()
    engine = SimpleNamespace(
        site=SimpleNamespace(config=c), ports=lambda *_: {"gateway": 30001, "observer": 40123}
    )
    running = SimpleNamespace(config=c, routed=True)
    snippet = nginx(engine, running, "web")["nginx"]
    assert ":30001;" in snippet and "40123" not in snippet and "8000;" not in snippet
    assert "proxy_next_upstream off" in snippet
    assert ":8080;" in nginx(engine, running, "web", shared=True)["nginx"]
    with pytest.raises(SetupError):
        nginx(engine, running, "onion")


LABELS = {
    "project": "myshop",
    "environment": "qa",
    "deployment": "c.5",
    "build": "b-1",
    "ingress": "onion",
}
VALID = '{"action":"catalog","status":200,"upstream":true,"elapsed_ms":7}'
AMBIGUOUS = [
    VALID.replace("{", '{"status":503,'),
    VALID.replace("{", '{"stat\\u0075s":504,'),
    VALID.replace("7}", '7,"action":"login"}'),
    VALID.replace("7}", "7e0}"),
    VALID.replace("200", "200.0"),
    VALID.replace("7}", "7.0000000000000001}"),
    VALID.replace("catalog", "pulse"),
    VALID.replace("true", "1"),
    VALID.replace("true", "false"),
    VALID.replace("200", "null"),
    VALID.replace("200", "NaN"),
    VALID.ljust(513),
    VALID + "\n" + VALID,
    VALID.replace("{", "{\n"),
    VALID + "\n\n",
    "null",
    "[]",
]
ACCEPTED = [
    VALID,
    VALID.ljust(512) + "\n",
    '{"upstream":true, "elapsed_ms":7, "status":200, "action":"catalog"}',
    VALID.replace("status", "stat\\u0075s"),
]


@pytest.mark.parametrize("event", AMBIGUOUS)
def test_sdk_envelope_uses_bounded_unambiguous_json(event):
    with pytest.raises(ValueError):
        sdk.envelope(**LABELS, event=event.encode())


def test_accepted_envelopes_match_both_standalone_adapters(tmp_path):
    if not (node := shutil.which("node")):
        pytest.skip("Node.js is needed for SDK checks")
    write_sdk("node", tmp_path / "adapter.mjs")
    write_sdk("python", tmp_path / "adapter.py")
    raw = [*ACCEPTED, *AMBIGUOUS]
    test = """
import {envelope} from './adapter.mjs';
import {readFileSync} from 'node:fs';
const [labels, rows] = JSON.parse(readFileSync(0,'utf-8'));
console.log(JSON.stringify(rows.map(line=>{
    try {return JSON.parse(envelope(labels,line))} catch {return null}
})));
"""
    py = """
import json,sys
from adapter import envelope
labels,rows=json.load(sys.stdin)
def check(line):
    try:
        return json.loads(envelope(**labels,event=line.encode()))
    except ValueError:
        return None
print(json.dumps([check(line) for line in rows]))
"""
    expected = [dict(**LABELS, event=json.loads(VALID))] * len(ACCEPTED) + [None] * len(AMBIGUOUS)
    for cmd in ([node, "--input-type=module", "-e", test], [sys.executable, "-S", "-c", py]):
        result = subprocess.check_output(
            cmd, cwd=tmp_path, timeout=10, input=json.dumps([LABELS, raw]).encode()
        )
        assert json.loads(result) == expected
