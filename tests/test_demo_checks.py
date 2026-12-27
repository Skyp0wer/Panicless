"""The fixed post-deploy check must prove the role, decision and cleanup independently."""

import json
from argparse import Namespace
from http.client import HTTPMessage
from types import SimpleNamespace

import pytest

from panicless.stack import demo_checks as demo
from panicless.stack import health, jobs
from panicless.stack.settings import Installation, Origin


@pytest.fixture
def example():
    conf = Installation(
        instance="a" * 32,
        project="test",
        environment="lab",
        application=Origin(upstream="http://app:8000", example="myshop"),
        listeners={"web": {}, "onion": {}},
    )
    job = jobs.prepare(
        conf,
        Namespace(release=None, project_file=None, sequence=2, deployment="second", build="C2"),
    )
    deployment = SimpleNamespace(config=conf, images={"app": "b" * 64}, cycle=job.cycle)
    entry = {"ok": True, "ports": {"gateway": 30312}}
    report = {"listeners": [dict(entry, ingress="onion"), dict(entry, ingress="web")]}
    return deployment, job, report


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "legacy",
        "noncanonical",
        "bad_length",
        "stale",
        "foreign",
        "bad_id",
        "login",
        "cookie",
        "duplicate_role",
        "wrong_status",
        "wrong_decision",
        "different_audit",
        "other_ingress",
        "other_build",
        "invalid_reference",
        "csv",
        "cleanup",
        "duplicate_proof",
        "no_app",
        "failure_seen",
    ],
)
def test_installed_demo_never_mixes_role_or_entrance(example, monkeypatch, case):
    deployment, job, report = example
    session = "myshop_session=" + {
        "legacy": "x" * 43,
        "bad_length": "a" * 63,
        "noncanonical": "A" * 64,
    }.get(case, "abcd0123" * 8)
    calls = []
    logged_in = []
    references = {"viewer": "1" * 32, "manager": "2" * 32}

    def inspect(*args):
        if args[0] == "inspect":
            return f"sha256:{deployment.images['app']} qa app-" + (
                "onion" if case == "foreign" else "web"
            )
        assert args[0] == "exec" and args[-1] == references[logged_in[-1]]
        return json.dumps(
            [
                "B" if case == "other_build" else "C",
                "onion" if case == "other_ingress" else "web",
                "other" if case == "different_audit" else logged_in[-1],
                decisions[logged_in[-1]],
            ]
        )

    engine = SimpleNamespace(
        site=SimpleNamespace(project="qa"),
        ports=lambda *_: {"gateway": 30311 if case == "stale" else 30312},
        invoke=lambda *_: "bad" if case == "bad_id" else "d" * 64,
        run=inspect,
    )
    decisions = {"viewer": "allow" if case == "failure_seen" else "deny", "manager": "allow"}

    def request(port, path, *, role=None, cookie=""):
        assert port == 30312
        h = HTTPMessage()
        calls.append(path)
        if path == "/api/login":
            assert not logged_in
            logged_in.append(role)
            h["Set-Cookie"] = ("wrong" if case == "cookie" else session) + "; HttpOnly"
            body = json.dumps({"role": role}).encode()
            if case == "duplicate_role":
                body = body.replace(b"{", b'{"role":"invalid",')
            return 500 if case == "login" else 200, h, body
        assert cookie == session and len(logged_in) == 1
        if path == "/api/logout":
            logged_in.pop()
            return 503 if case == "cleanup" else 200, h, b'{"role":null}'
        assert path == "/api/orders/export"
        who = logged_in[-1]
        decision = decisions[who]
        h["X-Decision"] = "allow" if case == "wrong_decision" else decision
        h["X-Evidence-Id"] = "bad" if case == "invalid_reference" else references[who]
        if case == "duplicate_proof":
            h["X-Evidence-Id"] = "3" * 32
        if decision == "allow":
            return (
                200,
                h,
                b"id,product_id,quantity,total"
                + (b"_units" if case == "csv" else b"\r\n1,1,1,100\r\n"),
            )
        return 429 if case == "wrong_status" else 403, h, b'{"detail":"Denied"}'

    monkeypatch.setattr(demo, "request", request)
    if case == "no_app":
        report["listeners"][-1]["ok"] = False
        assert demo.run_demo(engine, deployment, job, report).events == []
        assert not calls
    elif case in ("valid", "legacy", "failure_seen"):
        events = demo.run_demo(engine, deployment, job, report).events
        assert [x.data.ingress for x in events] == ["web", "web"]
        assert [x.id for x in events] == list(references.values())
        assert [x.data.outcome for x in events] == [
            "failed" if case == "failure_seen" else "passed",
            "passed",
        ]
        assert calls == ["/api/login", "/api/orders/export", "/api/logout"] * 2
        assert not logged_in
    else:
        with pytest.raises(ValueError):
            demo.run_demo(engine, deployment, job, report)
        if case in {"foreign", "stale", "bad_id"}:
            assert not calls
        elif case not in ("cookie", "noncanonical", "bad_length"):
            assert not logged_in and calls[-1] == "/api/logout"


@pytest.mark.parametrize("kind", ["demo", "doctor"])
@pytest.mark.parametrize("case", ["valid", "duplicate", "oversize"])
def test_loopback_read_bounded_and_unambiguous(monkeypatch, kind, case):
    mod = demo if kind == "demo" else health
    h = HTTPMessage()
    h["X-Panicless-Upstream"] = "1"
    h["Content-Type"] = "application/json"
    if case == "duplicate":
        h["Content-Type"] = "text/plain"
    closed = []
    calls = []
    response = SimpleNamespace(
        status=200,
        headers=h,
        getheaders=h.items,
        getheader=h.get,
        read=lambda n: b"x" * n if case == "oversize" else b"{}",
    )

    def connection(host, port, timeout):
        assert host == "127.0.0.1" and port == 30888 and 0 < timeout <= 4
        return SimpleNamespace(
            request=lambda *a, **kw: calls.append(a),
            getresponse=lambda: response,
            close=lambda: closed.append(True),
        )

    monkeypatch.setattr(mod, "HTTPConnection", connection)
    fetch = demo.request if kind == "demo" else health.fetch
    if case == "valid":
        assert fetch(30888, "/health")[2] == b"{}"
    else:
        with pytest.raises(ValueError):
            fetch(30888, "/health")
    assert len(calls) == 1 and closed == [True]
