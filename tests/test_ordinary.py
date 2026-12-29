"""Synthetic session continuity under the full policy, with counts independent of the client."""

import json
from email.message import Message
from types import SimpleNamespace

import pytest

from bench import ordinary
from examples.myshop.live.check_shop import fresh_session


@pytest.mark.parametrize("kind", ["current", "legacy", "uppercase", "short", "duplicate", "other"])
def test_new_demo_sessions_have_canonical_shape(kind):
    headers = Message()
    value = {"legacy": "x" * 43, "uppercase": "A" * 64, "short": "a" * 63}.get(kind, "abcd0123" * 8)
    name = "other" if kind == "other" else "myshop_session"
    headers["Set-Cookie"] = f"{name}={value}; HttpOnly"
    if kind == "duplicate":
        headers["Set-Cookie"] = f"{name}={value}; HttpOnly"
    response = SimpleNamespace(headers=headers)
    if kind == "current":
        assert fresh_session(response) == f"myshop_session={value}"
    else:
        with pytest.raises(ValueError):
            fresh_session(response)


def receipts(blocked=False):
    statuses = [200, 201, 200, 200] * 2
    if blocked:
        statuses[-3:] = [403] * 3
    client = dict(arrivals=5 if blocked else 8, statuses=statuses)
    traces, records = [], []
    for i, status in enumerate(statuses):
        tx = f"{i:032x}"
        traces.append(
            dict(
                op="",
                tx=tx,
                evidence="",
                status=status,
                upstream="" if status == 403 else str(status),
            )
        )
        records.append(
            dict(
                transaction=dict(
                    unique_id=tx,
                    messages=[],
                    is_interrupted=status == 403,
                    response=dict(http_code=status),
                )
            )
        )
    return client, traces, records


def reconcile(client, traces, records):
    return ordinary.reconcile(
        json.dumps(client),
        "\n".join(map(json.dumps, traces)),
        "\n".join(map(json.dumps, records)),
    )


@pytest.mark.parametrize("blocked", [True, False])
def test_one_failed_journey_counts_as_one_even_when_three_steps_fail(monkeypatch, blocked):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    data = reconcile(*receipts(blocked))
    assert data["visits"] == 2
    assert data["receipts"] == 8
    assert data["complete_visits"] == (1 if blocked else 2)
    assert data["arrivals"] == (5 if blocked else 8)
    assert data["unexpected"] == (3 if blocked else 0)
    assert data["failures"] == (
        [
            dict(role="manager", step=step, status=403, source="gateway", count=1)
            for step in ("checkout", "session", "logout")
        ]
        if blocked
        else []
    )


@pytest.mark.parametrize(
    "issue",
    [
        "missing",
        "duplicate",
        "inconsistent",
        "arrivals",
        "upstream",
        "http",
        "length",
        "extra",
        "type",
        "trace",
    ],
)
def test_missing_or_unrelated_evidence_is_incomplete(monkeypatch, issue):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    raw, traces, records = receipts()
    if issue == "missing":
        records.pop()
    elif issue == "duplicate":
        records[-1] = records[0]
    elif issue == "inconsistent":
        records[-1]["transaction"]["response"]["http_code"] = 403
    elif issue == "arrivals":
        raw["arrivals"] -= 1
    elif issue == "upstream":
        traces[-1]["upstream"] = ""
    elif issue == "http":
        raw["statuses"][-1] = 401
    elif issue == "length":
        raw["statuses"].pop()
    elif issue == "extra":
        raw["private"] = "do not save"
    elif issue == "type":
        raw["statuses"][0] = "200"
    elif issue == "trace":
        traces[-1] = traces[0]
    with pytest.raises(ValueError):
        reconcile(raw, traces, records)


def test_refusals_by_origin_are_separate(monkeypatch):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    raw, traces, records = receipts()
    raw["statuses"][1] = 401
    traces[1].update(status=401, upstream="401")
    records[1]["transaction"]["response"]["http_code"] = 401
    data = reconcile(raw, traces, records)
    assert data["failures"] == [
        dict(role="viewer", step="checkout", status=401, source="app", count=1)
    ]
    assert data["complete_visits"] == 1 and data["arrivals"] == 8


@pytest.mark.parametrize("stage", ["run", "batch"])
def test_ordinary_visits_never_fall_back_to_existing_shop(stage, monkeypatch, tmp_path):
    monkeypatch.setattr(ordinary, "reference", lambda: pytest.fail("Unexpected Docker access"))
    with pytest.raises(ValueError):
        if stage == "run":
            ordinary.run(ordinary.initial(1), tmp_path / "unexpected.json", ordinary.Progress())
        else:
            ordinary.batch({}, ordinary.Progress())
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("issue", ["early", "incomplete", "changed"])
def test_first_failed_batch_is_not_retried(monkeypatch, tmp_path, issue):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    monkeypatch.setattr(ordinary.isolated, "LIVE", SimpleNamespace(get=lambda: True))
    refs = iter([{}, {} if issue != "changed" else {"new": 1}])
    monkeypatch.setattr(ordinary, "reference", lambda: next(refs))
    file = tmp_path / "report.json"
    runs = []

    def batch(_, _progress):
        runs.append(1)
        if len(runs) > 2:
            pytest.fail("Unexpected retry")
        if len(runs) == 2 and issue == "incomplete":
            raise ValueError("private diagnostic")
        return reconcile(*receipts(len(runs) == 2))

    monkeypatch.setattr(ordinary, "batch", batch)
    if issue == "early":
        assert ordinary.run(ordinary.initial(30), file, ordinary.Progress()) == 1
    else:
        with pytest.raises(ValueError):
            ordinary.run(ordinary.initial(30), file, ordinary.Progress())
    data = json.loads(file.read_text())
    assert len(runs) == 2 and not data["ok"] and not data["complete"]
    assert data["total"]["unexpected"] == (0 if issue == "incomplete" else 3)
    assert "private" not in file.read_text()


@pytest.mark.parametrize(
    "issue", ["none", "step", "secret", "type", "missing", "size", "duplicate"]
)
def test_failed_buyer_pair_cannot_publish_container_output(issue):
    from examples.myshop.live.traffic.runner import BuyerIssue, policy_test

    items = [dict(step="checkout", status=403), dict(step="logout", status=403)]
    if issue == "step":
        items[0]["step"] = "private-route"
    elif issue == "secret":
        items[0]["cookie"] = "private-cookie"
    elif issue == "type":
        items[0]["status"] = "403"
    elif issue == "missing":
        items = []
    elif issue == "size":
        items *= 2
    raw = json.dumps(items)
    if issue == "duplicate":
        raw = raw.replace('"step":', '"step":"private","step":', 1)

    def run(*_):
        return SimpleNamespace(returncode=3, stdout=raw, stderr="private-error")

    with pytest.raises(ValueError) as caught:
        policy_test(run, "buyers")
    if issue == "none":
        assert isinstance(caught.value, BuyerIssue)
        assert caught.value.steps == items
    else:
        assert not isinstance(caught.value, BuyerIssue)
    with pytest.raises(OSError):
        policy_test(run, "offline")


def test_cleanup_failure_keeps_first_denial_and_only_the_operation(monkeypatch):
    from examples.myshop.live import check_shop

    r = SimpleNamespace(status=403, headers={"X-Panicless-Proxy": "modsecurity-crs/4.32.0"})
    client = SimpleNamespace(request=lambda *_: None, getresponse=lambda: r, close=lambda: None)
    monkeypatch.setattr(check_shop, "LAB", False)
    monkeypatch.setattr(check_shop, "connection", lambda: client)
    with pytest.raises(check_shop.UnexpectedHTTP) as result:
        try:
            check_shop.request("/api/orders", payload={"private": "body"}, cookie="private")
        finally:
            check_shop.request("/api/logout", payload={}, cookie="private")
    assert result.value.steps() == [
        {"step": "checkout", "status": 403},
        {"step": "logout", "status": 403},
    ]
    assert "private" not in str(result.value)


def test_rejected_login_ends_just_one_visit_without_guest_checkout(monkeypatch):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    raw, traces, records = receipts()
    del traces[1:4], records[1:4], raw["statuses"][1:4]
    traces[0].update(status=403, upstream="")
    records[0]["transaction"].update(is_interrupted=True, response=dict(http_code=403))
    raw.update(arrivals=4)
    raw["statuses"][0] = 403
    result = reconcile(raw, traces, records)
    assert result["visits"] == 2 and result["complete_visits"] == 1
    assert result["arrivals"] == 4 and result["receipts"] == 5
    assert result["failures"] == [
        dict(role="viewer", step="login", status=403, source="gateway", count=1)
    ]
    with pytest.raises(ValueError):
        reconcile(
            {**raw, "arrivals": 3, "statuses": raw["statuses"][:-1]}, traces[:-1], records[:-1]
        )


@pytest.mark.parametrize("stage", ["ok", "stop", "launch", "refusal"])
def test_true_only_after_cleanup(tmp_path, monkeypatch, stage):
    monkeypatch.setattr(ordinary, "VISITS", 2)
    monkeypatch.setattr(ordinary, "ROOT", tmp_path)
    monkeypatch.setattr(ordinary, "reference", lambda: {})
    monkeypatch.setattr(
        ordinary, "batch", lambda _expected, _progress: reconcile(*receipts(stage == "refusal"))
    )
    monkeypatch.setattr("sys.argv", ["ordinary"])
    calls = []

    def visit(name):
        calls.append(name)
        if name == stage:
            raise OSError("private-error")

    monkeypatch.setattr(ordinary.isolated.Lab, "start", lambda *_a, **_k: visit("launch"))
    monkeypatch.setattr(ordinary.isolated.Lab, "stop", lambda *_: visit("stop"))
    code = ordinary.main()
    assert code == {"ok": 0, "stop": 2, "launch": 2, "refusal": 1}[stage]
    (file,) = tmp_path.rglob("ordinary.json")
    result = json.loads(file.read_text())
    assert result["ok"] == (stage == "ok") and result["complete"] == (stage in {"ok", "refusal"})
    assert calls == ["launch", "stop"] and "private-error" not in file.read_text()


def command_output():
    raw, traces, records = receipts()
    return {
        "ordinary": json.dumps(raw),
        "trace": "\n".join(map(json.dumps, traces)),
        "audit": "\n".join(map(json.dumps, records)),
    }


@pytest.mark.parametrize(
    ("stage", "kind"),
    [
        ("lab_start", "io"),
        ("baseline", "invalid"),
        ("shop_start", "command"),
        ("visits", "timeout"),
        ("visits", "io"),
        ("visits", "command"),
        ("policy", "invalid"),
        ("trace", "timeout"),
        ("audit", "io"),
        ("reconcile", "invalid"),
        ("shop_stop", "io"),
        ("checkpoint", "io"),
        ("baseline_after", "invalid"),
        ("lab_stop", "timeout"),
    ],
)
def test_incomplete_ordinary_reports_only_safe_stage_and_no_retry(
    tmp_path, monkeypatch, capsys, stage, kind
):
    """Distinguish a long process, bad evidence and a lab shutdown problem."""
    import subprocess
    from contextlib import contextmanager

    private = "private-order-and-cookie"
    attempts = []
    references = []

    def stop_here(name):
        if name != stage:
            return
        if kind == "timeout":
            raise subprocess.TimeoutExpired(private, 140, output=private, stderr=private)
        if kind == "command":
            raise subprocess.CalledProcessError(1, private, output=private, stderr=private)
        if kind == "io":
            raise OSError(private)
        raise ValueError(private)

    save = ordinary.save_file
    interrupted = False

    def write(*args, **kwargs):
        nonlocal interrupted
        if not kwargs.get("create") and not interrupted:
            interrupted = True
            stop_here("checkpoint")
        return save(*args, **kwargs)

    def reference():
        stop_here("baseline_after" if references else "baseline")
        references.append(1)
        return {}

    @contextmanager
    def shop():
        stop_here("shop_start")
        output = command_output()

        def command(*args):
            name = args[-1].split(".")[-1]
            if name == "ordinary":
                name = "visits"
                attempts.append(1)
            if name == stage and kind == "command":
                return SimpleNamespace(returncode=2, stdout=private, stderr=private)
            stop_here(name)
            content = output[args[-1].split(".")[-1]]
            if stage == "reconcile" and name == "audit":
                content = private
            return SimpleNamespace(returncode=0, stdout=content)

        try:
            yield command
        finally:
            stop_here("shop_stop")

    monkeypatch.setattr(ordinary, "VISITS", 2)
    monkeypatch.setattr(ordinary, "ROOT", tmp_path)
    monkeypatch.setattr("sys.argv", ["ordinary"])
    monkeypatch.setattr(ordinary.isolated.Lab, "start", lambda *a, **kw: stop_here("lab_start"))
    monkeypatch.setattr(ordinary.isolated.Lab, "stop", lambda *_: stop_here("lab_stop"))
    monkeypatch.setattr(ordinary, "temporary_shop", shop)
    monkeypatch.setattr(ordinary, "reference", reference)
    monkeypatch.setattr(ordinary, "save_file", write)
    monkeypatch.setattr(ordinary, "snapshot", lambda *_a, **_k: stop_here("policy") or {})
    assert ordinary.main() == 2
    (file,) = tmp_path.rglob("ordinary.json")
    saved = json.loads(file.read_text())
    output = capsys.readouterr()
    assert not saved["ok"] and not saved["complete"]
    assert private not in file.read_text() + output.out + output.err
    inside = stage not in ("lab_start", "baseline", "baseline_after", "lab_stop")
    assert len(attempts) == (0 if stage in ("lab_start", "baseline", "shop_start") else 1)
    assert len(saved["batches"]) == int(stage in ("baseline_after", "lab_stop", "checkpoint"))
    assert saved["failure"] == dict(stage=stage, kind=kind, batch=1 if inside else None)
    assert stage in output.err and kind in output.err


def test_failed_cleanup_cannot_hide_a_later_unconfirmed_purchase(monkeypatch, tmp_path, capsys):
    import subprocess
    from contextlib import contextmanager

    runs = []
    stopped = []

    @contextmanager
    def shop():
        runs.append(len(runs) + 1)
        if len(runs) == 1:
            output = command_output()

            def ok(*args):
                content = output[args[-1].split(".")[-1]]
                return SimpleNamespace(returncode=0, stdout=content)

            yield ok
            return

        def fail(*_args):
            raise subprocess.TimeoutExpired("private-customer-diagnostic", 140)

        try:
            yield fail
        finally:
            stopped.append("shop")
            raise OSError("private-customer-diagnostic")

    def stop_lab(*_args):
        stopped.append("lab")
        raise OSError("private-customer-diagnostic")

    monkeypatch.setattr(ordinary, "VISITS", 2)
    monkeypatch.setattr(ordinary, "ROOT", tmp_path)
    monkeypatch.setattr("sys.argv", ["ordinary", "--extended"])
    monkeypatch.setattr(ordinary.isolated.Lab, "start", lambda *a, **kw: None)
    monkeypatch.setattr(ordinary.isolated.Lab, "stop", stop_lab)
    monkeypatch.setattr(ordinary, "temporary_shop", shop)
    monkeypatch.setattr(ordinary, "reference", lambda: {})
    monkeypatch.setattr(ordinary, "snapshot", lambda *_a, **_k: {})
    assert ordinary.main() == 2
    (file,) = tmp_path.rglob("ordinary.json")
    saved = json.loads(file.read_text())
    output = capsys.readouterr()
    assert not saved["ok"] and not saved["complete"]
    assert "private-customer-diagnostic" not in file.read_text() + output.out + output.err
    assert stopped == ["shop", "lab"] and runs == [1, 2]
    assert saved["total"]["complete_visits"] == 2 and len(saved["batches"]) == 1
    assert saved["failure"] == dict(stage="visits", kind="timeout", batch=2)
    assert "серия 2" in output.err
