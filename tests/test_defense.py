"""Independent checks for the fixed, loopback-only MyShop exercise."""

import json
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

from examples.myshop.live.defense.cases import CASES
from examples.myshop.live.defense.commerce import CHECKS, SAMPLE_SIZE
from examples.myshop.live.defense.evidence import Reading, Trace, assess, audits

BY_KEY = {case.key: case for case in CASES}


def transaction(tx, status, interrupted, ids, version="OWASP_CRS/4.32.0"):
    return json.dumps(
        {
            "transaction": {
                "unique_id": tx,
                "response": {"http_code": status},
                "is_interrupted": interrupted,
                "request": {"uri": "private-marker"},
                "messages": [
                    {
                        "message": "private-marker",
                        "details": {"ruleId": str(i), "ver": version if i != 200002 else ""},
                    }
                    for i in ids
                ],
            }
        }
    )


def sample(status=403, ids=(941100, 949110), upstream="", arrivals=0, interrupted=True):
    op, tx = uuid4().hex, uuid4().hex
    reading = Reading(id=op, status=status, arrivals=arrivals)
    trace = Trace(op=op, tx=tx, status=status, upstream=upstream, evidence="")
    audit = audits(transaction(tx, status, interrupted, ids))[tx]
    return reading, trace, audit


def test_crs_denial_needs_detection_and_blocking_rules():
    decision = assess(BY_KEY["markup"], *sample())
    assert decision["action"] == "crs_block" and decision["met"]
    assert decision["rules"] == [941100, 949110]
    assert "private-marker" not in json.dumps(decision)
    for ids in ((941100,), (949110,), (911100, 949110), (10051,), ()):
        assert assess(BY_KEY["markup"], *sample(ids=ids))["met"] is False


def test_app_denial_and_body_parser_are_not_crs_hits():
    origin = sample(403, (), "403", 1, False)
    assert assess(BY_KEY["markup"], *origin)["action"] == "application"
    assert assess(BY_KEY["markup"], *origin)["met"] is False
    syntax = sample(400, (200002,))
    assert assess(BY_KEY["bad_json"], *syntax)["action"] == "body_parser"
    assert assess(BY_KEY["markup"], *syntax)["met"] is False


def test_a_signal_with_no_rule_is_visible_and_baseline_block_fails():
    normal = sample(200, (), "200", 1, False)
    assert assess(BY_KEY["coffee"], *normal)["met"]
    assert not assess(BY_KEY["coffee"], *sample())["met"]
    observed = assess(BY_KEY["template"], *normal)
    assert observed["met"] is None and observed["action"] == "application"
    assert observed["rules"] == []


@pytest.mark.parametrize("change", ["op", "status", "receipt", "duplicate", "unexpected", "tx"])
def test_conflicting_evidence_does_not_count_as_success(change):
    reading, trace, audit = sample()
    if change == "op":
        trace.op = uuid4().hex
    if change == "status":
        trace.status = 200
    if change == "receipt":
        reading.arrivals = 1
    if change == "duplicate":
        reading.arrivals = 2
    if change == "unexpected":
        trace.upstream = "403"
    if change == "tx":
        trace.tx = uuid4().hex
    with pytest.raises(ValueError):
        assess(BY_KEY["markup"], reading, trace, audit)


def test_duplicate_audit_transactions_and_incorrect_crs_version_rejected():
    tx = uuid4().hex
    row = transaction(tx, 403, True, [941100, 949110])
    with pytest.raises(ValueError):
        audits(row + "\n" + row)
    with pytest.raises(ValueError):
        audits(transaction(tx, 403, True, [941100, 949110], "OWASP_CRS/other"))


def exercise(build):
    """Independent synthetic records for the CLI and the failure-path tests."""
    data = {
        "application": {"build": build, "ingress": "web", "checks": []},
        "code": int(build == "B"),
        "controls": [],
        "business_arrivals": 13,
        "readings": {},
    }
    proxy, log, control_log = [], [], []

    def record(op, status, *, stopped=False, rules=(), evidence=""):
        tx = uuid4().hex
        proxy.append(
            dict(
                op=op,
                tx=tx,
                status=status,
                upstream="" if stopped else str(status),
                evidence=evidence,
            )
        )
        log.append(transaction(tx, status, stopped, rules))

    positives = {
        "markup": (941100, 949110),
        "sql_words": (942190, 949110),
        "method": (911100, 949110),
        "format": (920420, 949110),
        "bad_json": (200002,),
    }
    for case in CASES:
        op = uuid4().hex
        rules = positives.get(case.key, ())
        status = 400 if case.key == "bad_json" else (403 if rules else 200)
        data["readings"][case.key] = dict(id=op, status=status, arrivals=int(not rules))
        record(op, status, stopped=bool(rules), rules=rules)
        if case.key == "client":
            asset = Path(__file__).parents[1] / "examples/myshop/live/public/shop.js"
            data["readings"][case.key].update(
                arrivals=0, asset=sha256(asset.read_bytes()).hexdigest()
            )
            proxy[-1]["upstream"] = ""
    for status in (200, 401, 200):
        record("", status)
    for role in ("viewer", "manager"):
        allowed = role == "manager" or build == "B"
        status = 200 if allowed else 403
        evidence = dict(role=role, id=uuid4().hex, decision="allow" if allowed else "deny")
        data["application"]["checks"].append(
            {
                **evidence,
                "status": status,
                "audit": dict(**evidence, build=build, ingress="web"),
            }
        )
        for step in (200, 201, 200):
            record("", step)
        record("", status, evidence=evidence["id"])
        record("", 200)
    data["commerce"] = {}
    for key, status in CHECKS.items():
        op = uuid4().hex
        evidence = uuid4().hex if key == "manager.csv" else ""
        data["commerce"][key] = dict(
            id=op, status=status, arrivals=1, body_ok=True, evidence=evidence
        )
        record(op, status, evidence=evidence)
    for i in range(SAMPLE_SIZE):
        op = uuid4().hex
        data["commerce"][f"sample.{i}"] = dict(
            id=op,
            status=201,
            arrivals=1,
            body_ok=True,
            large=i < (12 if build == "B" else 2),
        )
        record(op, 201)
    for before, after in ((0, 1), (1, 1), (1, 2)):
        op = uuid4().hex
        blocked = before == after
        status = 403 if blocked else 200
        data["controls"].append(dict(id=op, status=status, before=before, after=after))
        control_log.append(
            json.dumps(
                dict(
                    id=op,
                    status=status,
                    policy="shop-control-v1" if blocked else "shop-v1",
                    decision="deny" if blocked else "allow",
                    upstream="" if blocked else "200",
                )
            )
        )
        record(op, status, stopped=blocked)
    return data, proxy, log, control_log


def resolve(build, data, proxy, log, control_log):
    from examples.myshop.live.defense.evidence import reconcile

    return reconcile(
        build,
        json.dumps(data),
        "\n".join(map(json.dumps, proxy)),
        "\n".join(log),
        "\n".join(control_log),
    )


@pytest.mark.parametrize(
    "damage",
    [
        "missing",
        "extra",
        "duplicate",
        "repeat_op",
        "role",
        "control",
        "unexpected_upstream",
        "missing_case",
        "arrival",
        "version",
        "untrusted",
        "extra_request",
    ],
)
def test_one_missing_or_conflicting_link_invalidates_run(damage):
    data, proxy, log, control = exercise("C")
    if damage == "missing":
        log.pop()
    elif damage == "extra":
        log.append(transaction(uuid4().hex, 200, False, ()))
    elif damage == "duplicate":
        proxy[-1] = proxy[0]
    elif damage == "repeat_op":
        data["readings"]["coffee"]["id"] = data["readings"]["catalog"]["id"]
    elif damage == "role":
        next(row for row in proxy if row["evidence"])["evidence"] = uuid4().hex
    elif damage == "control":
        log[-2] = transaction(proxy[-2]["tx"], 403, True, (941100, 949110))
    elif damage == "unexpected_upstream":
        log[-2] = transaction(proxy[-2]["tx"], 403, False, ())
        proxy[-2]["upstream"] = "403"
    elif damage == "missing_case":
        del data["readings"]["coffee"]
    elif damage == "arrival":
        data["business_arrivals"] -= 1
    elif damage == "version":
        log[0] = transaction(proxy[0]["tx"], 200, False, (941100,), "private-marker")
    elif damage == "untrusted":
        proxy[0]["headers"] = "private-marker"
    elif damage == "extra_request":
        row = proxy[0] | {"tx": uuid4().hex}
        proxy.append(row)
        log.append(transaction(row["tx"], 200, False, ()))
    with pytest.raises(ValueError):
        resolve("C", data, proxy, log, control)


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("ok", 0),
        ("lost", 2),
        ("drift", 2),
        ("blocked", 1),
        ("repeated", 2),
        ("no_bug", 1),
        ("csv", 1),
        ("no_shift", 1),
        ("checkout", 1),
        ("receipt", 2),
    ],
)
def test_command_exercises_core_and_retains_only_safe_results(
    tmp_path,
    monkeypatch,
    capsys,
    scenario,
    expected,
):
    from examples.myshop.live import __main__ as command
    from examples.myshop.live.defense import runner

    refs = iter(
        [
            {"images": {}, "policy_sha256": "a" * 64},
            {"images": {}, "drift": True}
            if scenario == "drift"
            else {"images": {}, "policy_sha256": "a" * 64},
        ]
    )
    first = []

    def lab(build, reference):
        assert reference == {"images": {}, "policy_sha256": "a" * 64}
        data, proxy, log, control = exercise(build)
        if scenario == "lost" and build == "B":
            raise ValueError("private-marker")
        if scenario == "blocked" and build == "A":
            data["readings"]["home"].update(status=403, arrivals=0)
            proxy[0].update(status=403, upstream="")
            log[0] = transaction(proxy[0]["tx"], 403, True, (941100, 949110))
        if scenario == "repeated":
            first.append(proxy[0]["tx"])
            proxy[0]["tx"] = first[0]
            log[0] = transaction(first[0], 200, False, ())
        if scenario == "receipt" and build == "B":
            data["commerce"]["manager.csv"]["evidence"] = uuid4().hex
        if scenario == "csv" and build == "B":
            data["commerce"]["manager.csv"]["body_ok"] = False
        if scenario == "no_shift" and build == "B":
            for i in range(SAMPLE_SIZE):
                data["commerce"][f"sample.{i}"]["large"] = i < 2
        if scenario == "checkout" and build == "C":
            row = data["commerce"]["sample.11"]
            row["body_ok"] = False
            row.pop("large")
        if scenario == "no_bug" and build == "B":
            data["code"] = 0
            c = data["application"]["checks"][0]
            c.update(status=403, decision="deny")
            c["audit"]["decision"] = "deny"
            i = next(i for i, row in enumerate(proxy) if row["evidence"] == c["id"])
            proxy[i].update(status=403, upstream="403")
            log[i] = transaction(proxy[i]["tx"], 403, False, ())
        return resolve(build, data, proxy, log, control)

    monkeypatch.setattr(runner, "run_lab", lab)
    monkeypatch.setattr(runner, "reference", lambda: next(refs))
    monkeypatch.setattr(command, "ROOT", tmp_path)
    monkeypatch.setattr("sys.argv", ["myshop", "defense"])
    assert command.main() == expected
    (folder,) = (tmp_path / "reports" / "myshop").iterdir()
    info = json.loads((folder / "defense.json").read_bytes())
    summary = json.loads((folder / "summary.json").read_bytes())
    text = (folder / "defense.md").read_text()
    html = (folder / "protection.html").read_text()
    assert "default-src 'none'" in html and "<script" not in html and "http://" not in html
    assert info["exit"] == expected
    assert "private-marker" not in repr(capsys.readouterr())
    for file in folder.rglob("*"):
        if file.is_file():
            assert b"private-marker" not in file.read_bytes()
    if expected == 2:
        assert "не завершена" in text and "не завершена" in html
        assert "Ошибка доступа исправлена" not in html
        if scenario != "drift":
            assert "A/report.html" in html and "B/report.html" not in html
        if scenario != "drift":
            assert list(info["builds"]) == ["A"]
        return
    assert json.loads((folder / "project.json").read_bytes())["environment"] == "docker-defense"
    assert all(row["report"]["waf"] == "verified" for row in summary.values())
    if scenario == "ok":
        assert info["history_matches"] and info["commerce_matches"]
        assert info["summary"]["transactions"] == 249
        assert info["summary"]["timeline"]["B"]["deviations"] == ["orders.large"]
        assert info["summary"]["timeline"]["C"]["limited"] == ["export.viewer"]
        assert "Покупки и отклонения" in text and "+33,3" in text
        assert "12 из 30" in html and "+33,3" in html and "Ошибка доступа исправлена" in html
        for key in "ABC":
            assert f'href="{key}/report.html"' in html
            assert "20 из 20" in (folder / key / "report.html").read_text()
        assert "Мало данных" in (folder / "B/report.html").read_text()
        assert "B/report.html" in text and "249" in text
        assert summary["B"]["app_exit"] == 1 and summary["B"]["report"]["violations"] == 1
        assert summary["C"]["report"]["episodes"][0]["closed_in"] == "release-185"
        assert info["builds"]["B"]["business"]["exports"]["viewer"]["status"] == 200
        assert sum(r["action"] == "crs_block" for r in info["builds"]["C"]["cases"]) == 4
    else:
        assert "Есть расхождения" in text and "Есть расхождения" in html
        assert "Ошибка доступа исправлена" not in html
        if scenario == "csv":
            assert "Состав и суммы CSV" in html
            assert info["builds"]["B"]["activity"]["failed"] == ["manager.csv"]
            assert (
                info["builds"]["B"]["activity"]["window"]["metrics"]["orders.large"]["total"] == 0
            )
        if scenario == "no_shift":
            assert not info["summary"]["timeline"]["B"]["deviations"]
        if scenario == "checkout":
            assert "Ошибки при покупке — 1 из 30" in html


def test_failing_compose_run_always_cleans_only_its_disposable_lab(monkeypatch):
    from types import SimpleNamespace

    from examples.myshop.live.defense import lab

    commands = []

    def docker(args, **kwargs):
        assert args[:3] == ["docker", "compose", "-p"]
        assert args[3].startswith("panicless-defense-")
        assert "panicless-myshop" not in args
        commands.append(args)
        return SimpleNamespace(returncode=int("exec" in args), stdout="")

    monkeypatch.setattr(lab.subprocess, "run", docker)
    with pytest.raises(OSError):
        lab.run_lab("A", {})
    assert "up" in commands[0] and "--no-build" in commands[0]
    assert "down" in commands[-1] and len({c[3] for c in commands}) == 1


def test_observation_does_not_hide_server_errors():
    assert assess(BY_KEY["template"], *sample(500, (), "500", 1, False))["met"] is False


def test_workload_stops_before_connecting_if_interface_or_route_is_present(monkeypatch):
    from examples.myshop.live.defense import workload

    monkeypatch.setattr(workload.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    monkeypatch.setattr(workload.Path, "read_text", lambda path: "0x1")
    monkeypatch.setattr(
        workload.socket, "gethostbyname", lambda name: pytest.fail("Unexpected lookup")
    )
    with pytest.raises(ValueError):
        workload.collect_all("C")
    monkeypatch.setattr(workload.socket, "if_nameindex", lambda: [(1, "lo")])
    monkeypatch.setattr(
        workload.Path, "read_text", lambda path: "header\nroute" if path.name == "route" else "0x1"
    )
    with pytest.raises(ValueError):
        workload.collect_all("C")


def test_reference_and_copy_must_share_non_audit_policy(monkeypatch):
    from types import SimpleNamespace

    from examples.myshop.live.defense.lab import snapshot

    def inspect(args, **kwargs):
        assert args[:4] == ["docker", "inspect", "--type", "container"]
        return SimpleNamespace(returncode=0, stdout="sha256:" + args[-1])

    monkeypatch.setattr("examples.myshop.live.defense.lab.subprocess.run", inspect)

    def fake(audit, rules):
        def command(*args):
            if args[:2] == ("ps", "-q"):
                output = "a" * 64 if args[-1] == "shop" else "b" * 64
            else:
                assert args[:3] == ("exec", "-T", "waf")
                output = f"SecAuditEngine {audit}\n" + (rules * 64 + "  file\n") * 6
            return SimpleNamespace(returncode=0, stdout=output)

        return command

    saved = snapshot(fake("Off", "c"), audit="Off")
    assert snapshot(fake("On", "c"), audit="On") == saved
    assert snapshot(fake("On", "d"), audit="On") != saved
    with pytest.raises(ValueError):
        snapshot(fake("Off", "c"), audit="On")


@pytest.mark.parametrize("tor", [True, False])
def test_full_local_acceptance_includes_the_exercise_and_propagates_failure(
    tmp_path,
    monkeypatch,
    tor,
):
    from examples import acceptance

    monkeypatch.setattr(acceptance, "ROOT", tmp_path)
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "test"\n')

    def fake_tests(base):
        acceptance.write_json(base / "tests.json", {"passed": ["fixture"], "portability": []})
        return {"passed": 1, "portability": 0}

    monkeypatch.setattr(acceptance, "tests", fake_tests)
    monkeypatch.setattr(acceptance, "examples", lambda base: [])
    monkeypatch.setattr(acceptance, "host_check", lambda: {})
    monkeypatch.setattr(acceptance.rehearsal, "run", lambda: {})
    monkeypatch.setattr(acceptance, "run", lambda mode, base: int(mode == "defense"))
    monkeypatch.setattr("sys.argv", ["acceptance", "--tor" if tor else "--docker"])
    assert acceptance.main() == 1
    (path,) = tmp_path.glob("reports/acceptance/*/acceptance.json")
    info = json.loads(path.read_bytes())
    assert info["live"]["defense"] == 1 and info["exit"] == 1
    assert info["stage"] == "не прошли defense"
    assert (
        info["tests_sha256"]
        == acceptance.sha256((path.parent / "tests.json").read_bytes()).hexdigest()
    )
    assert set(info["live"]) == {"demo", "check", "defense", "traffic-test", "traffic"} | (
        {"onion", "both", "traffic-onion"} if tor else set()
    )


@pytest.mark.parametrize(
    "fault", ["receipt", "incomplete", "ambiguous", "control", "unknown", "arrival"]
)
def test_unproven_purchases_never_inflate_statistics(fault):
    data, proxy, log, control = exercise("A")
    sample = data["commerce"]["sample.1"]
    if fault == "receipt":
        sample["id"] = data["readings"]["coffee"]["id"]
    elif fault == "incomplete":
        data["commerce"].pop("orders.initial")
    elif fault == "ambiguous":
        sample.pop("large")
    elif fault == "control":
        data["commerce"]["orders.limit"]["large"] = True
    elif fault == "unknown":
        sample["private"] = "private-marker"
    else:
        sample["arrivals"] = 2
    with pytest.raises(ValueError):
        resolve("A", data, proxy, log, control)


def test_absent_lab_is_never_displayed_as_a_successful_experiment(tmp_path, monkeypatch):
    from examples.myshop.live.defense import runner

    def missing():
        raise OSError("private-marker")

    monkeypatch.setattr(runner, "reference", missing)
    out = tmp_path / "empty"
    assert runner.run_defense(out) == 2
    report = (out / "protection.html").read_text()
    assert "Проверка не завершена" in report and "private-marker" not in report
    assert "href=" not in report and "исправлена" not in report
    assert json.loads((out / "defense.json").read_text())["summary"]["latest_completed"] is None


@pytest.mark.parametrize("fault", ["wrong_asset", "wrong_route", "arrival", "other_asset"])
def test_proxy_owned_client_needs_the_expected_file_and_no_upstream(fault):
    data, proxy, log, controls = exercise("C")
    row = data["readings"]["client"]
    if fault == "wrong_asset":
        row["asset"] = "0" * 64
    elif fault == "wrong_route":
        next(item for item in proxy if item["op"] == row["id"])["upstream"] = "200"
    elif fault == "arrival":
        row["arrivals"] = 1
    else:
        data["readings"]["coffee"]["asset"] = row["asset"]
    with pytest.raises(ValueError):
        resolve("C", data, proxy, log, controls)
