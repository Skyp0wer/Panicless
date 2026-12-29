"""Installation scope, permissions, freshness and exact two-step approvals."""

import re
import secrets
import time
from types import SimpleNamespace

import pytest
from test_console import client
from test_rollout import incoming, runtime

from panicless import console
from panicless.stack import desk, discovery, health, panel, pulse, rollout, watch
from panicless.stack.engine import Engine
from panicless.stack.jobs import enqueue
from panicless.stack.settings import (
    Listener,
    Origin,
    SetupError,
    Site,
    encode,
    initialize,
    save_file,
)
from panicless.workspace import Grant

ROLES = {"owner": "owner", "dev": "developer", "read": "viewer"}


@pytest.fixture
def local(tmp_path, monkeypatch):
    cfg = tmp_path / "local.json"
    initialize(
        cfg,
        project="booking",
        environment="staging",
        origin=Origin(upstream="http://api:9000", network="dedicated"),
        listeners={"web": Listener(), "onion": Listener()},
    )
    site = Site(cfg)
    policy = console.Access(
        grants=[
            Grant(project="booking", environment="staging", actor=k, role=v)
            for k, v in ROLES.items()
        ]
    )
    for name in ROLES:
        monkeypatch.setenv("PANICLESS_LOGIN_" + name.upper(), secrets.token_urlsafe(32))
    app = panel.Panel(site, policy)
    monkeypatch.setattr(Engine, "connect", lambda *_: None)
    return app


def bind(app, name="owner"):
    token = app.authenticate(name, app.credentials[name])
    cookie = console.COOKIE + "=" + token
    _, session = app.authorize(cookie)

    def get(path="/console/", expected=200):
        code, _, body = client(app, cookie=cookie, path=path)
        assert code == expected
        return body

    def post(path, expected=303, **values):
        params = {"scope": "1", "csrf": session.csrf, **values}
        code, _, _ = client(app, "POST", "/console/" + path, cookie, fields=params)
        assert code == expected

    return get, post


def activate(app, build=None):
    site = app.site
    value = runtime(site.config, incoming(site, build).cycle if build else None)
    save_file(site.data / "running.json", encode(value.model_dump()))
    return value


def health_rows():
    return [
        dict(
            ingress=k,
            application=True,
            control=True,
            storage=True,
            gateway=True,
            events=True,
            learning="warming",
            mode="learn",
            groups=1,
            requests=23,
            ports={"observer": 43210},
            marker="NO_SECRET",
        )
        for k in ("onion", "web")
    ]


@pytest.mark.parametrize("role", ROLES)
def test_live_progress_and_legacy_reading_compatibility(local, role):
    site = local.site
    old = activate(local)
    ids = {**old.images, "relay": "c" * 64}
    active = old.model_copy(update={"images": ids, "builds": ids})
    rows = health_rows()
    for row in rows:
        row.update(
            partial=2,
            discarded=1,
            excluded=0,
            warmup_remaining=4,
            recovery_remaining=0,
            timing_only=False,
        )
    rows[0].update(
        requests=149,
        groups=7,
        partial=5,
        discarded=4,
        excluded=2,
        warmup_remaining=0,
        learning="ready",
        open_alert=True,
        alerts=1,
        recovery_remaining=2,
        timing_only=True,
    )
    pulse.remember(site, old, rows)
    assert '"progress"' not in (site.data / "pulse.json").read_text()
    save_file(site.data / "running.json", encode(active.model_dump()))
    pulse.remember(site, active, rows)
    get, _ = bind(local, role)
    body = get()
    assert "в текущей группе 2 · вне групп 1" in body
    assert "в текущей группе 5 · вне групп 4" in body
    assert body.count("до эталона нужно групп 4") == 1
    assert body.count("спокойных групп подряд — 2") == 1
    assert body.count("только темп или задержка") == 1
    for signal, message in [
        ("pace", "Вырос темп запросов."),
        ("latency", "Выросло время обработки у шлюза (p90)."),
        ("both", "Выросли темп запросов и время обработки у шлюза (p90)."),
    ]:
        rows[0]["timing_signal"] = signal
        pulse.remember(site, active, rows)
        updated = get()
        assert updated.count(message) == 1 and "только темп или задержка" not in updated
    for bad in [dict(timing_signal="other"), dict(timing_only=False, timing_signal="pace")]:
        with pytest.raises(ValueError):
            pulse.remember(site, active, [rows[0] | bad, rows[1]])
    assert "NO_SECRET" not in body and "43210" not in body


def test_empty_state_before_first_deployment_and_private_admin_only(local, monkeypatch):
    get, post = bind(local)
    assert "До первого выпуска" in get()
    assert "Нет активной установки" in get()
    assert not local.state.exists()
    active = activate(local)
    pulse.remember(local.site, active, health_rows())
    body = get()
    assert "Проверок выпуска пока нет" in body
    assert "Сравнить режимы" in body and "Локальная проверка пройдена" not in body
    assert "NO_SECRET" not in (local.site.data / "pulse.json").read_text()
    assert "43210" not in body and "NO_SECRET" not in body
    assert "<script" not in body and "https://" not in body
    assert "Запрет проверен" in body and "проверен локальный" in body.lower()
    assert "Проверить входы" in body
    view, read = bind(local, "read")
    assert "Сравнить режимы" not in view() and "Проверить входы" not in view()
    read("measure", 403)
    read("preview", 403, ingress="web", target="protect")
    post("measure", 403, csrf="other")
    post("measure", 403, scope=2)
    assert "Запрет проверен" in view()
    monkeypatch.setattr(time, "time", lambda: 9000000000)
    assert "Запрет проверен" not in view() and "Нужна свежая проверка" in view()


@pytest.mark.parametrize("reason", ["rebound", "stopped", "lost", "reset", "future"])
def test_old_pulse_cannot_be_used_for_new_scope(local, reason, monkeypatch):
    get, _ = bind(local)
    active = activate(local)
    pulse.remember(local.site, active, health_rows())
    if reason == "rebound":
        activate(local, "A")
    elif reason == "stopped":
        watch.store_switch(local.site, False)
    elif reason == "lost":
        book = watch.RecordBook()
        book.update({"service": ["unavailable"]}, int(time.time()), 30)
        save_file(local.site.data / "service.json", encode(book.model_dump()))
    elif reason == "reset":
        (local.site.data / "pulse.json").unlink()
    else:
        monkeypatch.setattr(time, "time", lambda: 1)
    assert "Запрет проверен" not in get()


def test_panel_has_no_inherited_login_or_other_project(local):
    env = Engine(local.site).env
    assert not any(key.startswith("PANICLESS_") for key in env)
    grant = Grant(actor="owner", role="owner", project="alien", environment="staging")
    with pytest.raises(ValueError):
        panel.Panel(local.site, console.Access(grants=[grant]))
    with pytest.raises(ValueError):
        panel.Panel(local.site, console.Access(grants=[grant]), local_key="a" * 43)


@pytest.mark.parametrize(
    "outcome", ["confirm", "cancel", "stale", "scope", "expired", "missing", "stolen"]
)
def test_confirmation_is_single_use_and_bound_to_session(local, monkeypatch, outcome):
    activate(local)
    get, post = bind(local)
    called = []
    monkeypatch.setattr(discovery, "choose", lambda *a: called.append(a))
    proposal = dict(ingress="web", target="observe")
    post("preview", **proposal)
    body = get()
    token = re.search(r'name="token" value="([^"]+)"', body)[1]
    other, second = bind(local)
    assert token not in other()
    if outcome == "stolen":
        second("confirm", 403, token=token)
        assert token in get() and not called
        post("cancel", token=token)
    elif outcome == "stale":
        post("preview", **proposal)
        post("confirm", 403, token=token)
    elif outcome == "expired":
        start = time.monotonic()
        monkeypatch.setattr(time, "monotonic", lambda: start + 130)
        post("confirm", 403, token=token)
    elif outcome == "scope":
        activate(local, "A")
        post("confirm", token=token)
        assert "Сравните заново" in get()
    elif outcome == "missing":
        post("confirm", 400)
        post("cancel", token=token)
    else:
        post(outcome, token=token)
    post("confirm", 403, token=token)
    assert len(called) == int(outcome == "confirm")
    if called:
        assert called[0][-3:] == ("web", "observe", None)


def test_same_role_cannot_approve_without_data(local, monkeypatch):
    activate(local)
    get, post = bind(local)
    monkeypatch.setattr(discovery, "inspect", lambda *_: dict(operations=[], review=None))
    post("preview", ingress="onion", target="strict")
    body = get()
    assert "Пока нет подходящих операций" in body and "Подтвердить изменение" not in body
    token = re.search(r'name="token" value="([^"]+)"', body)[1]
    post("confirm", 403, token=token)
    post("preview", 400, ingress="third", target="learn")
    post("preview", 400, ingress="web", target="custom")
    post("preview", 400, ingress="web", target="strict", approve="1")
    post("preview", ingress="web", target="learn")
    assert "уже выбран" in get()


def test_read_only_get_and_maintenance_failures(local, monkeypatch):
    get, post = bind(local, "dev")
    activate(local)

    def failed(*a):
        raise SetupError("PRIVATE")

    monkeypatch.setattr(health, "report", failed)
    assert "Сравнить режимы" not in get()
    post("preview", 403, ingress="web", target="learn")
    post("measure")
    assert "Не удалось завершить действие" in get()
    assert "PRIVATE" not in get()
    with local.site.lock():
        assert "PRIVATE" not in get(expected=503)
    get("/console/flow/other", 400)
    get("/console/report/1/1", 400)
    get("/console/advice/onion", 400)


def test_mixed_release_keeps_violations_and_missing_above_fold(local, monkeypatch):
    active = activate(local, "B")
    app = local
    monkeypatch.setattr(rollout, "report", lambda *a: {"ok": True, "listeners": []})
    rollout.apply(Engine(local.site), active, enqueue(local.site, incoming(local.site, "B")))
    pulse.remember(app.site, active, health_rows())
    get, post = bind(app, "dev")
    body = get()
    first = body.partition('class="lanes"')[0]
    assert "Решения и источники" in first
    assert "Web · Просмотрщик" in first and "Onion ·" in first
    assert "Локальная проверка пройдена" not in body
    assert "Решения приложения" in get("/console/report/1/184")
    assert "Локальный шаблон" in get("/console/advice/web")
    assert "для onion" in get("/console/advice/onion").lower() or "onion" in first.lower()
    post("review", episode="1", previous="0", choice="investigate", ticket="TEST-3")
    assert "TEST-3" in get()
    assert "пропуск" in get().lower()


def test_unattended_login_never_prints_a_secret(local, monkeypatch, capsys):
    monkeypatch.delenv("PANICLESS_LOGIN_OWNER")
    params = dict(config=local.site.path, port=0, access=None, json=True)
    with pytest.raises(SetupError):
        panel.run(SimpleNamespace(**params))
    for port in (-1, 80, 65536):
        with pytest.raises(SetupError):
            panel.run(SimpleNamespace(**(params | {"port": port})))
    assert not capsys.readouterr().out


def test_all_modes_explain_their_impact():
    assert all(value in desk.IMPACT for value in desk.MODES)


def test_missing_transport_stays_unconfirmed_with_full_role_coverage(local):
    from test_rollout import BOOKING

    from panicless import dashboard
    from panicless.controls import coverage, gate
    from panicless.history import check_release
    from panicless.stack.jobs import PACKAGE

    r = check_release(
        project=BOOKING / "project.json", package=PACKAGE, release=BOOKING / "A", state=local.state
    )
    assert gate(r) == 0 and coverage(r) == 2
    data = dashboard.snapshot(local.state)
    assert data["projects"][0]["status"] == 2
    assert "транспорт не проверен" in dashboard.render(data)
