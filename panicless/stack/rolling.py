"""Stage, verify, drain and retire only gateways owned by this installation."""

from .compose import Deployment
from .engine import Engine, verify_images
from .settings import SetupError, encode, save_file


def rebind(before: Deployment, after: Deployment):
    return any(
        old.get("relay") != new.get("relay")
        for old, new in ((before.images, after.images), (before.builds, after.builds))
    )


def available(before, after):
    return before.routed and not rebind(before, after)


def replaced(before, after):
    return any(
        old["gateway"] != new["gateway"]
        for old, new in ((before.images, after.images), (before.builds, after.builds))
    )


def changed(before, after):
    return [i for i in sorted(after.config.listeners) if before.lane(i) != after.lane(i)]


def validate(before, after):
    if before.crs != after.crs and not replaced(before, after):
        raise ValueError("An unchanged gateway cannot advertise another CRS")
    if not available(before, after):
        return
    required = [
        i
        for i in sorted(after.config.listeners)
        if replaced(before, after) or before.policy(i) != after.policy(i)
    ]
    if required != changed(before, after):
        raise ValueError("An active gateway cannot be replaced in place")


def start(engine, target, services, *, preserve=False):
    if services:
        engine.invoke(
            target,
            "up",
            "--wait",
            "--wait-timeout",
            "75",
            "--no-build",
            "--pull",
            "never",
            "--no-deps",
            *(["--no-recreate"] if preserve else []),
            *services,
            timeout=120,
        )


def select(
    engine: Engine, before: Deployment, after: Deployment, *, recovering=False, confirm=None
):
    """Repeatable from either side of every per-ingress switch. Caller owns the lock."""
    validate(before, after)
    verify_images(engine, after)
    staged = changed(before, after)
    # A mode choice for one ingress never depends on switching a second ingress.
    entries = staged if before.policies != after.policies else sorted(after.config.listeners)
    lost = []
    # An unexpected selection must be caught before Compose touches either lane.
    for ingress in entries:
        actual = engine.relay(before, ingress, "current")
        if actual != before.lane(ingress) and not (recovering and actual == after.lane(ingress)):
            raise SetupError("Положение входа отличается от журнала.")
        source = before if actual == before.lane(ingress) else after
        if not engine.owned(source, "gateway", ingress):
            if not (
                recovering
                and ingress in staged
                and actual == before.lane(ingress)
                and engine.owned(before, "gateway", ingress, exited=True)
            ):
                raise SetupError("Не удалось подтвердить исходный шлюз.")
            lost.append(ingress)
    if staged:
        # --no-deps prevents Compose from following links to the shop, monitor or
        # listener. During recovery the desired worker may already be serving.
        start(engine, after, [after.gateway(i) for i in staged], preserve=recovering)
    for ingress in entries:
        if not engine.owned(after, "gateway", ingress):
            raise SetupError("Не удалось подтвердить шлюз этой установки.")
        current = engine.relay(after, ingress, "current")
        if current != before.lane(ingress) and not (recovering and current == after.lane(ingress)):
            raise SetupError("Положение входа отличается от журнала.")
        if engine.relay(after, ingress, "probe", after.lane(ingress)) != "ok":
            raise SetupError("Новый шлюз не прошёл контрольную проверку.")

    for ingress in lost:
        # Only the already-selected candidate in a recovery journal may be
        # detached. A silent worker, a missing ID or a failed check is insufficient.
        if (
            not engine.owned(before, "gateway", ingress, exited=True)
            or engine.relay(after, ingress, "rescue", before.lane(ingress), after.lane(ingress))
            != "ok"
        ):
            raise SetupError("Не подтверждена остановка выбранного шлюза.")

    if after.images["observer"] != before.images["observer"]:
        # At most one writer may mount a profile. Its socket stays in the relay,
        # so a bounded kernel queue can absorb events while the owner changes.
        start(engine, after, ["observer-" + i for i in entries])

    for ingress in staged:
        current = engine.relay(after, ingress, "current")
        origin, target = before.lane(ingress), after.lane(ingress)
        if recovering and current == target:
            continue
        if confirm is not None:
            confirm()
        # Shadow counts must never become immediate restrictions on approval.
        action = "move" if before.policy(ingress) == after.policy(ingress) else "policy"
        if current != origin or engine.relay(after, ingress, action, origin, target) != "ok":
            raise SetupError("Шлюз ещё занят или передача состояния не подтверждена.")
    save_file(engine.site.data / "running.json", encode(after.model_dump()))
    return lost


def retire(engine, before, after):
    staged = changed(before, after)
    if not staged:
        return
    for ingress in staged:
        if engine.relay(after, ingress, "current") != after.lane(ingress):
            raise SetupError("Остановка старого шлюза отложена.")
    # Only the previous lane, never the active relay, application, or data volumes.
    engine.invoke(
        before,
        "rm",
        "--stop",
        "--force",
        *(before.gateway(i) for i in staged),
        timeout=90,
    )
