"""Capture serving checkpoints and hydrate a new, stopped installation.

Only exact, owner-labelled Docker volumes are allowed. The helper is the verified
collector image, with no network or access to Docker or the host filesystem.
"""

from hashlib import sha256

from ..inputs import CONFIG_LIMIT, present, read_input, unique_json
from ..stream.checkpoint import LIMIT, decode
from .compose import image_name
from .settings import SetupError, encode, fingerprint, private_dir, save_file

READ = """from pathlib import Path
import sys
from panicless.inputs import read_input
from panicless.stream.checkpoint import LIMIT
sys.stdout.buffer.write(read_input(Path("/state/profile.json"), LIMIT))"""
WRITE = """from pathlib import Path
import sys
from panicless.inputs import present, read_input, unique_json
from panicless.stream.model import State
from panicless.stream.checkpoint import LIMIT, owner, save
data=sys.stdin.buffer.read(LIMIT+1)
if len(data)>LIMIT: raise ValueError()
state=State.model_validate(unique_json(data))
if state.scope!=sys.argv[1]: raise ValueError()
with owner(Path("/state")) as path:
    if present(path):
        if read_input(path,LIMIT)!=data: raise ValueError()
    else: save(path,data)
    sys.stdout.buffer.write(read_input(path,LIMIT))"""


def key(active, ingress):
    return "profile-" + active.scope(ingress)[-20:]


def identify(engine, active, ingress):
    site = engine.site
    sig = active.builds["observer"]
    if active.config != site.config or engine.label(image_name("observer", sig)) != (
        active.images["observer"],
        sig,
    ):
        raise SetupError("Не подтверждён локальный образ наблюдателя.")
    short = key(active, ingress)
    name = site.project + "_" + short
    template = (
        '{{.Driver}} {{.Scope}} {{index .Labels "com.docker.compose.project"}} '
        '{{index .Labels "com.docker.compose.volume"}} '
        '{{index .Labels "io.panicless.instance"}} {{json .Options}}'
    )
    seen = engine.run("volume", "inspect", "--format", template, name)
    expected = f"local local {site.project} {short} {site.config.instance} "
    if seen not in (expected + "null", expected + "{}"):
        raise SetupError("Не подтверждено владение томом профиля.")
    return name


def transfer(engine, active, ingress, *, data=None):
    if ingress not in active.config.listeners:
        raise ValueError("Unexpected ingress")
    name = identify(engine, active, ingress)
    mount = f"type=volume,source={name},target=/state,volume-nocopy"
    result = engine.run(
        "run",
        "--rm",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=24",
        "--memory=128m",
        "--cpus=1",
        "--user=10001:101",
        "--log-driver=none",
        "--mount",
        mount + (",readonly" if data is None else ""),
        "--entrypoint",
        "python",
        "-i",
        "sha256:" + active.images["observer"],
        "-B",
        "-c",
        READ if data is None else WRITE,
        active.scope(ingress),
        data=data,
    ).encode()
    if not result or len(result) > LIMIT or data is not None and result != data:
        raise SetupError("Не удалось сверить записанный профиль.")
    try:
        decode(result, active.scope(ingress))
    except ValueError as exc:
        raise SetupError("Не удалось подтвердить профиль развёртывания.") from exc
    return result


def stage(site, active, profiles: dict[str, bytes]):
    folder = private_dir(site.data / "restore-profiles")
    refs = {}
    for ingress, data in profiles.items():
        name = ingress + ".json"
        save_file(folder / name, data, create=True)
        refs[ingress] = sha256(data).hexdigest()
    data = encode(
        {"scopes": fingerprint([active.scope(k) for k in sorted(profiles)]), "digests": refs}
    )
    save_file(site.data / "restore-pending.json", data, create=True)


def awaiting_hydration(site):
    """Until the profile handoff finishes, only explicit up may start containers."""
    return present(site.data / "restore-pending.json") or (
        present(site.data / "restore-profiles")
        and not present(site.data / "profiles-restored.json")
    )


def hydrate(engine, active):
    """Retry-safe. Never write into a running collector or replace a differing profile."""
    site = engine.site
    pending = site.data / "restore-pending.json"
    if not present(pending):
        if awaiting_hydration(site):
            raise SetupError("Не найдено подтверждение восстановления профилей.")
        return
    folder = private_dir(site.data / "restore-profiles")
    index = unique_json(read_input(pending, CONFIG_LIMIT))
    keys = sorted(site.config.listeners)
    expected = fingerprint([active.scope(k) for k in keys])
    if (
        not isinstance(index, dict)
        or index.get("scopes") != expected
        or not isinstance(index.get("digests"), dict)
        or sorted(index["digests"]) != keys
    ):
        raise SetupError("После восстановления изменена привязка. Проверьте копию.")
    payload = {}
    services = []
    for k in keys:
        data = read_input(folder / (k + ".json"), LIMIT)
        if sha256(data).hexdigest() != index["digests"][k]:
            raise SetupError("Нарушена целостность копии профиля.")
        try:
            decode(data, active.scope(k))
        except ValueError as exc:
            raise SetupError("Сохранённый профиль не соответствует установке.") from exc
        payload[k] = data
        services.append("observer-" + k)
    signature = active.builds["observer"]
    if engine.label(image_name("observer", signature)) != (active.images["observer"], signature):
        raise SetupError("Нет проверенного образа наблюдателя.")
    for name in services:
        if engine.invoke(active, "ps", "--quiet", name):
            raise SetupError("Восстановление возможно только до первого запуска.")
    engine.invoke(active, "create", "--no-build", "--pull", "never", *services, timeout=90)
    for k in keys:
        transfer(engine, active, k, data=payload[k])
    pending.rename(site.data / "profiles-restored.json")
