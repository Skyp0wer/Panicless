"""Generate declarative integration material from the local installation."""

from hashlib import sha256
from pathlib import Path

from .bundle import CORE
from .settings import SetupError, fingerprint, save_file


def write_sdk(language: str, path: Path) -> dict:
    if language == "node":
        source = CORE / "data/sdk/panicless.mjs"
        if not source.is_file():
            source = CORE.parent / "examples/integrations/node/panicless.mjs"
    elif language == "python":
        source = CORE / "sdk.py"
    else:
        raise SetupError("Неизвестный адаптер.")
    raw = source.read_bytes()
    save_file(path, raw, create=True)
    return dict(ok=True, kind="sdk", language=language, sha256=sha256(raw).hexdigest())


def nginx(engine, running, ingress: str, *, shared=False, keepalive=False):
    if running.config != engine.site.config or ingress not in running.config.listeners:
        raise SetupError("Проверьте вход и примените настройки через up.")
    if keepalive and not running.routed:
        raise SetupError("Для пула соединений нужен постоянный вход. Сначала проверьте миграцию.")
    assigned = engine.ports(running, ingress).get("gateway")
    if assigned is None:
        raise SetupError("Вход не найден. Выполните panicless doctor.")
    port = 8080 if shared else assigned
    address = f"127.0.0.1:{port}"
    result = dict(
        ok=True,
        kind="proxy",
        ingress=ingress,
        dynamic_port=not shared and not running.config.listeners[ingress].port,
    )
    if shared:
        # New gateways occupy alternating slots. Only the relay owns the stable address.
        result["network_service"] = ("relay-" if running.routed else "gateway-") + ingress

    upstream = address
    extra = ""
    if keepalive:
        # A separate name for each installation, entrance and binding. A gateway
        # handover keeps the binding, so the outside proxy can stay running.
        key = fingerprint([running.config.instance, ingress, shared, port])[:16]
        upstream = f"panicless_{ingress}_{key}.invalid"
        # Retire an idle connection well before the gateway's own time/usage limits.
        result["upstream"] = f"""upstream {upstream} {{
    server {address};
    keepalive 8;
    keepalive_requests 16;
    keepalive_timeout 1s;
    keepalive_time 2s;
}}
"""
        extra = """    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Upgrade "";
"""
    result["nginx"] = f"""# Panicless · {ingress}
location / {{
    proxy_pass http://{upstream};
{extra}    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Real-IP "";
    proxy_set_header Forwarded "";
    proxy_next_upstream off;
    proxy_cache off;
}}
"""
    return result
