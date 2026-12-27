"""Generate declarative integration material from the local installation."""

from hashlib import sha256
from pathlib import Path

from .bundle import CORE
from .settings import SetupError, save_file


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


def nginx(engine, running, ingress: str, *, shared=False):
    if running.config != engine.site.config or ingress not in running.config.listeners:
        raise SetupError("Проверьте вход и примените настройки через up.")
    assigned = engine.ports(running, ingress).get("gateway")
    if assigned is None:
        raise SetupError("Вход не найден. Выполните panicless doctor.")
    port = 8080 if shared else assigned
    snippet = f"""# Panicless · {ingress}
location / {{
    proxy_pass http://127.0.0.1:{port};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Real-IP "";
    proxy_set_header Forwarded "";
    proxy_next_upstream off;
    proxy_cache off;
}}
"""
    return dict(
        ok=True,
        kind="proxy",
        ingress=ingress,
        nginx=snippet,
        dynamic_port=not shared and not running.config.listeners[ingress].port,
    )
