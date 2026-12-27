"""Assemble minimal, content-addressed image contexts from the distribution only."""

import json
from hashlib import sha256
from pathlib import Path

from ..sdk import HEADERS
from .mode import declarations
from .routes import CONTROL
from .settings import Installation, SetupError

CORE = Path(__file__).resolve().parents[1]
ASSETS = CORE / "data/gateway"
if not ASSETS.is_dir():
    ASSETS = CORE.parent / "examples/myshop/live"
PUBLIC = ("index.html", "shop.css", "shop.js", "simple.css", "simple.LICENSE.txt")
type Context = dict[str, bytes]

SHOP_ROUTES = {
    "GET:/": "home",
    "GET:/index.html": "home",
    "GET:/api/products": "catalog",
    "GET:/api/me": "session",
    "POST:/api/login": "login",
    "POST:/api/logout": "logout",
    "GET:/api/orders": "orders",
    "POST:/api/orders": "checkout",
    "GET:/api/orders/export": "export",
    "GET:/shop.css": "skip",
    "GET:/shop.js": "skip",
    "GET:/simple.css": "skip",
    "GET:/favicon.ico": "skip",
}


def asset(name: str) -> bytes:
    return (ASSETS / name).read_bytes()


def shop() -> Context:
    # The installed app only needs the public shop. Lab-only modules and their
    # context preparation must not force a restart of a running in-memory shop.
    base, marker, lab = asset("Dockerfile").partition(b"COPY control.py ")
    _, user, runtime = lab.partition(b"USER 10001:10001")
    if not marker or not user:
        raise SetupError("Проверьте шаблон сборки учебного магазина.")
    recipe = base + b"COPY shop.py ./\nCOPY public/ public/\n" + user + runtime
    return {
        "Dockerfile": recipe,
        "shop.py": asset("shop.py"),
        "requirements.txt": asset("requirements.txt"),
        **{"public/" + p: asset("public/" + p) for p in PUBLIC},
    }


def observer() -> Context:
    files = [
        "inputs.py",
        "models.py",
        "page.py",
        *["stream/" + p.name for p in (CORE / "stream").glob("*.py")],
    ]
    return {
        "Dockerfile": asset("traffic/Dockerfile"),
        "examples/myshop/live/requirements.txt": asset("requirements.txt"),
        "examples/myshop/live/traffic/service.py": asset("traffic/service.py"),
        **{"panicless/" + name: (CORE / name).read_bytes() for name in files},
    }


def canary(config: Installation) -> str:
    return "/api/control" if config.application.example == "myshop" else CONTROL


def edge_config(config: Installation) -> bytes:
    routes = dict(SHOP_ROUTES) if config.application.example else {"GET:/": "home"}
    routes.update({r.key: r.slot for r in config.bindings.routes})
    routes["GET:" + canary(config)] = "skip"
    routes["GET:" + config.application.health] = "pulse"
    lines = "\n".join(f'    "~^{k.replace(".", "[.]")}$" {v};' for k, v in sorted(routes.items()))
    return (
        r"""
error_log /dev/stderr crit;
js_import protection from /etc/nginx/myshop-export.js;
js_import controller from /etc/nginx/controller.js;
js_shared_dict_zone zone=pl_limits:2M timeout=30s evict;
js_var $pl_mark "0.0.u.0";
js_var $pl_would 0;
js_set $pl_sample controller.sample;
js_shared_dict_zone zone=myshop_exports:1M timeout=30s evict;
js_shared_dict_zone zone=myshop_orders:1M timeout=30s evict;
js_shared_dict_zone zone=myshop_frames:64k type=number;
js_var $myshop_order_key "";
js_var $myshop_paused 0;
js_set $serial protection.sequence;
js_set $switches protection.pulse;
proxy_hide_header X-Panicless-Action;
proxy_hide_header X-Panicless-Role;
proxy_hide_header X-Panicless-Decision;
proxy_hide_header X-Panicless-Ref;
proxy_hide_header X-Panicless-Guard;
proxy_hide_header X-Panicless-Proxy;
proxy_hide_header X-Panicless-Proof;
proxy_hide_header X-Panicless-Upstream;
add_header X-Panicless-Upstream $application_response always;
proxy_hide_header X-Content-Type-Options;
add_header X-Content-Type-Options nosniff always;
add_header X-Panicless-Proxy "modsecurity-crs/4.32.0" always;

# A single harmless reserved test route. Only a local 403 can echo the nonce.
map "$request_method:$uri:$status:$upstream_status:$http_x_panicless_operation" $verified {
    default "";
    "~^GET:__CONTROL__:403::[a-f0-9]{32}$" $http_x_panicless_operation;
}
add_header X-Panicless-Proof $verified always;
proxy_hide_header X-Panicless-Blocked-Operation;
add_header X-Panicless-Blocked-Operation $verified always;
map "$request_method:$uri" $category {
    default other;
__ROUTES__
}
map "$category:$myshop_paused" $event {
    "pulse:0" $switches;
    default $category;
    "export:1" cooldown;
    "orders:1" listwait;
    "checkout:1" cartwait;
}
map $category $send_event {
    default 1;
    skip 0;
}
map $upstream_status $application_response {
    default 0;
    "~^[1-5][0-9][0-9]$" 1;
}
log_format safe_stream escape=json
   'v2|$event|$status|$application_response|$request_time|$serial;$pl_sample';
access_log syslog:server=unix:/run/panicless/events.sock,tag=panicless,nohostname
    safe_stream if=$send_event;
""".replace("__CONTROL__", canary(config)).replace("__ROUTES__", lines)
    ).encode()


def gateway(config: Installation) -> Context:
    source = asset("waf/Dockerfile").decode()
    recipe, marker, _ = source.partition("ENV MYSHOP_EXPORT_GUARD=")
    if not marker:
        raise SetupError("Проверьте версию шаблонов прокси.")
    recipe += (
        "COPY controller.js /etc/nginx/controller.js\n"
        "RUN sed -i '1i env PANICLESS_MODE;\\nenv PANICLESS_LIMITS;' "
        "/etc/nginx/templates/nginx.conf.template\n"
    )
    controller = (
        (CORE / "stack/controller.js")
        .read_text()
        .replace(
            "__PANICLESS_DECLARATIONS__", json.dumps(declarations(config), separators=(",", ":"))
        )
    )
    # Serve storefront assets from the origin. No embedded shop code on a customer's path.
    return {
        "Dockerfile": (recipe + "USER nginx\n").encode(),
        "export.js": asset("waf/export.js"),
        "controller.js": controller.encode(),
        "logging.conf.template": edge_config(config),
        "cors.conf.template": asset("waf/cors.conf.template").replace(
            b"protection.", b"controller."
        )
        + b"\n"
        + b"".join(f'proxy_set_header {name} "";\n'.encode() for name in HEADERS),
        "controls.conf": (
            f'SecRule REQUEST_URI "@streq {canary(config)}" '
            '"id:10051,phase:1,t:none,deny,status:403,nolog"\n'
        ).encode(),
    }


def contexts(config: Installation) -> dict[str, Context]:
    payload = {"gateway": gateway(config), "observer": observer()}
    if config.application.example:
        payload["app"] = shop()
    return payload


def tag(context: Context) -> str:
    h = sha256()
    for path, data in sorted(context.items()):
        h.update(path.encode() + b"\0" + sha256(data).digest())
    return h.hexdigest()
