"""Assemble minimal, content-addressed image contexts from the distribution only."""

import json
from hashlib import sha256
from pathlib import Path

from ..sdk import HEADERS
from .mode import declarations
from .routes import CONTROL
from .settings import Installation, SetupError

CRS = "4.32.0"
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
js_import handoff from /etc/nginx/handoff.js;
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
add_header X-Panicless-Proxy "modsecurity-crs/__CRS__" always;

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
# Only the stable listener has this data path. Local and preflight probes
# cannot interleave with traffic or advance its serial.
map $server_addr $from_listener {
    default 0;
    "unix:/run/slot/traffic.sock" 1;
    "unix:/run/slot/drain.sock" 1;
}
map $category $send_event {
    default $from_listener;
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

# No TCP listener and no proxy_pass. Only the local relay can copy
# short-lived guard counters into an inactive worker.
server {
    listen unix:/run/slot/transfer.sock;
    access_log off;
    modsecurity off;
    client_max_body_size 4m;
    client_body_buffer_size 4m;
    location = / { js_content handoff.transfer; }
    location / { return 404; }
}
""".replace("__CRS__", CRS)
        .replace("__CONTROL__", canary(config))
        .replace("__ROUTES__", lines)
    ).encode()


def gateway(config: Installation) -> Context:
    source = asset("waf/Dockerfile").decode()
    recipe, marker, _ = source.partition("ENV MYSHOP_EXPORT_GUARD=")
    if not marker or f"RUN grep -Fq 'OWASP CRS ver.{CRS}' " not in recipe:
        raise SetupError("Проверьте версию шаблонов прокси.")
    recipe += (
        "COPY controller.js /etc/nginx/controller.js\n"
        "RUN sed -i '1i env PANICLESS_MODE;\\nenv PANICLESS_LIMITS;' "
        "/etc/nginx/templates/nginx.conf.template\n"
    )
    recipe += r"""
# Give a client a short reading pause. Bind this limit to the gateway
# image so an image rollback cannot inherit settings from a newer CLI.
ENV KEEPALIVE_TIMEOUT=3s
COPY handoff.js /etc/nginx/handoff.js
# Compile with the same interpreter as the runtime, including all policy imports.
RUN njs -c 'import handoff from "/etc/nginx/handoff.js"; handoff.transfer;' \
 && njs -c 'import controller from "/etc/nginx/controller.js"; controller.check;'
# Derive both HTTP paths from the same pinned server, including all of
# its upstream and security directives. Only sockets and persistence differ.
RUN mkdir -p /run/slot && touch /run/slot/.owned && chown -R nginx:nginx /run/slot \
 && chmod 750 /run/slot \
 && cd /etc/nginx/templates/conf.d \
 && awk '/^server [{]$/ {seen=1} seen {print} seen && /^}$/ {exit}' default.conf.template \
    > /tmp/single.conf \
 && sed -i -e '/listen .*PORT} default_server;/i\    listen unix:/run/slot/drain.sock;' \
    -e '/listen .*PORT} default_server;/i\    listen unix:/run/slot/check.sock;' \
    -e '/listen .*PORT} default_server;/c\    keepalive_timeout 0;' /tmp/single.conf \
 && test "$(grep -c 'listen ' /tmp/single.conf)" = 2 \
 && grep -q 'include includes/proxy_backend.conf;' /tmp/single.conf \
 && grep -q 'include includes/cors.conf;' /tmp/single.conf \
 && sed -i '/listen .*PORT} default_server;/a\    keepalive_requests 32;' default.conf.template \
 && sed -i '/listen .*PORT} default_server;/a\    keepalive_time 4s;' default.conf.template \
 && sed -i '/listen .*PORT} default_server;/a\    listen unix:/run/slot/probe.sock;' \
 default.conf.template \
 && sed -i '/listen .*PORT} default_server;/a\    listen unix:/run/slot/traffic.sock;' \
 default.conf.template \
 && sed -i 's|listen [$]{|listen 127.0.0.1:${|g' default.conf.template \
 && grep -q 'listen unix:/run/slot/traffic.sock;' default.conf.template \
 && cat /tmp/single.conf >> default.conf.template
"""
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
        "handoff.js": (CORE / "stack/handoff.js").read_bytes(),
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


def relay() -> Context:
    # Keep the listener independent of both upgradable images and all web libraries.
    base = asset("traffic/Dockerfile").split(b"\nFROM ", 1)[1].splitlines()[0]
    return {
        "Dockerfile": b"FROM "
        + base
        + b"""
RUN mkdir -p /run/panicless && chown 10001:101 /run/panicless && chmod 750 /run/panicless
COPY wire.py /opt/panicless/wire.py
COPY connections.py /opt/panicless/connections.py
COPY selector.py /opt/panicless/selector.py
COPY relay.py /relay.py
USER 10001:101
CMD ["python", "-I", "-B", "/relay.py"]
""",
        "relay.py": (CORE / "stack/relay.py").read_bytes(),
        "selector.py": (CORE / "stack/selector.py").read_bytes(),
        "wire.py": (CORE / "stream/wire.py").read_bytes(),
        "connections.py": (CORE / "stream/connections.py").read_bytes(),
    }


def contexts(config: Installation) -> dict[str, Context]:
    payload = {"gateway": gateway(config), "observer": observer(), "relay": relay()}
    if config.application.example:
        payload["app"] = shop()
    return payload


def tag(context: Context) -> str:
    h = sha256()
    for path, data in sorted(context.items()):
        h.update(path.encode() + b"\0" + sha256(data).digest())
    return h.hexdigest()
