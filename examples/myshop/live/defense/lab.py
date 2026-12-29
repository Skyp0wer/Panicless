"""Use only running MyShop images and a fresh, disposable loopback network per build."""

import re
import subprocess
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from .. import isolated
from ..gateway import compose
from .evidence import reconcile

HERE = Path(__file__).resolve().parent
# Exclude only the audit directives. The lab records additional evidence in tmpfs.
POLICY = r"""
set -eu
cd /etc/modsecurity.d
grep -qx 'SecRuleEngine On' modsecurity.conf
grep -qix 'SecRequestBodyAccess On' modsecurity.conf
grep '^SecAuditEngine ' modsecurity.conf
grep -v '^SecAudit' modsecurity.conf | sha256sum
sha256sum /etc/nginx/myshop-export.js /etc/nginx/includes/cors.conf /etc/nginx/myshop/shop.js
printf '%s|%s' "$MYSHOP_EXPORT_GUARD" "$MYSHOP_ORDER_GUARD" | sha256sum
sha256sum setup.conf modsecurity-override.conf unicode.mapping owasp-crs/crs-setup.conf \
 owasp-crs/plugins/*.conf owasp-crs/rules/*.conf owasp-crs/rules/*.data
"""


def checked(process):
    if process.returncode:
        raise isolated.CommandFailed("MyShop container command failed")
    return process.stdout


def running_image(command, service: str) -> str:
    """Compare the deployed manifest, even after BuildKit replaced a tag's attestation."""
    cid = checked(command("ps", "-q", service)).strip()
    if not re.fullmatch("[a-f0-9]{64}", cid):
        raise ValueError("Expected exactly one running local service")
    # The classic engine has no manifest descriptor. Its deployed image ID is stable.
    template = "{{with .ImageManifestDescriptor}}{{.Digest}}{{else}}{{.Image}}{{end}}"
    proc = subprocess.run(
        ["docker", "inspect", "--type", "container", "--format", template, cid],
        capture_output=True,
        text=True,
        timeout=10,
    )
    image = checked(proc).strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise ValueError("Cannot identify the running image")
    return image.removeprefix("sha256:")


def snapshot(command, *, audit: str) -> dict:
    images = {name: running_image(command, name) for name in ("shop", "waf")}
    lines = checked(command("exec", "-T", "waf", "sh", "-c", POLICY)).splitlines()
    if (
        len(lines) < 6
        or lines[0] != f"SecAuditEngine {audit}"
        or any(not re.fullmatch(r"[a-f0-9]{64}  .+", s) for s in lines[1:])
    ):
        raise ValueError("Cannot establish the MyShop policy")
    return {
        "images": images,
        "policy_sha256": sha256("\n".join(lines[1:]).encode()).hexdigest(),
    }


def reference() -> dict:
    return snapshot(compose, audit="Off")


@contextmanager
def temporary_shop():
    project = "panicless-defense-" + uuid4().hex[:12]

    def command(*args):
        return subprocess.run(
            [*isolated.command(project, ["-f", str(HERE / "compose.yaml")]), *args],
            cwd=HERE,
            env=isolated.environment(),
            capture_output=True,
            text=True,
            timeout=140,
        )

    try:
        checked(command("up", "-d", "--no-build", "waf"))
        yield command
    finally:
        checked(command("down", "--timeout", "2"))


def run_lab(build: str, expected: dict):
    if build not in ("A", "B", "C"):
        raise ValueError("Unknown MyShop build")
    with temporary_shop() as command:

        def read(name):
            return checked(command("exec", "-T", "waf", "cat", "/tmp/" + name))

        raw = checked(command("exec", "-T", "shop", "python", "-B", "workload.py", build))
        if snapshot(command, audit="On") != expected:
            raise ValueError("Different lab images or filtering policy")
        return reconcile(
            build, raw, read("defense.trace"), read("defense.audit"), read("shop-controls.jsonl")
        )
