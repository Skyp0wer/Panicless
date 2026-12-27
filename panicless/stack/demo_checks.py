"""Fixed role checks only on the bundled C demonstration, with independent app evidence."""

import json
import re
from datetime import UTC, datetime
from http.client import HTTPConnection

from ..models import Event, Observation
from .jobs import Job

AUDIT = """import json,sys
from collections import deque
with open('/tmp/myshop-audit.jsonl') as f:
    rows=[r for r in map(json.loads,deque(f,128)) if r['id']==sys.argv[1]]
assert len(rows)==1
r=rows[0]
print(json.dumps([r['build'],r['ingress'],r['role'],r['decision']]))
"""


def request(port, path, *, role=None, cookie=""):
    headers = {"Cookie": cookie} if cookie else {}
    body = json.dumps({"role": role}) if role else "{}" if path.endswith("logout") else None
    if body:
        headers["Content-Type"] = "application/json"
    client = HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        client.request("POST" if body else "GET", path, body, headers)
        r = client.getresponse()
        payload = r.read(128 * 1024)
        if r.getheader("X-Panicless-Upstream") != "1":
            raise ValueError("No application response")
        return r.status, r.headers, payload
    finally:
        client.close()


def check(engine, deployment, ingress, port, role):
    if (
        deployment.config.application.example != "myshop"
        or engine.ports(deployment, ingress).get("gateway") != port
    ):
        raise ValueError("Only the installed example")
    service = "app-" + ingress
    ident = engine.invoke(deployment, "ps", "--quiet", service)
    template = (
        '{{.Image}} {{index .Config.Labels "com.docker.compose.project"}} '
        '{{index .Config.Labels "com.docker.compose.service"}}'
    )
    if not re.fullmatch(r"[a-f0-9]{64}", ident) or engine.run(
        "inspect", "--type", "container", "--format", template, ident
    ) != (f"sha256:{deployment.images['app']} {engine.site.project} {service}"):
        raise ValueError("Wrong demonstration")
    status, h, body = request(port, "/api/login", role=role)
    cookie = h.get("Set-Cookie", "").split(";", 1)[0]
    if (
        status != 200
        or json.loads(body) != {"role": role}
        or not re.fullmatch(r"myshop_session=[A-Za-z0-9_-]{43}", cookie)
    ):
        raise ValueError("Test role not established")
    try:
        status, h, body = request(port, "/api/orders/export", cookie=cookie)
        decision = {200: "allow", 403: "deny"}.get(status)
        ref = h.get("X-Evidence-Id", "")
        if (
            not decision
            or h.get("X-Decision") != decision
            or not re.fullmatch(r"[a-f0-9]{32}", ref)
            or decision == "allow"
            and not body.startswith(b"id,product_id,quantity,total")
        ):
            raise ValueError("Unconfirmed decision")
        record = engine.run("exec", ident, "python", "-c", AUDIT, ref)
        if json.loads(record) != ["C", ingress, role, decision]:
            raise ValueError("No corroborating record")
        return decision, ref
    finally:
        request(port, "/api/logout", cookie=cookie)


def run_demo(engine, deployment, job: Job, health: dict) -> Job:
    if not job.demo or job.cycle != deployment.cycle or job.events:
        raise ValueError("Unexpected demo job")
    p, r = job.project, job.release
    events = []
    for listener in health["listeners"]:
        ingress = listener["ingress"]
        # A local listener cannot establish an onion service transport.
        if ingress != "web" or not listener["ok"]:
            continue
        for case, role, expected in (
            ("without_permission", "viewer", "deny"),
            ("with_permission", "manager", "allow"),
        ):
            decision, ref = check(engine, deployment, ingress, listener["ports"]["gateway"], role)
            payload = Observation(
                project=p.project,
                environment=p.environment,
                ingress=ingress,
                deployment=r.deployment,
                build=r.build,
                run_id="run-" + str(r.sequence),
                attempt=1,
                requirement=p.requirement,
                package=p.package,
                binding_revision=p.binding_revision,
                case=case,
                test_id=p.tests[case],
                subject="authenticated",
                observed_decision=decision,
                outcome="passed" if decision == expected else "failed",
                evidence_ref="demo:" + ref,
            )
            events.append(
                Event(
                    specversion="1.0",
                    source=p.source,
                    id=ref,
                    type="org.example.panicless.check.observed.v1",
                    time=datetime.now(UTC),
                    datacontenttype="application/json",
                    data=payload,
                )
            )
    return job.model_copy(update={"events": events})
