"""Measure one benign operation at both proxy listeners, without running Panicless."""

import json
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from check_shop import connection

COUNTER = Path("/tmp/control-ids")


def received():
    return COUNTER.read_text().splitlines() if COUNTER.exists() else []


def measure(reference):
    operation = uuid4().hex
    before = received()
    with closing(connection(reference=reference)) as client:
        client.request("GET", "/api/control", headers={"X-Panicless-Operation": operation})
        response = client.getresponse()
        data = response.read()
        if response.headers.get("X-Panicless-Proxy") != "modsecurity-crs/4.32.0":
            raise ValueError("Missing proxy marker")
    blocked = response.headers.get("X-Panicless-Blocked-Operation")
    if blocked != (operation if response.status == 403 else None):
        raise ValueError("Unconfirmed proxy decision")
    after = received()
    if response.status == 200 and (
        json.loads(data) != {"received": operation} or after != [*before, operation]
    ):
        raise ValueError("Application did not handle exactly one operation")
    if response.status == 403 and (
        after != before or "X-Decision" in response.headers or "X-Evidence-ID" in response.headers
    ):
        raise ValueError("Blocked operation reached application")
    return {"id": operation, "status": response.status, "before": len(before), "after": len(after)}


def measure_all():
    return [measure(reference) for reference in (True, False, True)]


if __name__ == "__main__":
    print(json.dumps(measure_all()))
