"""Owned rollouts, independent decisions, collector outage, replay and delayed CI."""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from installer_check import command, request, require
from integrations.harness import fixture, raw

from panicless.stack import demo_checks, rollout, watch
from panicless.stack.engine import Engine, receipt
from panicless.stack.settings import Site


def reference(n, build):
    return ["deploy", "--sequence", str(n), "--deployment", "release-" + str(n), "--build", build]


def lost_confirmation(site):
    """Simulate losing the final response after a real logout on this installation."""
    original = demo_checks.request
    observed = []

    def interrupted(port, path, **kwargs):
        response = original(port, path, **kwargs)
        if path == "/api/logout":
            observed.append(response[0])
            raise ValueError("Simulated lost confirmation")
        return response

    with site.lock(), patch.object(demo_checks, "request", interrupted):
        before = receipt(site)
        failed = watch.tick(site)
        require(
            observed == [200]
            and failed["active"]["service"] == ["pending", "unavailable"]
            and not failed["processed"]
            and failed["pending"] == 1
            and receipt(site) == before
            and rollout.latest(site) is None
            and not watch.rejected(site),
            "An unconfirmed check must roll back and retain the original job",
        )


def shop():
    with TemporaryDirectory(prefix="panicless-lifecycle-") as work:
        d = Path(work)
        command(d, "init", "--example", "myshop", "--yes")
        site = Site(d / "panicless.json")
        engine = Engine(site)
        try:
            command(d, "up")
            command(d, *reference(1, "C1"), "--queue")
            lost_confirmation(site)
            first = command(d, "watch", "--once")
            require(
                first["processed"] == 1 and first["deployment"] == "release-1", "Queue was ignored"
            )
            again = command(d, *reference(1, "C1"))
            require(
                again["roles_passed"] == 2 and again["revision"] == 1 and not again["changed"],
                "Repeated job changed the history",
            )
            before = receipt(site)
            port = again["listeners"][0]["ports"]["gateway"]
            for _ in range(20):
                request(port, "/api/products", 200)
            require(command(d, "status")["listeners"][0]["groups"] >= 1, "No profile before switch")
            second = command(d, *reference(2, "C2"))
            after = receipt(site)
            require(
                before.scope("web") != after.scope("web") and second["changed"],
                "Learned traffic crossed a release boundary",
            )
            require(command(d, "status")["listeners"][0]["groups"] == 0, "Inherited old profile")
            command(d, *reference(1, "C1"), expected=2)
            require(receipt(site) == after, "Late evidence reconfigured the proxy")
            third = command(d, *reference(3, "C1"))
            require(third["rollback_to"] == "release-1", "No rollback lineage")
            active = receipt(site)
            port = third["listeners"][0]["ports"]["gateway"]
            # Stop only the collector of this disposable, freshly-created installation.
            engine.invoke(active, "stop", "observer-web")
            failed = command(d, "watch", "--once", expected=2)
            require("events" in failed["active"]["web"], "No notice about lost telemetry")
            http, _, _ = raw(port, "GET", "/api/products")
            require(http == 200, "Collector failure blocked the shop")
            cold = command(d, "doctor", expected=2)["listeners"][0]
            require(
                cold["control"] and cold["application"] and not cold["events"],
                "Incorrect health indicators",
            )
            restored = command(d, "watch", "--once", "--repair")
            require(restored["repaired"] and not restored["active"]["web"], "Repair failed")
            journal = command(d, "journal")
            events = [n["state"] for n in journal["notices"] if n["flag"] == "events"]
            require(
                events == ["open", "resolved"] and journal["recent"], "Unexpected incident history"
            )
            command(d, "down")
            stopped = command(d, "watch", "--once", "--repair", expected=2)
            require(
                "stopped" in stopped["active"]["service"] and not stopped["repaired"],
                "Owner's shutdown was ignored",
            )
            return dict(
                deployments=3,
                checks=6,
                replayed=True,
                retried_after_simulated_loss=True,
                rollback_to=third["rollback_to"],
                late_ignored=True,
                isolated_profiles=True,
                served_during_gap=True,
                waf_during_gap=True,
                observer=events,
                stopped=True,
            )
        finally:
            command(d, "down", "--purge")


def native():
    with fixture("booking") as app:
        for role, code in (("viewer", 403), ("operator", 200)):
            app.login(role)
            app.req("/reservations/export", code)
        decisions = app.rows("decisions")
        directory = app.directory / "ci"
        directory.mkdir()
        binding = dict(
            project="booking",
            environment="local",
            source="urn:example:booking:ci",
            profiles=["web"],
            package="example/export-access@0.1.0",
            binding_revision=3,
            requirement="export.restricted.v1",
            tests={
                "without_permission": "booking.export.viewer",
                "with_permission": "booking.export.operator",
            },
        )
        file = app.directory / "project.json"
        file.write_text(json.dumps(binding))
        release = dict(
            project="booking",
            environment="local",
            profiles=["web"],
            deployment="release-1",
            build="build-1",
            sequence=1,
            state="completed",
            transport={"web": "local-http"},
        )
        (directory / "release.json").write_text(json.dumps(release))
        events = []
        for row in decisions:
            case = "with_permission" if row["role"] == "operator" else "without_permission"
            fields = {
                k: binding[k]
                for k in ("project", "environment", "package", "binding_revision", "requirement")
            }
            fields.update(
                deployment="release-1",
                build="build-1",
                run_id="run-1",
                attempt=1,
                subject="authenticated",
                ingress="web",
                case=case,
                test_id=binding["tests"][case],
                outcome="passed",
                observed_decision=row["decision"],
                evidence_ref="app:" + row["ref"],
            )
            event = dict(
                specversion="1.0",
                id=row["ref"],
                source=binding["source"],
                type="org.example.panicless.check.observed.v1",
                datacontenttype="application/json",
                time=datetime.now(UTC).isoformat(),
                data=fields,
            )
            events.append(json.dumps(event) + "\n")
        require(len(events) == 2, "Missing application decision")
        (directory / "checks.jsonl").write_text(events[0])
        (directory / "junit-web.xml").write_text(
            '<testsuite><testcase name="booking.export.viewer">'
            "<system-out>private-ci-marker</system-out></testcase></testsuite>"
        )
        deploy = ["deploy", "--project-file", str(file), "--release", str(directory)]
        partial = app.cli(*deploy, expected=2)
        require(partial["missing"] == 1 and partial["roles_passed"] == 1, "Missing test counted")
        (directory / "checks.jsonl").write_text(events[1])
        app.cli(*deploy, "--queue")
        complete = app.cli("watch", "--cycles", "2", "--interval", "1")
        require(complete["cycles"] == 2 and complete["pending"] == 0, "Queue not drained")
        current = app.cli(*deploy)
        require(current["roles_passed"] == 2 and current["revision"] == 2, "Late test not merged")
        for path in app.engine.site.data.rglob("*"):
            if path.is_file():
                require(b"private-ci-marker" not in path.read_bytes(), "Private JUnit leaked")
        return dict(
            decisions=len(decisions),
            first_missing=partial["missing"],
            revision=current["revision"],
            late_merged=True,
            sanitized=True,
        )


if __name__ == "__main__":
    print(json.dumps(dict(ok=True, myshop=shop(), booking=native()), indent=2))
