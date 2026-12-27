"""Summarize M01–M12 from local evidence for this exact source tree. No publication."""

import argparse
import json
import sys
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from panicless.distribution import statement
from panicless.inputs import present, read_input, unique_json
from panicless.stack.settings import SetupError, encode, save_file

from . import maintenance_check, packages_check, review, source_identity, validation
from .myshop.live.runner import PACKAGE
from .showcase.verify import inventory
from .validation import require

EXPECTED = {
    "M01": "Шесть шагов A → B → C, повтор и запоздалый результат",
    "M02": "36 разных случаев в четырёх сочетаниях проекта и входа",
    "M03": "Нет ложных подтверждений при ошибках, конфликтах и пропусках",
    "M04": "Изоляция проекта, возврат на A и повторный эпизод",
    "M05": "12 совпадений ответа и журнала приложения на A, B и C",
    "M06": "WAF сохраняет запрет без аналитики, счётчик меняется на 1, 0, 1",
    "M07": "Web, изолированный Tor, оба входа и отказ одного из них",
    "M08": "Отчёты без скриптов и внешних зависимостей, локальный режим",
    "M09": "Локальные отчёты без отправки, утечки исходных данных и профилей получателей",
    "M10": "Восстановление, ошибка записи и откат обновлений",
    "M11": "Установка из архива, работа с ограничением ресурсов и независимый разработчик",
    "M12": "Два из трёх за минуту, никто не принял пропуск за успех",
}
MODES = {"check", "demo", "defense", "onion", "both", "traffic", "traffic-onion", "traffic-test"}
ERRORS = (
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    OSError,
    SetupError,
    OverflowError,
)


class Pending(Exception):
    pass


class Evidence:
    def __init__(self, root, artifacts=None):
        self.artifacts = artifacts
        self.root = root.resolve(strict=True)
        self.refs = {}
        self.info = self.json("acceptance.json")
        self.tests = self.json("tests.json")
        info = self.info
        require(info["version"] == review.VERSION)
        require(info["source_sha256"] == source_identity.identity())
        require(info["package_sha256"] == sha256(PACKAGE.read_bytes()).hexdigest())
        require(info["tests_sha256"] == self.refs["tests.json"])
        require(datetime.fromisoformat(info["at"]).tzinfo is not None)
        passed = self.tests["passed"]
        require(
            isinstance(passed, list) and len(set(passed)) == len(passed) == info["tests"]["passed"]
        )
        self.names = {x.split("[", 1)[0].split(".")[-1] for x in passed}
        require(isinstance(info["live"], dict) and set(info["live"]) <= MODES)
        self.common = self.refs.copy()

    def read(self, name):
        path = self.root / name
        require(path.resolve() == path and path.is_relative_to(self.root))
        raw = read_input(path, 4 * 1024 * 1024)
        self.refs[name] = sha256(raw).hexdigest()
        return raw

    def json(self, name):
        return unique_json(self.read(name))

    def cases(self, *names):
        require({"test_" + n for n in names} <= self.names)

    def live(self, *names):
        for name in names:
            if name not in self.info["live"]:
                raise Pending("Ожидается стендовый прогон")
            require(type(self.info["live"][name]) is int and self.info["live"][name] == 0)


def replay(ev):
    ev.cases("six_imports_across_restarts", "release_b_matches_spec")
    rows = ev.info["replay"]
    sequence = [
        ("A", 183, 1, 4, 0, 0),
        ("B", 184, 1, 2, 1, 1),
        ("B", 184, 1, 2, 1, 1),
        ("A", 184, 1, 2, 1, 1),
        ("C", 185, 1, 3, 0, 1),
        ("C-late", 185, 2, 4, 0, 0),
    ]
    for row, (name, number, revision, passed, bad, missing) in zip(rows, sequence, strict=True):
        expected = dict(
            deployment="release-" + str(number),
            revision=revision,
            passed=passed,
            violations=bad,
            missing=missing,
        )
        require(row == expected | {"input": name})
        actual = "B" if number == 184 else name
        report = ev.json("files/myshop/" + actual + "/report.json")
        require(all(report[k] == v for k, v in expected.items()))
    return dict(steps=6, revision=2, confirmed=4)


def portability(ev):
    ids = set(ev.tests["portability"])
    require(ev.info["tests"]["portability"] == len(ids) == 36 and ids <= set(ev.tests["passed"]))
    for entrance in ("web", "onion"):
        for service in ("myshop", "booking"):
            matches = [
                x
                for x in ids
                if x.startswith("tests.test_portability.test_export_access[")
                and f"-{entrance}-{service}-" in x
            ]
            require(len(matches) == 9)
    return dict(combinations=36)


def controlled(ev, key):
    match key:
        case "M01":
            return replay(ev)
        case "M02":
            return portability(ev)
        case "M03":
            ev.cases(
                "failed_without_decision_cannot_prove_a_violation",
                "ambiguous_test_or_outcome_rejected",
                "xml_alone_cannot_confirm_access",
                "empty_suite_and_unrelated_cases_cannot_fill_gaps",
                "cannot_join_different_attempts_to_prove_a_fix",
            )
        case "M04":
            ev.cases(
                "scopes_with_identical_release_ids_are_independent",
                "rollback_restores_service_without_closing_defect",
                "recurrence_after_fix_has_its_own_linked_episode",
                "invalid_profile_build_or_source",
            )
        case "M05":
            ev.live("demo")
            return validation.role_history(ev)
        case "M06":
            ev.live("check", "defense", "traffic-test", "traffic")
            return validation.defense(ev, ev.info)
        case "M07":
            ev.cases(
                "transport_does_not_infer_tls_or_access",
                "correcting_web_leaves_onion_missing",
                "manual_package_update_and_invalid_manifest_leave_previous_report",
            )
            ev.live("check", "onion", "both", "traffic-onion")
            validation.path(ev, "check", {"web"})
            return validation.both_paths(ev)
        case "M08":
            ev.cases(
                "only_local_artifacts_no_client_ip_or_junit_diagnostics",
                "inputs_are_local_regular_files",
            )
            require(inventory(ev.root / "console/site") == ev.info["dashboard"]["sha256"])
            ev.live("traffic-onion")
            example = ev.info["workspace"]
            require(
                example["model"] == "local fixture"
                and example["onion_requests"] == 0
                and example["evidence_unchanged"] is True
            )
            return dict(local_model_fixture=True, external_onion_requests=0)
        case "M09":
            ev.cases(
                "only_local_artifacts_no_client_ip_or_junit_diagnostics",
                "unexpected_identity_or_locator_is_rejected_without_leaking",
                "removed_network_options_cannot_silently_run",
                "help_exposes_local_commands_only",
                "retired_settings_do_not_trigger_network_on_replay",
                "scoped_login_action_and_logout",
                "journal_without_external_delivery",
                "new_backups_skip_retired_state",
                "legacy_snapshot_status_never_becomes_active",
            )
            return dict(local_only=True, tests_verified=True)
        case "M10":
            ev.cases(
                "non_writable_output_returns_technical_error",
                "failed_signature_or_compatibility_leaves_current_policy_untouched",
                "restore_snapshot_replays_the_same_episode_in_a_fresh_directory",
                "atomic_legacy_schema_change_on_success_only",
                "failed_transition_keeps_verified_previous",
                "interrupt_keeps_barrier_until_recovery",
                "restored_reports_reviews_and_learning",
                "incomplete_history_is_never_published",
                "verify_each_release_with_late_events_junit_and_reused_deployment_names",
                "unconfirmed_demo_retries_same_valid_job_after_rollback",
                "installed_dependencies_bound_to_receipt",
                "failed_stop_keeps_transition_recoverable",
                "recover_valid_unversioned_history_and_read_while_wal_is_open",
                "mode_never_starts_an_intentionally_stopped_installation",
                "pending_profiles_never_trigger_repair_before_first_up",
                "unprivileged_images_receive_readable_distribution_only",
                "doctor_only_uses_the_configured_endpoint",
            )
            if (
                not present(ev.root / "maintenance.json")
                or not ev.artifacts
                or not all(ev.artifacts)
            ):
                raise Pending("Нужны maintenance.json, архив и два проверенных wheel")
            archive, wheel, previous = ev.artifacts
            package = packages_check.verify(archive, wheel)
            require(package["source_sha256"] == ev.info["source_sha256"])
            data = ev.json("maintenance.json")
            return maintenance_check.validate(data, package, statement(previous))
        case "M11":
            if "performance" not in ev.info:
                raise Pending("Ожидаются парные замеры с лимитами 2 CPU и 2 ГиБ")
            return validation.performance(ev)
    return dict(file_tests=True) if key != "M12" else {}


def human(args, key):
    if key == "M11":
        if not args.install or not args.archive or not args.wheel:
            raise Pending("Нужны архив, wheel и результат установки независимым разработчиком")
        checked = packages_check.verify(args.archive, args.wheel)
        row = review.check(args.install, args.archive)
        require(
            row["check"] == "M11-install"
            and row["passed"]
            and row["archive"] == checked["archive_sha256"]
        )
        return dict(
            independent_install=row["seconds"],
            form_sha256=row["form_sha256"],
            archive_sha256=checked["archive_sha256"],
            wheel_sha256=checked["wheel_sha256"],
        )
    if key == "M12":
        if not args.phone:
            raise Pending("Ожидаются три независимых чтения на телефоне")
        row = review.check(args.phone)
        require(row["check"] == "M12" and row["passed"])
        return dict(
            qualified=row["qualified"],
            mistaken=row["assumed_success"],
            form_sha256=row["form_sha256"],
        )
    return {}


def evaluate(ev, args):
    items = {}
    for key, expected in EXPECTED.items():
        ev.refs = ev.common.copy()
        row = {"expected": expected, "actual": {}, "status": "passed"}
        issues = []
        for check in (lambda k: controlled(ev, k), lambda k: human(args, k)):
            try:
                row["actual"].update(check(key))
            except Pending as exc:
                if row["status"] != "failed":
                    row["status"] = "pending"
                issues.append(str(exc))
            except ERRORS:
                row["status"] = "failed"
                issues.append("Не прошла сверка результата или свидетельства")
        if issues:
            row["issues"] = issues
        row["evidence_sha256"] = ev.refs
        items[key] = row
    all_passed = (
        type(ev.info["exit"]) is int
        and ev.info["exit"] == 0
        and set(ev.info["live"]) == MODES
        and all(type(code) is int and code == 0 for code in ev.info["live"].values())
        and all(x["status"] == "passed" for x in items.values())
    )
    return dict(
        version=review.VERSION,
        at=ev.info["at"],
        source_sha256=ev.info["source_sha256"],
        package_sha256=ev.info["package_sha256"],
        tests=ev.info["tests"],
        passed=sum(x["status"] == "passed" for x in items.values()),
        criteria_passed=all_passed,
        public_release_authorized=False,
        checks=items,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True, help="Каталог завершённой приёмки")
    for option in ("archive", "wheel", "previous", "phone", "install", "out"):
        parser.add_argument("--" + option, type=Path)
    args = parser.parse_args(argv)
    try:
        summary = evaluate(Evidence(args.run, (args.archive, args.wheel, args.previous)), args)
        if args.out:
            save_file(args.out, encode(summary), create=True)
        print(
            json.dumps(
                {k: v for k, v in summary.items() if k != "checks"}
                | {"checks": {k: x["status"] for k, x in summary["checks"].items()}},
                ensure_ascii=False,
            )
        )
        return 0 if summary["criteria_passed"] else 1
    except ERRORS:
        print("Проверьте версию, файлы приёмки и путь к новому результату.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
