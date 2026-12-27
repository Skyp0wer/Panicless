import traceback

import pytest

from panicless.junit import read_junit


def test_only_bound_names_and_outcomes_are_imported(tmp_path):
    path = tmp_path / "report.xml"
    path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
        <testsuites>
          <testsuite name="PRIVATE">
            <testcase name="viewer" classname="orders.export" observed_decision="allow">
              <failure message="PRIVATE">allow</failure>
              <system-err>PRIVATE</system-err>
            </testcase>
            <testcase name="manager" classname="orders.export">
              <properties><property name="observed_decision" value="deny"/></properties>
              <system-out>PRIVATE</system-out>
            </testcase>
            <testcase name="viewer" classname="other"/>
          </testsuite>
          <testsuite>
            <testcase name="пропуск"><skipped/></testcase>
            <testcase name="broken"><error type="PRIVATE"/></testcase>
          </testsuite>
        </testsuites>"""
    )
    ids = {"orders.export.viewer", "manager", "пропуск", "broken", "missing", "export.viewer"}
    assert read_junit(path, ids) == {
        "orders.export.viewer": "failed",
        "manager": "passed",
        "пропуск": "skipped",
        "broken": "error",
    }


def test_empty_suite_and_unrelated_cases_cannot_fill_gaps(tmp_path):
    path = tmp_path / "empty.xml"
    for body in ("", '<testcase name="test1"/>', '<testcase name="Test"/>'):
        path.write_text(f"<testsuite>{body}</testsuite>")
        assert read_junit(path, {"test"}) == {}


@pytest.mark.parametrize(
    ("body", "ids"),
    [
        ('<testcase name="test" classname="c"/>', {"test", "c.test"}),
        ('<testcase name="test"/><testcase name="test"/>', {"test"}),
        ('<testcase name="test"/><testcase name="test" classname="c"/>', {"test"}),
        ('<testcase name="c.test"/><testcase name="test" classname="c"/>', {"c.test"}),
        ('<testcase name="test"><failure/><skipped/></testcase>', {"test"}),
        ('<testcase name="test"><rerunFailure/></testcase>', {"test"}),
    ],
)
def test_ambiguous_test_or_outcome_rejected(tmp_path, body, ids):
    path = tmp_path / "ambiguous.xml"
    path.write_text(f"<testsuite>{body}</testsuite>")
    with pytest.raises(ValueError):
        read_junit(path, ids)


@pytest.mark.parametrize(
    "xml",
    [
        "",
        "<other/>",
        "<testsuite><testcase/></testsuite>",
        '<testsuites><testcase name="test"/></testsuites>',
        '<testsuite><testcase name="test"><properties><error/></properties></testcase></testsuite>',
        '<testsuite><testcase name="test"/></testsuite><PRIVATE>',
        '<?xml version="1.0" encoding="PRIVATE"?><testsuite/>',
        "<!DOCTYPE testsuite><testsuite/>",
        '<!DOCTYPE testsuite [<!ENTITY PRIVATE "hidden">]><testsuite>&PRIVATE;</testsuite>',
        '<!DOCTYPE testsuite SYSTEM "file:///PRIVATE"><testsuite/>',
    ],
)
def test_invalid_xml_never_exposes_untrusted_content(tmp_path, xml):
    path = tmp_path / "PRIVATE.xml"
    path.write_text(xml)
    with pytest.raises(ValueError) as exc:
        read_junit(path, {"test"})
    assert "PRIVATE" not in "".join(traceback.format_exception(exc.value))


def test_limits_include_ignored_data(tmp_path):
    path = tmp_path / "large.xml"
    for body in (
        " " * (2 * 1024 * 1024),
        "<testsuite>" * 32 + "</testsuite>" * 32,
        '<testcase name="unrelated"/>' * 10_001,
        "<property/>" * 50_000,
    ):
        path.write_text(f"<testsuite>{body}</testsuite>")
        with pytest.raises(ValueError):
            read_junit(path, {"test"})
