"""Human decisions never replace a clean successor release."""

import json
from pathlib import Path

import pytest

from panicless import __main__ as command
from panicless.decisions import Annotation, annotate, reviews
from panicless.history import check_release
from panicless.workspace import Grant, database, lookup

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
ADMIN = Grant(role="owner", actor="ops", project="myshop", environment="staging")
DEV = ADMIN.model_copy(update={"role": "developer", "actor": "dev"})
READER = DEV.model_copy(update={"role": "viewer", "actor": "reader"})


def release(state, build):
    return check_release(
        project=SHOP / "project.json",
        package=ROOT / "packages/export-access/package.json",
        release=SHOP / build,
        state=state,
    )


def test_review_does_not_close_or_change_evidence(tmp_path):
    b = release(tmp_path, "B")
    episode = b["episodes"][0]["id"]
    note = Annotation(episode=episode, decision="patch-ready", reason="code", ticket="TEST-3")
    with database(tmp_path, write=True) as db:
        with pytest.raises(PermissionError):
            annotate(db, READER, note)
        with pytest.raises(ValueError):
            annotate(db, DEV.model_copy(update={"environment": "prod"}), note)
        assert annotate(db, DEV, note) == {"id": 1, "changed": True}
        assert annotate(db, DEV, note) == {"id": 1, "changed": False}
        exception = Annotation(
            episode=episode, decision="false-positive", reason="mapping", review_days=10
        )
        with pytest.raises(PermissionError):
            annotate(db, DEV, exception)
        with pytest.raises(ValueError):
            annotate(db, ADMIN, exception)  # expected revision is not current
        exception.previous = 1
        assert annotate(db, ADMIN, exception)["id"] == 2
        latest, earlier = reviews(db, lookup(db, ADMIN))
        assert latest["expires"] - latest["at"] == 10 * 86400
        assert earlier["actor"] == "dev"
    assert release(tmp_path, "B") == b
    c = release(tmp_path, "C")
    assert c["episodes"][0]["closed_in"] == c["deployment"]
    with pytest.raises(ValueError), database(tmp_path, write=True) as db:
        annotate(db, ADMIN, note.model_copy(update={"previous": 2}))


@pytest.mark.parametrize("ticket", ["https://url", "x", "PRIVATE TOKEN", "42", "REVIEW-0"])
def test_no_free_text_tickets_or_permanent_exceptions(ticket):
    with pytest.raises(ValueError):
        Annotation(episode=1, decision="investigate", reason="check", ticket=ticket)
    with pytest.raises(ValueError):
        Annotation(episode=1, decision="accepted-risk", reason="policy")


def test_operator_cli_is_scoped_and_repeatable(tmp_path, monkeypatch, capsys):
    release(tmp_path, "B")
    args = ["review", "--episode", "1", "--decision", "investigate", "--reason", "permissions"]
    for first in [True, False]:
        monkeypatch.setattr(
            "sys.argv",
            [
                "panicless",
                *args,
                "--state",
                str(tmp_path),
                "--project",
                "myshop",
                "--environment",
                "staging",
            ],
        )
        assert command.main() == 0
        assert json.loads(capsys.readouterr().out)["changed"] is first
