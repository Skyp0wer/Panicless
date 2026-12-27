"""Synthetic classification exercises. No human acceptance is inferred from this file."""

import json
import re

import pytest

from examples import review


def responses(reports):
    sample = dict(
        seconds=45,
        release=True,
        role_and_ingress=True,
        missing=True,
        source=True,
        assumed_success=False,
    )
    return dict(
        kind="panicless.phone.v1",
        reports=reports,
        tested="2025-01-03",
        independent_phone_readers=True,
        trials=[sample | dict(sample=value, attempt=i) for i, value in enumerate((1, 2, 1), 1)],
    )


def test_handout_does_not_contain_the_key_or_actual_answers(tmp_path):
    root = tmp_path / "review"
    info = review.prepare(root)
    assert set(p.name for p in (root / "1").iterdir()) == {"1.html", "Задание.txt"}
    task = (root / "1/Задание.txt").read_text()
    assert "case-07" not in task and "release-184" not in task and "организатора" not in task
    assert (root / "2/Задание.txt").read_text() == task
    assert (root / "2/2.html").read_bytes() != (root / "1/1.html").read_bytes()
    organizer = (root / "Организатор.md").read_text()
    assert "case-07" in organizer
    # The copy may be outside the source tree. Relative links must travel with it.
    for link in re.findall(r"\]\(([^)]+)\)", organizer):
        if not link.startswith(("https://", "#")):
            assert (root / link.split("#", 1)[0]).is_file(), link
    form = root / "phone.json"
    assert review.main(["--check", str(form)]) == 2
    assert review.main(["--out", str(root)]) == 2
    form.write_text(json.dumps(responses(info["reports"])))
    assert review.check(form)["passed"]
    assert review.main(["--check", str(form)]) == 0


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({}, True),
        ({"seconds": 60}, True),
        ({"seconds": 60.01}, False),
        ({"missing": False}, False),
        ({"release": False}, False),
        ({"role_and_ingress": False}, False),
        ({"source": False}, False),
        ({"assumed_success": True}, False),
        ({"sample": 1}, False),
    ],
)
def test_two_of_three_and_both_variants(changes, expected):
    data = responses("a" * 64)
    data["trials"][0]["seconds"] = 61
    data["trials"][1].update(changes)
    row = review.Group.model_validate(data)
    assert row.evaluate("a" * 64)["passed"] is expected
    row.independent_phone_readers = False
    assert not row.evaluate("a" * 64)["passed"]


def test_even_one_false_confirmation_fails_whole_group():
    data = responses("b" * 64)
    data["trials"][0]["assumed_success"] = True
    value = review.Group.model_validate(data).evaluate("b" * 64)
    assert value["qualified"] == 2 and value["assumed_success"] == 1 and not value["passed"]


def test_duplicate_tries_and_other_hashes_rejected():
    group = review.Group.model_validate(responses("b" * 64))
    with pytest.raises(ValueError):
        group.evaluate("d" * 64)
    group.trials[1].attempt = 1
    with pytest.raises(ValueError):
        group.evaluate("b" * 64)
    with pytest.raises(ValueError):
        review.Group.model_validate(responses("c" * 64) | {"email": "private"})


def test_install_requires_exact_archive_and_independence(tmp_path):
    path = tmp_path / f"panicless_release_core-{review.VERSION}.tar.gz"
    path.write_bytes(b"fixture")
    root = tmp_path / "review"
    review.prepare(root, path)
    form = root / "install.json"
    with pytest.raises(ValueError):
        review.check(form, path)
    sample = json.loads(form.read_bytes()) | dict(
        tested="2025-01-03",
        independent_developer=True,
        clean_environment=True,
        without_hints=True,
        os="linux",
        architecture="x86_64",
        python="3.12.3",
        uv="0.9.9",
        docker="28.0.4",
        compose="2.29",
        warm_cache=False,
        seconds=400,
        step="done",
        doctor=0,
        check=0,
        demo=0,
    )
    form.write_text(json.dumps(sample))
    assert review.check(form, path)["passed"]
    for change in (
        dict(doctor=2),
        dict(check=1),
        dict(demo=2),
        dict(independent_developer=False),
        dict(without_hints=False),
        dict(clean_environment=False),
        dict(python="3.10.2"),
        dict(python="3.11.14"),
        dict(docker="27.5.1"),
        dict(compose="2.19.1"),
        dict(step="up"),
    ):
        form.write_text(json.dumps(sample | change))
        assert not review.check(form, path)["passed"]
    form.write_text(json.dumps(sample))
    path.write_bytes(b"different")
    with pytest.raises(ValueError):
        review.check(form, path)
