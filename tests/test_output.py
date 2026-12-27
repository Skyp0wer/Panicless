"""The local HTML and JSON must describe one revision after a failed publish."""

from pathlib import Path
from stat import S_IMODE

import pytest

from panicless import output


@pytest.fixture(autouse=True)
def simple_report(monkeypatch):
    monkeypatch.setattr(output, "render_report", lambda report: f"<p>{report['revision']}</p>")


@pytest.mark.parametrize("existing", [False, True])
def test_second_replace_failure_restores_both_files(tmp_path, monkeypatch, existing):
    html = tmp_path / "report.html"
    data = tmp_path / "report.json"
    if existing:
        output.publish(tmp_path, {"revision": 1})
        html.chmod(0o400)

    def snapshot():
        return {p.name: (p.read_bytes(), S_IMODE(p.stat().st_mode)) for p in tmp_path.iterdir()}

    before = snapshot()
    replace = Path.replace

    def fail_json(source, dest):
        if dest == data:
            assert html.read_text() == "<p>2</p>"
            raise OSError("second replacement failed")
        return replace(source, dest)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", fail_json)
        with pytest.raises(OSError, match="second replacement failed"):
            output.publish(tmp_path, {"revision": 2})
    assert snapshot() == before

    text = output.publish(tmp_path, {"revision": 2})
    assert html.read_text() == "<p>2</p>" and data.read_text() == text
    assert {S_IMODE(p.stat().st_mode) for p in (html, data)} == {0o600}


@pytest.mark.parametrize("target", ["report.html", "report.json", "directory"])
def test_symlink_is_never_followed_or_replaced(tmp_path, target):
    directory = tmp_path / "out"
    private = tmp_path / "private"
    private.mkdir()
    original = private / "data"
    original.write_text("unchanged")
    if target == "directory":
        link = directory
        link.symlink_to(private, target_is_directory=True)
    else:
        directory.mkdir()
        link = directory / target
        link.symlink_to(original)
    with pytest.raises(OSError):
        output.publish(directory, {"revision": 1})
    assert link.is_symlink() and original.read_text() == "unchanged"
    assert list(private.iterdir()) == [original]
    if target != "directory":
        assert list(directory.iterdir()) == [link]
