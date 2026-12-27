"""Stage the local report pair, restoring HTML if publishing JSON fails."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from .report import render_report


def publish(directory: Path, report: dict) -> str:
    return publish_pair(directory, "report", report, render_report(report))


def publish_pair(directory: Path, name: str, report: dict, document: str) -> str:
    if name not in ("report", "explanation", "index", "verification", "traffic"):
        raise ValueError("Unknown output type")
    if directory.is_symlink():
        raise OSError("Invalid report directory")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    html = directory / f"{name}.html"
    data = directory / f"{name}.json"
    with TemporaryDirectory(dir=directory) as tmp:
        staging = Path(tmp)
        for dest, body in ((html, document), (data, text)):
            if dest.is_symlink() or (dest.exists() and not dest.is_file()):
                raise OSError("Invalid report destination")
            staged = staging / dest.name
            with staged.open("x", encoding="utf-8") as file:
                file.write(body)
            staged.chmod(0o600)

        # Keep the original inode and permissions inside the private staging directory.
        backup = staging / "previous.html"
        previous = html.exists()
        if previous:
            os.link(html, backup, follow_symlinks=False)
        (staging / html.name).replace(html)
        try:
            (staging / data.name).replace(data)
        except OSError:
            if previous:
                backup.replace(html)
            else:
                html.unlink(missing_ok=True)
            raise
    return text


def export_once(path: Path, data: dict):
    """Refuse to replace an earlier diagnostic or follow a destination link."""
    with TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp, "export.json")
        staged.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        staged.chmod(0o600)
        os.link(staged, path, follow_symlinks=False)
