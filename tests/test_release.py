import json
from pathlib import Path

from panicless import compare_releases

ROOT = Path(__file__).resolve().parents[1]
SHOP = ROOT / "examples/myshop"
PACKAGE = ROOT / "packages/export-access/package.json"


def test_release_b_matches_spec():
    expected = json.loads((ROOT / "tests/expected/myshop-B.json").read_text(encoding="utf-8"))
    report = compare_releases(
        project=SHOP / "project.json", package=PACKAGE, previous=SHOP / "A", current=SHOP / "B"
    )
    assert report == expected
