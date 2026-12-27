"""Show the reference comparison locally, without connecting to any services."""

import json
from pathlib import Path

from panicless import compare_releases

shop = Path(__file__).resolve().parent
result = compare_releases(
    project=shop / "project.json",
    package=shop.parents[1] / "packages/export-access/package.json",
    previous=shop / "A",
    current=shop / "B",
)
print(json.dumps(result, indent=2, ensure_ascii=False))
