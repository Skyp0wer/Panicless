"""Copy only a successful, known MyShop test run to the optional local demo viewer."""

import argparse
import re
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from panicless.inputs import read_input, unique_json

from ..myshop.live.runner import ROOT
from .site_files import PAGES
from .verify import inventory


def install(reports: Path, run: str):
    if not re.fullmatch(r"\d{8}T\d{6}Z-[a-f0-9]{8}", run):
        raise ValueError("Invalid run")
    base = reports / "acceptance" / run
    info = unique_json(read_input(base / "acceptance.json"))
    modes = {
        "demo",
        "check",
        "defense",
        "onion",
        "both",
        "traffic",
        "traffic-test",
        "traffic-onion",
    }
    if (
        info["exit"] != 0
        or info["live"] != dict.fromkeys(modes, 0)
        or info["dashboard"]["reports"] != len(PAGES)
    ):
        raise ValueError("A complete MyShop acceptance run is required")
    target = reports / "showcase"
    if target.is_symlink():
        raise ValueError("Unexpected destination")
    site = base / "console/site"
    if (
        site.resolve() != reports.resolve() / "acceptance" / run / "console" / "site"
        or {p.name for p in site.iterdir()} != PAGES
    ):
        raise ValueError("Unexpected demo files")
    hashes = inventory(site)
    if hashes != info["dashboard"]["sha256"]:
        raise ValueError("Report mismatch")
    with TemporaryDirectory(dir=reports) as tmp:
        stage = Path(tmp)
        for name in PAGES:
            html = read_input(site / name, 2 * 1024 * 1024)
            if sha256(html).hexdigest() != hashes[name]:
                raise ValueError("Interactive content forbidden")
            (stage / name).write_bytes(html)
            (stage / name).chmod(0o644)
        target.mkdir(mode=0o755, exist_ok=True)
        for name in sorted(PAGES, key=lambda n: n == "index.html"):
            (stage / name).replace(target / name)
    return len(PAGES)


def main():
    parser = argparse.ArgumentParser(description="Собрать локальную витрину примеров")
    parser.add_argument("run", help="Имя каталога успешного прогона --tor")
    try:
        count = install(ROOT / "reports", parser.parse_args().run)
    except (ValueError, KeyError, TypeError, OSError):
        print("Проверьте протокол и комплект HTML выбранного прогона.")
        return 2
    print(f"Готово страниц {count} · reports/showcase")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
