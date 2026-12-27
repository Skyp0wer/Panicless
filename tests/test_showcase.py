"""The offline demo receives only the explicitly selected synthetic pages."""

import json

import pytest

from examples import showcase
from examples.showcase.__main__ import install
from examples.showcase.site_files import PAGES
from examples.showcase.verify import inventory
from panicless.page import page


def test_file_only_demo_has_a_connected_graph_and_distinct_warning(tmp_path):
    result = showcase.build(tmp_path, web=False, tor=False)
    site = tmp_path / "console/site"
    assert result["reports"] == 4 and result["sha256"] == inventory(site)
    html = (site / "index.html").read_text()
    assert "только примеры из файлов" in html and "проверили в Docker" not in html
    assert 'href="report-1-184.html#checks"' in html
    assert html.index("build-184 · release-184") < html.index("Onion · Менеджер")
    assert html.index("Onion · Менеджер") < html.index("Нарушения")
    assert "Источник · <code>orders.export.viewer" in (site / "report-1-184.html").read_text()
    assert "Разбор B" in html and "Обучение web" not in html
    assert "Локальный шаблон" in (site / "explanation.html").read_text()


@pytest.mark.parametrize(
    "detail",
    [
        "<FORM></FORM>",
        "<script>unknown</script>",
        '<a href="missing.html">x</a>',
        '<a href="https://invalid.example/">x</a>',
        '<img src="local">',
        '<meta http-equiv="refresh" content="2">',
        '<span onclick="x">x</span>',
        '<a href="#missing">Link</a>',
        '<a href="index.html#missing">Link</a>',
        '<a href="other.html#checks">Link</a>',
        '<input type="hidden">',
    ],
)
def test_closed_graph_denies_external_or_unreviewed_content(tmp_path, detail):
    (tmp_path / "index.html").write_text(page("Panicless", "MyShop", detail))
    with pytest.raises(ValueError):
        inventory(tmp_path)


def test_installer_rejects_modified_html_incomplete_runs_and_extra_files(tmp_path):
    run = "20261226T140000Z-0011beef"
    base = tmp_path / "acceptance" / run
    site = base / "console/site"
    site.mkdir(parents=True)
    for name in PAGES:
        links = "".join(f'<a href="{key}">{key}</a>' for key in PAGES)
        (site / name).write_text(page("Panicless", "MyShop", links))
    modes = [
        "demo",
        "check",
        "defense",
        "onion",
        "both",
        "traffic",
        "traffic-test",
        "traffic-onion",
    ]
    info = dict(
        exit=0,
        live=dict.fromkeys(modes, 0),
        dashboard=dict(reports=len(PAGES), sha256=inventory(site)),
    )
    data = base / "acceptance.json"
    data.write_text(json.dumps(info))
    assert install(tmp_path, run) == 15
    before = inventory(tmp_path / "showcase")
    info["live"]["demo"] = 2
    data.write_text(json.dumps(info))
    with pytest.raises(ValueError):
        install(tmp_path, run)
    info["live"]["demo"] = 0
    data.write_text(json.dumps(info))
    with (site / "index.html").open("a") as out:
        out.write("changed")
    with pytest.raises(ValueError):
        install(tmp_path, run)
    (site / "other.json").write_text("{}")
    with pytest.raises(ValueError):
        install(tmp_path, run)
    assert inventory(tmp_path / "showcase") == before
