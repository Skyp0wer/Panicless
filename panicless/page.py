"""Shared offline document, typography and color scheme for local reports."""

from html import escape

_CSS = """
:root {color-scheme:light dark; --bg:#fffdf8; --ink:#2d241d; --sub:#65584b; --rule:#c9beab;
  --paper:#f5f0e5; --red:#9c301c; --amber:#80520a; --green:#245d42}
@media (prefers-color-scheme:dark) {
  :root {--bg:#211e1a; --ink:#f7f1e7; --sub:#d3c4b5; --rule:#77685b; --paper:#302c27;
    --red:#ffad98; --amber:#efc677; --green:#9fdbb5}
}
body {margin:0; font:1rem/1.5 system-ui,sans-serif; color:var(--ink); background:var(--bg);
  overflow-wrap:anywhere; font-variant-numeric:tabular-nums}
header {background:#31261f; color:#fffaf1}
header div,main {width:min(48rem,91%); margin:auto}
header div {padding:.8rem 0; display:flex; flex-wrap:wrap; gap:.3rem; align-items:center;
  justify-content:space-between}
header strong {font:italic bold 1.65rem Georgia,serif; letter-spacing:-.04em}
header small {color:#f1d8b8}
main {padding:1.6rem 0 2.4rem}
h1 {font:bold clamp(2rem,6vw,3rem)/1.1 Georgia,serif; letter-spacing:-.04em; margin:.4rem 0}
h2 {font-size:1.3rem; margin:1.7rem 0 .45rem; letter-spacing:-.02em}
h3 {font-size:1rem; margin:1.2rem 0 .5rem}
p {margin:.3rem 0 .65rem}
small,footer,code,.meta {color:var(--sub); font-size:.88rem}
code {font: .84rem/1.45 ui-monospace,monospace}
.result>* {padding-bottom:.1rem; border:0}
.source {padding-top:0; line-height:1.15}
th code {display:block; font-weight:normal}
.stats {display:flex; flex-wrap:wrap; gap:.3rem 1.25rem; padding:.75rem 0;
  border-block:1px solid var(--rule); margin:1rem 0}
.bad {color:var(--red)} .gap {color:var(--amber)} .ok {color:var(--green)}
aside {background:var(--paper); border-radius:8px; padding:.8rem 1rem; margin-top:1rem}
aside p:last-child {margin-bottom:0}
table {border-collapse:collapse; width:100%; table-layout:fixed; font-size:.94rem}
th,td {padding:.65rem .45rem; border-bottom:1px solid var(--rule); text-align:left;
  vertical-align:top}
thead th {font-size:.87rem; background:var(--paper)}
th:first-child {width:38%}
footer {margin-top:1.6rem; padding-top:.9rem; border-top:1px solid var(--rule)}
@media(max-width:35rem) {
  th,td {padding:.55rem .24rem}
  table,thead th,td small {font-size:.83rem}
  td code,th code {font-size:.75rem}
  .stats {gap:.2rem .8rem; font-size:.92rem}
}
@media(max-width:23rem) {
  table:not(.timeline) :is(td,th) {padding-inline:.16rem; font-size:.82rem}
  table:not(.timeline) thead th:first-child {width:36%}
  table:not(.timeline) thead th:last-child {width:30%}
}
details {margin-top:.85rem; border-block:1px solid var(--rule)}
summary {cursor:pointer; padding:.75rem .15rem; font-weight:650}
:is(a,summary):focus-visible {outline:3px solid var(--amber);outline-offset:3px}
a {color:var(--ink); text-underline-offset:.2em}
a:hover {color:var(--green)}
.status {display:block}
@media print {
  :root {color-scheme:light}
  header,header small {background:white; color:black}
  h2 {break-after:avoid}
  tr,aside {break-inside:avoid}
}
"""


def page(title: str, kind: str, body: str, *, styles: str = "", forms: bool = False) -> str:
    """Body and styles must be generated locally. Escape all input before interpolation."""
    form_origin = "self" if forms else "none"
    return f"""<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none';
          form-action '{form_origin}'">
<title>{escape(title)}</title>
<style>{_CSS}{styles}</style></head>
<body><header><div><strong>Panicless</strong><small>{escape(kind)}</small></div></header>
<main>
{body}</main></body></html>
"""
