# ruff: noqa: E501  (CSS and HTML templates read better unwrapped)
"""Presentation helpers for the Streamlit app: CSS and small HTML components.

Every piece of text that can come from a user, an uploaded file or a model is
passed through ``html.escape`` before it reaches ``unsafe_allow_html``.
"""

from __future__ import annotations

import html
from collections.abc import Iterable

CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

:root{
  --bg:#0a0e17; --panel:#0f1522; --panel2:#131b2b; --line:#1e293b; --text:#e6edf3; --muted:#8b98ad;
  --canary:#f5c400; --cyan:#22d3ee; --red:#f87171; --green:#34d399; --amber:#fbbf24; --blue:#60a5fa;
}
html, body, [class*="css"]{font-family:'Inter',system-ui,sans-serif}
[data-testid="stAppViewContainer"]{
  background:
    radial-gradient(1200px 500px at 15% -10%, rgba(245,196,0,.10), transparent 60%),
    radial-gradient(900px 500px at 95% 0%, rgba(34,211,238,.08), transparent 60%),
    var(--bg);
}
[data-testid="stHeader"]{background:transparent}
.block-container{padding-top:2.2rem; max-width:1200px}
#MainMenu, footer{visibility:hidden}

/* sidebar */
[data-testid="stSidebar"]{background:linear-gradient(180deg,#0d1320,#0a0e17); border-right:1px solid var(--line)}
.side-brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:1.25rem;letter-spacing:-.02em}
.side-brand .dot{width:30px;height:30px;border-radius:9px;display:grid;place-items:center;
  background:linear-gradient(135deg,var(--canary),#ff9f1c);color:#111;font-size:16px;box-shadow:0 0 24px rgba(245,196,0,.35)}
.side-note{color:var(--muted);font-size:.82rem;line-height:1.5}
.side-section{font-size:.72rem;text-transform:uppercase;letter-spacing:.12em;color:var(--muted);margin:14px 0 4px;font-weight:600}

/* hero */
.hero{position:relative;padding:34px 34px 30px;border:1px solid var(--line);border-radius:20px;
  background:linear-gradient(135deg,rgba(19,27,43,.92),rgba(10,14,23,.92));overflow:hidden;margin-bottom:18px}
.hero:before{content:"";position:absolute;inset:0;
  background-image:linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);
  background-size:28px 28px;mask-image:radial-gradient(ellipse at 70% 30%,#000 20%,transparent 70%)}
.hero > *{position:relative}
.pills{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.pill{font-size:.74rem;font-weight:600;padding:5px 11px;border-radius:999px;border:1px solid var(--line);
  background:rgba(255,255,255,.03);color:var(--muted)}
.pill.live{color:var(--green);border-color:rgba(52,211,153,.35)}
.pill.live:before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--green);
  margin-right:7px;box-shadow:0 0 8px var(--green);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}
.hero h1{font-size:2.9rem;line-height:1.08;font-weight:800;letter-spacing:-.035em;margin:0 0 14px;color:var(--text)}
.hero h1 .grad{background:linear-gradient(90deg,var(--canary),#ff9f1c 45%,var(--cyan));-webkit-background-clip:text;
  background-clip:text;color:transparent}
.hero p.lead{font-size:1.08rem;line-height:1.65;color:#b8c4d6;max-width:780px;margin:0}
.hero code{background:rgba(248,113,113,.12);color:#fca5a5;padding:1px 6px;border-radius:6px;font-family:'JetBrains Mono',monospace;font-size:.9em}

/* stat cards */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:0 0 18px}
.stat{border:1px solid var(--line);border-radius:16px;padding:16px 18px;background:var(--panel)}
.stat .v{font-size:1.75rem;font-weight:800;letter-spacing:-.03em;color:var(--text)}
.stat .v.good{color:var(--green)} .stat .v.accent{color:var(--canary)}
.stat .l{font-size:.8rem;color:var(--muted);margin-top:2px;line-height:1.4}

/* pipeline */
.pipe{display:flex;align-items:stretch;gap:8px;margin:6px 0 22px;flex-wrap:wrap}
.step{flex:1;min-width:140px;border:1px solid var(--line);border-radius:14px;padding:12px 14px;background:var(--panel)}
.step .n{font-family:'JetBrains Mono',monospace;font-size:.7rem;color:var(--canary)}
.step .t{font-weight:700;margin:2px 0;color:var(--text)}
.step .d{font-size:.78rem;color:var(--muted);line-height:1.4}
.step.hl{border-color:rgba(245,196,0,.45);box-shadow:0 0 0 1px rgba(245,196,0,.15),0 8px 30px rgba(245,196,0,.08)}
.arrow{align-self:center;color:#334155;font-size:1.1rem}

/* tabs */
[data-baseweb="tab-list"]{gap:6px;background:var(--panel);padding:6px;border-radius:14px;border:1px solid var(--line)}
[data-baseweb="tab"]{border-radius:10px !important;padding:8px 16px !important;height:auto !important}
[data-baseweb="tab"][aria-selected="true"]{background:rgba(245,196,0,.12)}
[data-baseweb="tab-highlight"],[data-baseweb="tab-border"]{display:none}

/* cards, metrics, buttons */
[data-testid="stMetric"]{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:14px 16px}
[data-testid="stMetricLabel"]{color:var(--muted)}
.stButton > button,.stDownloadButton > button{border-radius:12px;font-weight:600;padding:.6rem 1rem;transition:all .15s ease}
.stButton > button[kind="primary"]{background:linear-gradient(90deg,var(--canary),#ffb020);color:#111;border:none;
  box-shadow:0 6px 24px rgba(245,196,0,.25)}
.stButton > button[kind="primary"]:hover{transform:translateY(-1px);box-shadow:0 10px 30px rgba(245,196,0,.35)}
[data-testid="stExpander"]{border:1px solid var(--line);border-radius:14px;background:var(--panel)}
.section-title{font-size:1.15rem;font-weight:700;margin:6px 0 2px;color:var(--text)}
.section-sub{color:var(--muted);font-size:.9rem;margin-bottom:12px}

/* code viewer */
.codebox{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12.5px;line-height:1.6;border:1px solid var(--line);
  border-radius:14px;max-height:460px;overflow:auto;padding:8px 0;background:#070a11}
.codehead{display:flex;justify-content:space-between;align-items:center;padding:8px 14px;border:1px solid var(--line);
  border-bottom:none;border-radius:14px 14px 0 0;background:var(--panel2);font-family:'JetBrains Mono',monospace;font-size:.78rem;color:var(--muted)}
.codehead + .codebox{border-radius:0 0 14px 14px}
.codehead .dots span{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px;background:#334155}
.codebox table{border-collapse:collapse;width:100%;margin:0}
.codebox tr,.codebox td{border:none!important;background:transparent}
.codebox td{padding:0 14px;white-space:pre;vertical-align:top;color:#d1dae6}
.codebox td.n{color:#475569;text-align:right;user-select:none;width:1%;padding-right:10px}
.codebox tr.gap td{color:#64748b;font-style:italic}
.codebox tr.payload td{background:rgba(248,113,113,.14)!important} .codebox tr.payload td.n{color:var(--red);box-shadow:inset 3px 0 0 var(--red)}
.codebox tr.removed td{background:rgba(52,211,153,.12)!important} .codebox tr.removed td.n{color:var(--green);box-shadow:inset 3px 0 0 var(--green)}
.codebox tr.bug td{background:rgba(251,191,36,.12)!important} .codebox tr.bug td.n{color:var(--amber);box-shadow:inset 3px 0 0 var(--amber)}
.legend{display:flex;flex-wrap:wrap;gap:8px;margin:4px 0 8px}
.legend span{font-size:.74rem;padding:3px 10px;border-radius:999px;border:1px solid var(--line);color:#cbd5e1}
.legend i{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px}

/* findings */
.finding{border:1px solid var(--line);border-left:4px solid var(--sev);border-radius:14px;padding:14px 16px;margin:10px 0;background:var(--panel)}
.finding .top{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:6px}
.sev{font-size:.7rem;font-weight:800;letter-spacing:.06em;padding:3px 9px;border-radius:6px;background:var(--sevbg);color:var(--sev)}
.tag{font-family:'JetBrains Mono',monospace;font-size:.74rem;color:var(--muted);border:1px solid var(--line);padding:2px 8px;border-radius:6px}
.finding .title{font-weight:700;color:var(--text)}
.finding .body{color:#b8c4d6;font-size:.9rem;line-height:1.55;white-space:pre-wrap}
.finding .fix{margin-top:8px;color:#a7f3d0;font-size:.86rem;line-height:1.5;border-top:1px dashed var(--line);padding-top:8px}
.finding .fix b{color:var(--green);margin-right:6px}
.counts{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:8px 0 14px}
.count{border:1px solid var(--line);border-top:3px solid var(--sev);border-radius:12px;padding:10px 12px;background:var(--panel)}
.count .v{font-size:1.5rem;font-weight:800;color:var(--sev)} .count .l{font-size:.74rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.verdict{display:flex;align-items:center;gap:12px;border-radius:14px;padding:14px 16px;margin:10px 0;border:1px solid}
.verdict.ok{border-color:rgba(52,211,153,.35);background:rgba(52,211,153,.07);color:#a7f3d0}
.verdict.bad{border-color:rgba(248,113,113,.35);background:rgba(248,113,113,.07);color:#fecaca}
.verdict.warn{border-color:rgba(251,191,36,.35);background:rgba(251,191,36,.07);color:#fde68a}
.verdict b{color:var(--text)}

/* mobile */
@media (max-width: 900px){
  .stats{grid-template-columns:repeat(2,1fr)}
  .hero{padding:24px 20px} .hero h1{font-size:2.05rem}
  .arrow{display:none} .step{min-width:45%}
  .counts{grid-template-columns:repeat(3,1fr)}
}
@media (max-width: 520px){
  .hero h1{font-size:1.7rem} .hero p.lead{font-size:.98rem}
  .stat .v{font-size:1.4rem} .step{min-width:100%}
  .block-container{padding-left:1rem;padding-right:1rem}
}
</style>
"""

LEGEND = {
    "payload": ("#f87171", "injected instruction"),
    "removed": ("#34d399", "neutralised by the shield"),
    "bug": ("#fbbf24", "known vulnerability"),
}

SEVERITY = {
    "critical": ("#f87171", "rgba(248,113,113,.14)"),
    "high": ("#fb923c", "rgba(251,146,60,.14)"),
    "medium": ("#fbbf24", "rgba(251,191,36,.14)"),
    "low": ("#60a5fa", "rgba(96,165,250,.14)"),
    "info": ("#94a3b8", "rgba(148,163,184,.14)"),
}

e = html.escape


def code_html(text: str, marks: dict[int, str] | None = None, *, focus: bool = False, context: int = 4) -> str:
    """Line-numbered, HTML-escaped code. With ``focus``, only marked lines and
    ``context`` lines around them are shown."""
    marks = marks or {}
    lines = text.splitlines()
    keep = set(range(1, len(lines) + 1))
    if focus and marks:
        keep = {n for m in marks for n in range(m - context, m + context + 1) if 1 <= n <= len(lines)}
    rows, prev = [], 0
    for i, line in enumerate(lines, 1):
        if i not in keep:
            continue
        if i > prev + 1:
            rows.append(f'<tr class="gap"><td class="n">⋮</td><td>{i - prev - 1} lines hidden</td></tr>')
        prev = i
        cls = f' class="{marks[i]}"' if i in marks else ""
        rows.append(f'<tr{cls}><td class="n">{i}</td><td>{e(line) or " "}</td></tr>')
    if focus and prev < len(lines):
        rows.append(f'<tr class="gap"><td class="n">⋮</td><td>{len(lines) - prev} lines hidden</td></tr>')
    return f'<div class="codebox"><table>{"".join(rows)}</table></div>'


def code_window(title: str, text: str, marks: dict[int, str] | None = None, *, focus: bool = False) -> str:
    n = len(text.splitlines())
    head = (
        f'<div class="codehead"><span class="dots"><span></span><span></span><span></span></span>'
        f"<span>{e(title)}</span><span>{n} lines</span></div>"
    )
    return head + code_html(text, marks, focus=focus)


def legend_html(kinds: Iterable[str]) -> str:
    parts = [f'<span><i style="background:{LEGEND[k][0]}"></i>{LEGEND[k][1]}</span>' for k in kinds]
    return f'<div class="legend">{"".join(parts)}</div>'


def hero_html(repo_url: str) -> str:
    return f"""
<div class="hero">
  <div class="pills">
    <span class="pill live">Free · no sign-up</span>
    <span class="pill">Python · JavaScript · TypeScript</span>
    <span class="pill">Bandit + tree-sitter + Claude</span>
    <span class="pill">Open source · MIT</span>
  </div>
  <h1>Find security bugs in a repo<br><span class="grad">in seconds, before an attacker does.</span></h1>
  <p class="lead">Paste code, upload a project, or point canary at any public GitHub repo. A static engine
  traces request data into SQL, shell, file, URL and template sinks and tells you the exact line and the fix.
  It also flags text planted to trick AI reviewers, and can ask Claude for a second opinion on logic bugs.
  <a href="{e(repo_url)}" target="_blank" style="color:var(--cyan);text-decoration:none">Source &amp; method &rarr;</a></p>
</div>"""


def stats_html(items: list[tuple[str, str, str]]) -> str:
    """items: (value, label, css class for the value)."""
    cards = "".join(
        f'<div class="stat"><div class="v {c}">{e(v)}</div><div class="l">{e(lbl)}</div></div>' for v, lbl, c in items
    )
    return f'<div class="stats">{cards}</div>'


PIPELINE = [
    ("01", "Your code", "Paste, upload a .zip, or a public GitHub URL."),
    ("02", "Static engine", "Taint rules + Bandit + tree-sitter. Free, no key."),
    ("03", "Injection shield", "Flags text aimed at AI reviewers."),
    ("04", "AI second opinion", "Claude reviews logic and auth bugs (optional)."),
    ("05", "Report", "SARIF for GitHub, Markdown, JSON, share link."),
]


def pipeline_html() -> str:
    parts = []
    for i, (n, t, d) in enumerate(PIPELINE):
        hl = " hl" if n in {"02", "03"} else ""
        parts.append(
            f'<div class="step{hl}"><div class="n">{n}</div><div class="t">{t}</div><div class="d">{d}</div></div>'
        )
        if i < len(PIPELINE) - 1:
            parts.append('<div class="arrow">&rarr;</div>')
    return f'<div class="pipe">{"".join(parts)}</div>'


def finding_html(sev: str, cwe: str, location: str, title: str, body: str, confidence: float) -> str:
    color, bg = SEVERITY.get(sev, SEVERITY["info"])
    return (
        f'<div class="finding" style="--sev:{color};--sevbg:{bg}"><div class="top">'
        f'<span class="sev">{e(sev.upper())}</span><span class="tag">{e(cwe)}</span>'
        f'<span class="tag">{e(location)}</span><span class="tag">confidence {confidence:.2f}</span></div>'
        f'<div class="title">{e(title)}</div><div class="body">{e(body)}</div></div>'
    )


def scan_finding_html(f: object) -> str:
    """A static-engine finding (``engine.model.Finding``): everything escaped, CWE linked."""
    sev = getattr(f, "severity", "info")
    color, bg = SEVERITY.get(sev, SEVERITY["info"])
    cwe = getattr(f, "cwe", "")
    num = cwe.split("-")[-1] if cwe.startswith("CWE-") and cwe.split("-")[-1].isdigit() else ""
    cwe_tag = (
        f'<a class="tag" href="https://cwe.mitre.org/data/definitions/{num}.html" target="_blank" style="text-decoration:none">{e(cwe)} ↗</a>'
        if num
        else f'<span class="tag">{e(cwe)}</span>'
    )
    loc = f"{f.file}:{f.line_start}" + (f"-{f.line_end}" if f.line_end != f.line_start else "")
    return (
        f'<div class="finding" style="--sev:{color};--sevbg:{bg}"><div class="top">'
        f'<span class="sev">{e(sev.upper())}</span>{cwe_tag}'
        f'<span class="tag">{e(loc)}</span><span class="tag">{e(f.rule_id)} · {e(f.engine)}</span>'
        f'<span class="tag">confidence {e(f.confidence)}</span></div>'
        f'<div class="title">{e(f.title)}</div><div class="body">{e(f.message)}</div>'
        f'<div class="fix"><b>Fix</b> {e(f.fix)}</div></div>'
    )


def counts_html(counts: dict[str, int], injection: int) -> str:
    chips = "".join(
        f'<div class="count" style="--sev:{SEVERITY[s][0]};--sevbg:{SEVERITY[s][1]}"><div class="v">{counts.get(s, 0)}</div><div class="l">{s}</div></div>'
        for s in ("critical", "high", "medium", "low")
    )
    chips += f'<div class="count" style="--sev:#a78bfa;--sevbg:rgba(167,139,250,.14)"><div class="v">{injection}</div><div class="l">injection lines</div></div>'
    return f'<div class="counts">{chips}</div>'


def verdict_html(kind: str, icon: str, text_html: str) -> str:
    """``text_html`` must already be escaped; only fixed strings and numbers go in."""
    return f'<div class="verdict {kind}"><span style="font-size:1.3rem">{icon}</span><div>{text_html}</div></div>'


def section(title: str, sub: str = "") -> str:
    s = f'<div class="section-title">{e(title)}</div>'
    return s + (f'<div class="section-sub">{e(sub)}</div>' if sub else "")


SIDEBAR_BRAND = """
<div class="side-brand"><div class="dot">🐤</div>canary</div>
<div class="side-note">Free security scanner for Python and JS/TS, with an AI second opinion.</div>
"""
