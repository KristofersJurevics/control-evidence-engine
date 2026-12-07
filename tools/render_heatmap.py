#!/usr/bin/env python3
"""Render a control coverage heatmap SVG from real evidence packs.

Every cell comes from an evidence.json written by `python -m cee run`. Nothing is typed in by hand.

    python tools/render_heatmap.py sample-output/baseline/evidence.json sample-output/drifted/evidence.json \
        --out docs/demo/coverage-heatmap.svg
    python tools/render_heatmap.py ... --check     # exit 1 if the committed SVG is out of date

Rows are the 12 NIST SP 800-53 controls. For each run there is one square per test (automated or manual),
coloured by that test's status, then the rolled-up control status. The last columns count the HIPAA and
CIS crosswalk references for the control. The output depends only on the packs' contents (no run ids or
timestamps), so CI can regenerate it from a fresh run and diff it.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape

COLOURS = {
    "pass": "#2ea043",
    "fail": "#da3633",
    "risk_accepted": "#d29922",
    "manual": "#6e7681",
}
LABEL = {"pass": "PASS", "fail": "FAIL", "risk_accepted": "RISK ACCEPTED", "manual": "MANUAL"}
BG = "#0d1117"
FG = "#e6edf3"
MUTED = "#8b949e"
GRID = "#30363d"

ROW_H = 30
CELL = 20
GAP = 4
LEFT = 24
TOP = 92
CTRL_W = 330
RUN_W = 250
XW_W = 70


def load(p: str) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))


def shade(n: int, hi: int) -> str:
    """Blue scale for crosswalk counts; 0 is an empty cell."""
    if n == 0:
        return "none"
    steps = ["#0c2d6b", "#1158c7", "#388bfd", "#79c0ff"]
    return steps[min(len(steps) - 1, int((n - 1) * len(steps) / max(hi, 1)))]


def text(x, y, s, fill=FG, size=13, anchor="start", weight="normal") -> str:
    return (f'<text x="{x}" y="{y}" fill="{fill}" font-size="{size}" text-anchor="{anchor}" '
            f'font-weight="{weight}">{escape(str(s))}</text>')


def render(packs: list[dict]) -> str:
    controls = [c["id"] for c in packs[0]["controls"]]
    by_run = [{c["id"]: c for c in p["controls"]} for p in packs]
    hi = max(len(v) for c in packs[0]["controls"] for v in c["crosswalk"].values()) or 1

    width = LEFT + CTRL_W + RUN_W * len(packs) + XW_W * 2 + LEFT
    height = TOP + ROW_H * len(controls) + 96
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="Control coverage heatmap">',
        "<title>Control coverage heatmap, generated from evidence.json</title>",
        '<style>text{font-family:-apple-system,"Segoe UI",Helvetica,Arial,sans-serif}'
        ' .m{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}</style>',
        f'<rect width="{width}" height="{height}" rx="8" fill="{BG}" stroke="{GRID}"/>',
        text(LEFT, 30, f"{packs[0]['framework']}: test results per control", size=16, weight="600"),
        text(LEFT, 50, f"{packs[0]['environment']}, catalog {packs[0]['catalog_version']}. "
                       "One square per test. Generated from evidence.json by tools/render_heatmap.py",
             fill=MUTED, size=12),
    ]
    # column headers
    x = LEFT + CTRL_W
    out.append(text(LEFT, TOP - 12, "Control", fill=MUTED, size=12, weight="600"))
    for p in packs:
        out.append(text(x, TOP - 12, f"Run as of {p['as_of'][:10]}", fill=MUTED, size=12, weight="600"))
        x += RUN_W
    out.append(text(x + XW_W / 2, TOP - 12, "HIPAA", fill=MUTED, size=12, anchor="middle", weight="600"))
    out.append(text(x + XW_W * 1.5, TOP - 12, "CIS", fill=MUTED, size=12, anchor="middle", weight="600"))

    for i, cid in enumerate(controls):
        y = TOP + ROW_H * i
        if i % 2 == 0:
            out.append(f'<rect x="{LEFT - 8}" y="{y}" width="{width - 2 * LEFT + 16}" height="{ROW_H}" fill="#161b22"/>')
        base = by_run[0][cid]
        title = base["title"] if len(base["title"]) <= 34 else base["title"][:33] + "..."
        out.append(f'<text x="{LEFT}" y="{y + 20}" fill="{FG}" font-size="13" class="m" font-weight="600">{escape(cid)}</text>')
        out.append(text(LEFT + 70, y + 20, title, fill=MUTED, size=12))
        x = LEFT + CTRL_W
        for run in by_run:
            c = run[cid]
            tx = x
            for t in c["tests"]:
                out.append(f'<rect x="{tx}" y="{y + 5}" width="{CELL}" height="{CELL}" rx="3" '
                           f'fill="{COLOURS[t["status"]]}"><title>{escape(t["id"])}: {t["status"]}</title></rect>')
                if t.get("type") == "manual":
                    out.append(text(tx + CELL / 2, y + 20, "M", fill=FG, size=11, anchor="middle", weight="600"))
                tx += CELL + GAP
            lx = x + 3 * (CELL + GAP) + 8
            out.append(text(lx, y + 20, LABEL[c["status"]], fill=COLOURS[c["status"]], size=12, weight="600"))
            failing = sum(t.get("failing", 0) for t in c["tests"])
            if failing:
                out.append(text(lx + 108, y + 20, f"{failing} rec", fill=MUTED, size=11))
            x += RUN_W
        for k, key in enumerate(("hipaa", "cis")):
            n = len(base["crosswalk"].get(key, []))
            cx = x + XW_W * k + (XW_W - 36) / 2
            fill = shade(n, hi)
            stroke = GRID if fill == "none" else fill
            out.append(f'<rect x="{cx}" y="{y + 5}" width="36" height="{CELL}" rx="3" fill="{fill}" stroke="{stroke}"/>')
            out.append(text(cx + 18, y + 20, n if n else "-", fill=FG if n else MUTED, size=12, anchor="middle"))

    # totals + legend
    y = TOP + ROW_H * len(controls) + 28
    x = LEFT + CTRL_W
    out.append(text(LEFT, y, "Controls", fill=MUTED, size=12, weight="600"))
    for p in packs:
        s = p["summary"]["controls"]
        out.append(text(x, y, f"{s['pass']} pass, {s['fail']} fail, {s['manual']} manual, {s['risk_accepted']} accepted",
                        fill=FG, size=12))
        x += RUN_W
    y += 22
    x = LEFT + CTRL_W
    out.append(text(LEFT, y, "Tests", fill=MUTED, size=12, weight="600"))
    for p in packs:
        s = p["summary"]["tests"]
        out.append(text(x, y, f"{s['pass']} pass, {s['fail']} fail, {s['manual']} manual, {s['risk_accepted']} accepted",
                        fill=FG, size=12))
        x += RUN_W
    y += 26
    lx = LEFT
    for k in ("pass", "fail", "risk_accepted", "manual"):
        out.append(f'<rect x="{lx}" y="{y - 12}" width="14" height="14" rx="3" fill="{COLOURS[k]}"/>')
        out.append(text(lx + 20, y, LABEL[k].lower() + (" (M = manual procedure)" if k == "manual" else ""),
                        fill=MUTED, size=12))
        lx += 130 if k != "risk_accepted" else 150
    out.append(text(width - LEFT, y, "rec = failing evidence records; HIPAA/CIS = crosswalk references",
                    fill=MUTED, size=12, anchor="end"))
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("evidence", nargs="+", help="evidence.json files, oldest first")
    ap.add_argument("--out", default="docs/demo/coverage-heatmap.svg")
    ap.add_argument("--check", action="store_true", help="fail if --out differs from what would be generated")
    a = ap.parse_args()
    svg = render([load(p) for p in a.evidence])
    out = Path(a.out)
    if a.check:
        current = out.read_text(encoding="utf-8") if out.exists() else ""
        if current != svg:
            print(f"{out} is out of date. Run: python tools/render_heatmap.py {' '.join(a.evidence)} --out {out}")
            return 1
        print(f"{out} is up to date")
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(svg, encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
