#!/usr/bin/env python3
"""Render a control coverage heatmap SVG from real evidence packs.

Every cell comes from an evidence.json written by `python -m cee run`. Nothing is typed in by hand.

    python tools/render_heatmap.py sample-output/baseline/evidence.json sample-output/drifted/evidence.json \
        --out docs/demo/coverage-heatmap.svg
    python tools/render_heatmap.py ... --check     # exit 1 if the committed SVG is out of date

Rows are the 12 NIST SP 800-53 controls. For each run there is one square per test (automated or manual),
marked with a letter and an accent tint for its status (P pass, F fail, R risk accepted, M manual), then the
rolled-up control status. The last columns count the HIPAA and CIS crosswalk references for the control. The output depends only on the packs' contents (no run ids or
timestamps), so CI can regenerate it from a fresh run and diff it.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape

def load(p: str) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))


ACCENT = "#1864ab"
INK = "#111111"
MUTED = "#555555"
RULE = "#111111"
HAIR = "#d0d0d0"
# One accent, tint levels plus a letter, so status never depends on colour alone.
STYLE = {  # status: (fill, letter colour, letter, label)
    "fail": (ACCENT, "#ffffff", "F", "FAIL"),
    "risk_accepted": ("#9ec0e3", INK, "R", "ACCEPTED"),
    "pass": ("#e8f0f8", ACCENT, "P", "PASS"),
    "manual": ("#ffffff", INK, "M", "MANUAL"),
}
FONT = '"Arial Narrow","Roboto Condensed",Arial,sans-serif'

ROW_H = 30
CELL = 22
GAP = 3
LEFT = 20
TOP = 104
ID_W = 92
RUN_W = 182
XW_W = 52


def text(x, y, s, fill=INK, size=16, anchor="start", weight="normal") -> str:
    return (f'<text x="{x}" y="{y}" fill="{fill}" font-size="{size}" text-anchor="{anchor}" '
            f'font-weight="{weight}">{escape(str(s))}</text>')


def render(packs: list[dict]) -> str:
    controls = [c["id"] for c in packs[0]["controls"]]
    by_run = [{c["id"]: c for c in p["controls"]} for p in packs]

    width = LEFT + ID_W + RUN_W * len(packs) + XW_W * 2 + LEFT
    grid_bottom = TOP + ROW_H * len(controls)
    height = grid_bottom + 118
    right = width - LEFT
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-label="Control coverage heatmap">',
        "<title>Control coverage heatmap, generated from evidence.json by tools/render_heatmap.py</title>",
        f"<style>text{{font-family:{FONT};font-stretch:condensed}}</style>",
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" fill="#ffffff" stroke="{RULE}"/>',
        f'<rect x="0" y="0" width="{width}" height="4" fill="{ACCENT}"/>',
        text(LEFT, 32, f"{packs[0]['framework']}: result of every test, per control", size=19, weight="bold"),
        text(LEFT, 54, f"{packs[0]['environment']}, catalog {packs[0]['catalog_version']}, "
                       f"{sum(len(c['tests']) for c in packs[0]['controls'])} tests", fill=MUTED, size=15),
    ]
    # column headers
    hy = TOP - 14
    out.append(text(LEFT, hy, "Control", fill=MUTED, size=14, weight="bold"))
    x = LEFT + ID_W
    for p in packs:
        out.append(text(x, hy, f"As of {p['as_of'][:10]}", fill=MUTED, size=14, weight="bold"))
        x += RUN_W
    out.append(text(x + XW_W / 2, hy, "HIPAA", fill=MUTED, size=14, anchor="middle", weight="bold"))
    out.append(text(x + XW_W * 1.5, hy, "CIS", fill=MUTED, size=14, anchor="middle", weight="bold"))
    out.append(f'<line x1="{LEFT}" y1="{TOP - 0.5}" x2="{right}" y2="{TOP - 0.5}" stroke="{RULE}"/>')
    for k in range(len(packs) + 1):
        vx = LEFT + ID_W + RUN_W * k - 8.5
        out.append(f'<line x1="{vx}" y1="{TOP - 30}" x2="{vx}" y2="{grid_bottom}" stroke="{HAIR}"/>')

    for i, cid in enumerate(controls):
        y = TOP + ROW_H * i
        base = by_run[0][cid]
        out.append(f'<g><title>{escape(cid)} {escape(base["title"])}</title>'
                   + text(LEFT, y + 21, cid, size=16, weight="bold") + "</g>")
        x = LEFT + ID_W
        for run in by_run:
            c = run[cid]
            tx = x
            for t in c["tests"]:
                fill, ink, letter, _ = STYLE[t["status"]]
                out.append(f'<rect x="{tx + 0.5}" y="{y + 4.5}" width="{CELL - 1}" height="{CELL - 1}" fill="{fill}" '
                           f'stroke="{INK if t["status"] == "manual" else fill}"><title>{escape(t["id"])}: '
                           f'{t["status"]}</title></rect>')
                out.append(text(tx + CELL / 2, y + 21, letter, fill=ink, size=14, anchor="middle", weight="bold"))
                tx += CELL + GAP
            lx = x + 3 * (CELL + GAP) + 6
            _, _, _, label = STYLE[c["status"]]
            colour = ACCENT if c["status"] == "fail" else (MUTED if c["status"] == "manual" else INK)
            out.append(text(lx, y + 21, label, fill=colour, size=15,
                            weight="bold" if c["status"] == "fail" else "normal"))
            x += RUN_W
        for k, key in enumerate(("hipaa", "cis")):
            n = len(base["crosswalk"].get(key, []))
            out.append(text(x + XW_W * k + XW_W / 2, y + 21, n if n else "-", fill=INK if n else MUTED,
                            size=15, anchor="middle"))
        out.append(f'<line x1="{LEFT}" y1="{y + ROW_H - 0.5}" x2="{right}" y2="{y + ROW_H - 0.5}" stroke="{HAIR}"/>')
    out.append(f'<line x1="{LEFT}" y1="{grid_bottom - 0.5}" x2="{right}" y2="{grid_bottom - 0.5}" stroke="{RULE}"/>')

    # totals: pass / fail / manual / accepted
    y = grid_bottom + 24
    for label, key in (("Controls", "controls"), ("Tests", "tests")):
        out.append(text(LEFT, y, label, fill=MUTED, size=14, weight="bold"))
        x = LEFT + ID_W
        for p in packs:
            s = p["summary"][key]
            out.append(text(x, y, f"{s['pass']} P, {s['fail']} F, {s['manual']} M, {s['risk_accepted']} R",
                            size=15))
            x += RUN_W
        y += 22
    y += 14
    lx = LEFT
    for k in ("pass", "fail", "risk_accepted", "manual"):
        fill, ink, letter, _ = STYLE[k]
        out.append(f'<rect x="{lx + 0.5}" y="{y - 15.5}" width="19" height="19" fill="{fill}" '
                   f'stroke="{INK if k == "manual" else fill}"/>')
        out.append(text(lx + 10, y, letter, fill=ink, size=13, anchor="middle", weight="bold"))
        name = {"pass": "pass", "fail": "fail", "risk_accepted": "risk accepted", "manual": "manual"}[k]
        out.append(text(lx + 25, y, name, fill=MUTED, size=14))
        lx += {"pass": 70, "fail": 62, "risk_accepted": 122, "manual": 80}[k]
    out.append(text(right, y, "HIPAA/CIS: crosswalk refs", fill=MUTED, size=14, anchor="end"))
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
