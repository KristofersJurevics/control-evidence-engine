"""Render an evidence pack as Markdown and as a single-file HTML report.

The HTML has no scripts, fonts, images or links to anything outside the file,
so it renders the same offline, in an email attachment, or printed to PDF.
Every value from a snapshot is escaped.
"""
from __future__ import annotations

from html import escape
from typing import Any, Dict

LABEL = {"pass": "PASS", "fail": "FAIL", "manual": "MANUAL", "risk_accepted": "RISK ACCEPTED"}


def _md(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(pack: Dict[str, Any]) -> str:
    s = pack["summary"]["controls"]
    t = pack["summary"]["tests"]
    out = [
        f"# Control evidence summary: {pack['environment']}", "",
        f"- Run: `{pack['run_id']}`",
        f"- Snapshot as of: {pack['as_of']}  |  generated: {pack['generated_at']}",
        f"- Framework: {pack['framework']} (catalog {pack['catalog_version']})",
        f"- Controls: {s['pass']} pass, {s['fail']} fail, {s['manual']} manual, {s['risk_accepted']} risk accepted",
        f"- Tests: {t['pass']} pass, {t['fail']} fail, {t['manual']} manual, {t['risk_accepted']} risk accepted",
        f"- Run log head: `{pack.get('run_log_head', '(see run-log.jsonl)')}`", "",
        "| Control | Title | Result | Failing records | HIPAA | CIS |", "|---|---|---|---|---|---|",
    ]
    for c in pack["controls"]:
        failing = sum(x.get("failing", 0) for x in c["tests"])
        out.append(f"| {c['id']} | {_md(c['title'])} | {LABEL[c['status']]} | {failing} | "
                   f"{_md('; '.join(c['crosswalk']['hipaa']) or '-')} | {len(c['crosswalk']['cis'])} ref(s) |")
    out += ["", "## Findings", ""]
    any_finding = False
    for c in pack["controls"]:
        for x in c["tests"]:
            if x["status"] in ("fail", "risk_accepted"):
                any_finding = True
                out.append(f"### {x['id']} ({LABEL[x['status']]})")
                out.append(f"{x['title']}")
                out.append("")
                for e in x["evidence"]:
                    if not e["ok"]:
                        tag = f" (exception {e['exception']})" if e.get("exception") else ""
                        out.append(f"- `{_md(e['resource'])}`: {_md(e['detail'])}{tag}")
                for ig in x.get("exceptions_ignored", []):
                    out.append(f"- exception {ig['id']} not applied: {ig['status']} ({ig['reason']})")
                out.append("")
    if not any_finding:
        out.append("No failing or risk-accepted tests.\n")
    manual = [x for c in pack["controls"] for x in c["tests"] if x["status"] == "manual"]
    if manual:
        out += ["## Manual evidence required", ""]
        out += [f"- **{x['id']}**: {x['procedure']}" for x in manual]
        out.append("")
    out += ["## Input snapshots", "", "| Snapshot | File | SHA-256 |", "|---|---|---|"]
    out += [f"| {s['name']} | {s['file']} | `{s['sha256']}` |" for s in pack["snapshots"]]
    if pack["exceptions"]:
        out += ["", "## Exceptions register", "", "| ID | Test | Resource | Owner | Expires | Status |",
                "|---|---|---|---|---|---|"]
        out += [f"| {e.get('id')} | {e.get('test')} | {_md(e.get('resource'))} | {_md(e.get('owner'))} | "
                f"{e.get('expires')} | {e['status']}: {_md(e['reason'])} |" for e in pack["exceptions"]]
    return "\n".join(out) + "\n"


CSS = """
body{font:14px/1.45 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;color:#1f2328;margin:0;background:#f6f8fa}
main{max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}
.meta{color:#59636e;font-size:13px}.meta code{font-size:12px}
.tiles{display:flex;gap:12px;margin:16px 0;flex-wrap:wrap}
.tile{background:#fff;border:1px solid #d1d9e0;border-radius:6px;padding:10px 16px;min-width:120px}
.tile b{display:block;font-size:24px}
table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #d1d9e0;margin:6px 0}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e5e9ee;vertical-align:top}
th{background:#f0f3f6;font-weight:600}
code{font:12px ui-monospace,Consolas,monospace;word-break:break-all}
.s{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.pass{background:#dafbe1;color:#116329}.fail{background:#ffebe9;color:#a40e26}
.manual{background:#fff8c5;color:#7d4e00}.risk_accepted{background:#ddf4ff;color:#0a3069}
details{background:#fff;border:1px solid #d1d9e0;border-radius:6px;margin:8px 0;padding:8px 12px}
summary{cursor:pointer;font-weight:600}
.ok{color:#116329}.bad{color:#a40e26}
@media print{body{background:#fff}details{break-inside:avoid}details>*{display:block}}
"""


def _badge(status: str) -> str:
    return f'<span class="s {escape(status)}">{LABEL[status]}</span>'


def to_html(pack: Dict[str, Any]) -> str:
    e = escape
    s = pack["summary"]["controls"]
    h = [f"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
         f"<title>Control evidence: {e(pack['environment'])}</title><style>{CSS}</style></head><body><main>",
         f"<h1>Control evidence report: {e(pack['environment'])}</h1>",
         f"<div class=\"meta\">{e(pack['framework'])}, catalog {e(pack['catalog_version'])} &middot; "
         f"snapshot as of {e(pack['as_of'])} &middot; generated {e(pack['generated_at'])}<br>"
         f"run <code>{e(pack['run_id'])}</code> &middot; run log head <code>{e(pack.get('run_log_head', ''))}</code></div>",
         "<div class=\"tiles\">"]
    for k in ("pass", "fail", "manual", "risk_accepted"):
        h.append(f"<div class=\"tile\"><b>{s[k]}</b>{_badge(k)}</div>")
    h.append("</div><h2>Controls</h2><table><tr><th>Control</th><th>Title</th><th>Result</th>"
             "<th>Tests</th><th>HIPAA Security Rule</th><th>CIS</th></tr>")
    for c in pack["controls"]:
        passed = sum(1 for x in c["tests"] if x["status"] == "pass")
        h.append(f"<tr><td><a href=\"#{e(c['id'])}\">{e(c['id'])}</a></td><td>{e(c['title'])}</td>"
                 f"<td>{_badge(c['status'])}</td><td>{passed}/{len(c['tests'])} pass</td>"
                 f"<td>{'<br>'.join(e(x) for x in c['crosswalk']['hipaa']) or '&ndash;'}</td>"
                 f"<td>{'<br>'.join(e(x) for x in c['crosswalk']['cis']) or '&ndash;'}</td></tr>")
    h.append("</table><h2>Evidence by control</h2>")
    for c in pack["controls"]:
        h.append(f"<details id=\"{e(c['id'])}\"{' open' if c['status'] == 'fail' else ''}>"
                 f"<summary>{e(c['id'])} {e(c['title'])} {_badge(c['status'])}</summary>"
                 f"<p class=\"meta\">{e(c['intent'])}</p>")
        for x in c["tests"]:
            h.append(f"<h3>{e(x['id'])} {_badge(x['status'])}</h3><p>{e(x['title'])}</p>")
            if x["type"] == "manual":
                h.append(f"<p><b>Manual procedure:</b> {e(x['procedure'])}</p>")
                continue
            h.append(f"<p class=\"meta\">check <code>{e(x['check'])}</code> &middot; evidence sha256 "
                     f"<code>{e(x['evidence_sha256'])}</code></p>")
            h.append("<table><tr><th></th><th>Resource</th><th>Detail</th><th>Source</th><th>Exception</th></tr>")
            for r in x["evidence"]:
                mark = '<span class="ok">&#10003;</span>' if r["ok"] else '<span class="bad">&#10007;</span>'
                h.append(f"<tr><td>{mark}</td><td><code>{e(r['resource'])}</code></td><td>{e(r['detail'])}</td>"
                         f"<td>{e(r['source'])}</td><td>{e(r.get('exception') or '')}</td></tr>")
            h.append("</table>")
            for ig in x.get("exceptions_ignored", []):
                h.append(f"<p class=\"bad\">Exception {e(ig['id'])} not applied: {e(ig['status'])} "
                         f"({e(ig['reason'])})</p>")
        h.append("</details>")
    h.append("<h2>Input snapshots</h2><table><tr><th>Snapshot</th><th>File</th><th>Bytes</th><th>SHA-256</th></tr>")
    for sn in pack["snapshots"]:
        h.append(f"<tr><td>{e(sn['name'])}</td><td>{e(sn['file'])}</td><td>{sn['size']}</td>"
                 f"<td><code>{e(sn['sha256'])}</code></td></tr>")
    h.append("</table>")
    if pack["exceptions"]:
        h.append("<h2>Exceptions register</h2><table><tr><th>ID</th><th>Test</th><th>Resource</th><th>Owner</th>"
                 "<th>Justification</th><th>Expires</th><th>Status</th></tr>")
        for x in pack["exceptions"]:
            h.append(f"<tr><td>{e(str(x.get('id')))}</td><td>{e(str(x.get('test')))}</td>"
                     f"<td><code>{e(str(x.get('resource')))}</code></td><td>{e(str(x.get('owner')))}</td>"
                     f"<td>{e(str(x.get('justification')))}</td><td>{e(str(x.get('expires')))}</td>"
                     f"<td>{e(x['status'])}: {e(x['reason'])}</td></tr>")
        h.append("</table>")
    h.append("<p class=\"meta\">Crosswalk references are informational and are not an attestation of "
             "compliance with CIS or HIPAA. Verify integrity with <code>python -m cee verify &lt;pack&gt;</code>.</p>")
    h.append("</main></body></html>\n")
    return "\n".join(h)
