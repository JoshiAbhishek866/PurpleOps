"""Turns a closure document into one readable HTML page."""
from __future__ import annotations

import base64
import json
from collections import Counter
from html import escape
from typing import Any, Dict, List, Optional

from purpleops.evidence import fingerprint
from purpleops.verdict import codes

_COLOUR = {"PROVEN": "#1a7f4b", "MITIGATED": "#8a5a00", "INCONCLUSIVE": "#57606a", "NOT_TESTED": "#57606a"}
_BAD = "#b42318"
_LABEL = {
    "PROVEN": "Proven fixed", "NOT_FIXED": "Not fixed", "PARTIAL": "Partly fixed", "BREAKS_USERS": "Breaks users",
    "MITIGATED": "Only blocked by firewall", "INCONCLUSIVE": "Inconclusive", "NOT_TESTED": "Not tested",
}
_CSS = """
*{box-sizing:border-box}body{font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;max-width:920px;margin:0 auto;padding:40px 20px;color:#1f2328;background:#fff}
h1{font-size:28px;line-height:1.2;margin:0 0 8px}h2{font-size:20px;margin:48px 0 8px}h3{font-size:15px;margin:24px 0 4px}
p{margin:8px 0}.meta{color:#57606a}.big{font-size:20px;margin:24px 0 8px}
.tag{display:inline-block;color:#fff;border-radius:4px;padding:1px 8px;font-size:13px;font-weight:600;white-space:nowrap}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 12px 8px 0;border-bottom:1px solid #d0d7de;vertical-align:top}th{color:#57606a;font-weight:600}
code{font:13px ui-monospace,Consolas,monospace;overflow-wrap:anywhere}small{color:#57606a}.requests td:first-child{width:60%}a{color:inherit}ul{margin:4px 0;padding-left:20px}
section{border-top:2px solid #1f2328;margin-top:48px}section h2{margin-top:16px}
@media print{body{padding:0}section{break-before:page}tr{break-inside:avoid}.tag{border:1px solid}*{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


def _tag(verdict: str) -> str:
    return f'<span class="tag" style="background:{_COLOUR.get(verdict, _BAD)}">{escape(_LABEL.get(verdict, verdict))}</span>'


def _when(iso: str) -> str:
    return escape(iso[:16].replace("T", " ") + " UTC")


def _bullets(title: str, items: List[str]) -> str:
    return f"<h3>{title}</h3><ul>" + "".join(f"<li>{escape(x)}</li>" for x in items) + "</ul>" if items else ""


def _answer(row: Optional[Dict], attack: bool) -> str:
    if row is None:
        return "not run"
    if attack:
        word = "attack works" if row["any_match"] else "attack fails" if row["all_clear"] else "unclear"
    else:
        word = "works" if row["all_match"] else "fails" if row["all_clear"] else "unclear"
    return escape(f"{word} ({codes(row)})")


def _sent(req: Dict[str, Any], full: bool) -> str:
    """The request as it was sent. Headers and body are shown for attacks only, to keep the table short."""
    def pairs(d: Dict) -> str:
        return "&".join(f"{k}={v}" for k, v in d.items())
    query = pairs(req["params"] or {})
    lines = [f"{req['method']} {req['path']}" + (("&" if "?" in req["path"] else "?") + query if query else "")]
    if full:
        lines += [f"{k}: {v}" for k, v in req.get("headers", {}).items()]
        body = req.get("body") or pairs(req.get("form", {})) or (json.dumps(req["json"], ensure_ascii=False) if "json" in req else "")
        lines += [body if len(body) <= 500 else body[:500] + " (shortened)"] if body else []
    return "<br>".join(f"<code>{escape(line)}</code>" for line in lines)


def _condition(check: Dict[str, Any]) -> str:
    """How the answer was read, in plain words."""
    def code(text: str) -> str:
        return f"<code>{escape(text)}</code>"
    parts = ["the status is " + " or ".join(str(int(s)) for s in check["status"])] if check.get("status") else []
    parts += [f"the page contains {code(text)}" for text in check.get("body_contains", [])]
    parts += [f"the page matches {code(check['body_regex'])}"] if check.get("body_regex") else []
    parts += [f"the {escape(name)} header matches {code(pattern)}" for name, pattern in check.get("header_regex", {}).items()]
    missing = [escape(name) for name in check.get("header_missing", [])]
    parts += [f"the {' or '.join(missing)} header is missing"] if missing else []
    return " and ".join(parts)


def _requests(e: Dict[str, Any]) -> str:
    """What was sent, how the answer was read, and what came back before and after."""
    runs = [("Before", e["before"]), ("After", e["after"])] + ([("Behind firewall", e["origin"])] if e["origin"] else [])
    head = "".join(f"<th>{n}</th>" for n, _ in runs)
    out = []
    for title, key, attack in (("Reported attack", "attack", True), ("Same attack on related endpoints", "related", True),
                               ("Normal user requests", "good_traffic", False)):
        rows = [e["after"][key]] if key == "attack" else e["after"][key]
        out.append(f"<h3>{title}</h3>")
        if not rows:
            out.append("<p>None listed.</p>")
            continue
        body = ""
        for r in rows:
            who = " · logged in" if r["request"].get("logged_in") else ""
            checks = "".join(f"<br><small>{word} if {_condition(r[k])}</small>" for word, k in (("Works", "check"), ("Fixed", "fixed_if")) if r.get(k))
            body += f"<tr><td>{escape(r['name'])}{who}<br>{_sent(r['request'], attack)}{checks}</td>"
            for _, run in runs:  # rows can be added after the capture, so match them by what they are and not by place
                same = run[key] if key == "attack" else next((x for x in run[key] if x.get("digest") == r.get("digest")), None)
                body += f"<td>{_answer(same, attack)}</td>"
            body += "</tr>"
        out.append(f'<div class="scroll"><table class="requests"><tr><th>Request</th>{head}</tr>{body}</table></div>')
    return "".join(out)


def _where(run: Dict[str, Any]) -> str:
    """Which address was tested and when, or which file the answer came from."""
    if run.get("source"):
        saved = f", saved {run['source']['saved']}" if run["source"]["saved"] else ""
        return escape(f"{run['target']}, from {run['source']['file']}{saved}")
    return escape(run["target"] + (f" (as {run['site']})" if run.get("site") else "")) + ", " + _when(run["at"])


def _finding(r: Dict[str, Any]) -> str:
    info = " · ".join(escape(x) for x in [r["id"], *(f"CVSS {v}" if k == "cvss" else v for k, v in r["info"].items())])
    e = r["latest"]
    parts = [f'<section id="{escape(r["id"], quote=True)}"><h2>{escape(r["title"])}</h2><p class="meta">{info}</p>',
             f"<p>{_tag(r['verdict'])} {escape(r['result']['meaning'])}</p>", _bullets("Why", r["result"]["reasons"])]
    if r["rounds"]:
        parts.append("<h3>Retest history</h3><ol>" + "".join(
            f"<li>{_tag(x['verdict'])} {_when(x['at'])}{escape(' · ' + x['environment']) if x['environment'] else ''}</li>"
            for x in r["rounds"]) + "</ol>")
    if e and r["verdict"] != "NOT_TESTED":
        parts += [_requests(e), _bullets("What this does not cover", r["result"]["notes"]),
                  "<h3>Record</h3><p class='meta'>",
                  "<br>".join(f"{n}: {_where(run)}" for n, run in
                              (("Before", e["before"]), ("After", e["after"]), ("Behind firewall", e["origin"])) if run),
                  f"<br>Attacks were sent {int(e['after']['repeat'])} times each. Normal requests were sent once before the attack and {int(e['after']['repeat'])} times after it."
                  f"<br>Evidence digest: <code>{escape(r['rounds'][-1]['digest'])}</code></p>"]
    return "".join(parts) + "</section>"


def _environment(rows: List[Dict[str, Any]]) -> str:
    """Say plainly whether production was tested. A staging-only retest must not read as a production one."""
    envs = {r["rounds"][-1]["environment"] for r in rows if r["rounds"] and r["verdict"] != "NOT_TESTED"}
    if not envs:
        return "Nothing was tested."
    if envs == {"production"}:
        return "All retests listed here ran on production."
    if "production" in envs:
        return "Only some retests ran on production. Each finding below says where it was tested."
    if envs == {""}:
        return "The tested environment was not stated, so do not read this as a production result."
    return "Production was not tested. These results are for: " + ", ".join(sorted(x or "not stated" for x in envs)) + "."


def render_closure(doc: Dict[str, Any]) -> str:
    """Everything from the finding files or the target is escaped: it contains attack strings by design."""
    e, s = doc["evidence"], doc["seal"]
    rows, eng = e["findings"], e["engagement"]
    count = Counter(r["verdict"] for r in rows)
    proven, total = count["PROVEN"], len(rows)
    head = f"{proven} of {total} fix{'es' if total != 1 else ''} proven"
    title = eng.get("application") or eng.get("client") or "Fix retest report"
    who = " · ".join(escape(f"{label}: {eng[k]}") for k, label in
                     (("client", "Client"), ("auditor", "Auditor"), ("reference", "Reference")) if eng.get(k))
    table = "".join(
        f'<tr><td><a href="#{escape(r["id"], quote=True)}">{escape(r["id"])}</a></td><td>{escape(r["title"])}</td>'
        f"<td>{escape(r['info'].get('severity', ''))}</td><td>{_tag(r['verdict'])}</td><td>{len(r['rounds'])}</td></tr>" for r in rows)
    if "signature" in s:
        signed = (f"Signed by key <code>{fingerprint(base64.b64decode(s['public_key']))}</code>. To check it, run "
                  "<code>purpleops check</code> on the evidence folder and compare this key with the one your auditor gave you.")
    else:
        signed = "This report is not signed, so it cannot show who made it."
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(title)}: fix retest</title>
<style>{_CSS}</style></head><body>
<h1>{escape(title)}</h1><p class="meta">Fix retest report · {_when(e['created'])}{'<br>' + who if who else ''}</p>
<p class="big"><b>{head}.</b> {'Every fix held.' if proven == total and total else f'{total - proven} still need{"s" if total - proven == 1 else ""} work.'}</p>
<p>{escape(_environment(rows))}</p>
<div class="scroll"><table><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Result</th><th>Rounds</th></tr>{table}</table></div>
{''.join(_finding(r) for r in rows)}
<section><h2>About this report</h2>
<p>A fix counts as proven only if the attack worked before, fails every time now, fails on the related endpoints listed, and normal requests still work. Anything unclear is reported as inconclusive.</p>
<p>This is test evidence for the findings listed. It is not a certificate, a full security test or an audit opinion.</p>
<p>{signed}</p><p class="meta">Report digest: <code>{escape(s['digest'])}</code><br>{escape(e['tool'])}</p></section>
</body></html>"""
