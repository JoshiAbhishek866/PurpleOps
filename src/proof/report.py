"""Writes the evidence file and a readable report, and checks evidence for edits."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from html import escape
from typing import Any, Dict, Optional

from src.proof.case import Case


def _seal(payload: Dict[str, Any], key: str) -> Dict[str, str]:
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    if key:
        return {"type": "hmac-sha256", "value": hmac.new(key.encode(), data, hashlib.sha256).hexdigest()}
    return {"type": "sha256-unsigned", "value": hashlib.sha256(data).hexdigest()}


def build_evidence(case: Case, before: Dict, after: Dict, origin: Optional[Dict], result: Dict) -> Dict[str, Any]:
    payload = {
        "tool": "PurpleOps fix proof 0.1",
        "created": datetime.now(timezone.utc).isoformat(),
        "case": {"id": case.id, "title": case.title, "severity": case.severity,
                 "cwe": case.cwe, "digest": case.digest},
        "result": result,
        "before": before, "after": after, "origin": origin,
    }
    return {"evidence": payload, "seal": _seal(payload, os.getenv("PROOF_SIGNING_KEY", ""))}


def check_evidence(doc: Dict[str, Any]) -> tuple[bool, str]:
    """
    Check an evidence file against its seal.

    An unsigned seal only catches accidental changes: anyone who edits the file
    can recompute it. Set PROOF_SIGNING_KEY to detect deliberate edits.
    """
    seal = doc.get("seal") or {}
    signed = seal.get("type") == "hmac-sha256"
    key = os.getenv("PROOF_SIGNING_KEY", "")
    if signed and not key:
        return False, "This file is signed. Set PROOF_SIGNING_KEY to check it."
    if key and not signed:
        return False, "A signing key is set, but this file is not signed."
    expected = _seal(doc.get("evidence") or {}, key if signed else "")
    if not hmac.compare_digest(expected["value"], str(seal.get("value", ""))):
        return False, "The file was changed after it was created, or the signing key is different."
    return True, "Signature is valid." if signed else "No accidental changes. The file is unsigned, so this does not rule out deliberate edits."


_COLOUR = {"PROVEN": "#1a7f4b", "MITIGATED": "#9a6700", "INCONCLUSIVE": "#57606a"}
_CSS = """
body{font:16px/1.5 system-ui,sans-serif;max-width:860px;margin:40px auto;padding:0 20px;color:#1f2328;background:#fff}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px}
.meta{color:#57606a}.verdict{color:#fff;padding:16px 20px;border-radius:8px;margin:24px 0}
.verdict b{font-size:22px;display:block}table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px;border-bottom:1px solid #d0d7de;vertical-align:top}
code{font:13px ui-monospace,monospace;overflow-wrap:anywhere}@media print{body{margin:0}}
"""


def _answer(row: Optional[Dict], kind: str) -> str:
    if row is None:
        return "not run"
    codes = ", ".join(str(t.get("status", t.get("error", "?"))) for t in row["tries"])
    if kind == "attack":
        word = "attack works" if row["any_match"] else "attack fails" if row["all_clear"] else "unclear"
    else:
        word = "works" if row["all_match"] else "fails" if row["all_clear"] else "unclear"
    return f"{word} ({codes})"


def render_html(doc: Dict[str, Any]) -> str:
    """Everything from the case or the target is escaped: it contains attack strings by design."""
    e = doc["evidence"]
    res, case = e["result"], e["case"]
    has_origin = e["origin"] is not None

    def rows(section: str, kind: str) -> str:
        out = []
        after_rows = [e["after"]["attack"]] if section == "attack" else e["after"][section]
        for i, a in enumerate(after_rows):
            def pick(run):
                if run is None:
                    return None
                items = [run["attack"]] if section == "attack" else run[section]
                return items[i] if i < len(items) else None
            req = a["request"]
            q = "&".join(f"{k}={v}" for k, v in (req["params"] or {}).items())
            cells = [f"{escape(a['name'])}<br><code>{escape(req['method'])} {escape(req['path'])}{'?' if q else ''}{escape(q)}</code>",
                     escape(_answer(pick(e["before"]), kind)), escape(_answer(a, kind))]
            if has_origin:
                cells.append(escape(_answer(pick(e["origin"]), kind)))
            out.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
        return "".join(out)

    head = "<tr><th>Request</th><th>Before</th><th>After</th>" + ("<th>Behind firewall</th>" if has_origin else "") + "</tr>"

    def table(title: str, section: str, kind: str) -> str:
        body = rows(section, kind)
        return f"<h2>{title}</h2>" + (f"<table>{head}{body}</table>" if body else "<p>None listed.</p>")

    def bullets(title: str, items) -> str:
        return f"<h2>{title}</h2><ul>" + "".join(f"<li>{escape(x)}</li>" for x in items) + "</ul>" if items else ""

    behind = f"Behind firewall: {escape(e['origin']['target'])} at {escape(e['origin']['at'])}<br>" if has_origin else ""
    sub = " · ".join(escape(x) for x in (case["id"], case["severity"], case["cwe"]) if x)
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Fix proof {escape(case['id'])}</title>
<style>{_CSS}</style></head><body>
<h1>{escape(case['title'])}</h1><div class="meta">{sub}</div>
<div class="verdict" style="background:{_COLOUR.get(res['verdict'], '#b42318')}"><b>{escape(res['verdict'].replace('_', ' '))}</b>{escape(res['meaning'])}</div>
{bullets('Why', res['reasons'])}
{table('Reported attack', 'attack', 'attack')}
{table('Same attack on related endpoints', 'related', 'attack')}
{table('Normal user requests', 'good_traffic', 'good')}
{bullets('What this does not cover', res['notes'])}
<h2>Record</h2><p class="meta">Before: {escape(e['before']['target'])} at {escape(e['before']['at'])}<br>
After: {escape(e['after']['target'])} at {escape(e['after']['at'])}<br>
{behind}Each request sent {int(e['after']['repeat'])} time(s). Seal: {escape(doc['seal']['type'])} <code>{escape(doc['seal']['value'])}</code></p>
<p class="meta">This is test evidence for one finding. It is not a certificate or an audit opinion.</p>
</body></html>"""
