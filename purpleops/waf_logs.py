"""
Turns AWS WAF logs into normal-user requests for a finding.

WAF logs do not hold the page that came back, so add body_contains to at least
one of the requests by hand.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List
from urllib.parse import parse_qsl

from purpleops.redact import redact_string

_SECRET_NAME = re.compile(r"token|secret|passw|auth|session|sid|key|code|otp|signature|email|phone", re.I)


def good_traffic_from_waf_logs(lines: Iterable[str], limit: int = 25) -> List[Dict[str, Any]]:
    """
    Pick a varied sample of allowed GET requests, most common first.

    - Only GET, because replaying a write could change data.
    - Only requests WAF allowed and no rule counted, so attacks seen in Count
      mode are not mistaken for normal users.
    - Requests with secret-looking or personal values are skipped, not masked:
      a masked value would no longer be the same request.
    """
    seen: Dict[tuple, Dict[str, Any]] = {}
    for line in lines:
        try:
            log = json.loads(line)
            req = log["httpRequest"]
            uri = str(req["uri"])
        except (ValueError, KeyError, TypeError):
            continue
        if log.get("action") != "ALLOW" or req.get("httpMethod") != "GET":
            continue
        if log.get("nonTerminatingMatchingRules") or any(
            g.get("nonTerminatingMatchingRules") or g.get("terminatingRule") or g.get("excludedRules")
            for g in log.get("ruleGroupList") or []
        ):
            continue
        if not uri.startswith("/") or uri.startswith("//"):
            continue
        params = dict(parse_qsl(req.get("args") or "", keep_blank_values=True))
        text = uri + " " + " ".join(params.values())
        if any(_SECRET_NAME.search(k) for k in params) or redact_string(text) != text:
            continue
        shape = (uri, tuple(sorted(params)))
        entry = seen.setdefault(shape, {"count": 0, "uri": uri, "params": params})
        entry["count"] += 1
        # Values with punctuation are the ones strict rules tend to break, so prefer them.
        odd = lambda p: sum(not c.isalnum() for v in p.values() for c in v)  # noqa: E731
        if odd(params) > odd(entry["params"]):
            entry["params"] = params
    top = sorted(seen.values(), key=lambda s: -s["count"])[:limit]
    return [
        {"name": f"{s['uri']} (seen {s['count']}x)", "path": s["uri"],
         **({"params": s["params"]} if s["params"] else {}), "expect": {"status": [200]}}
        for s in top
    ]
