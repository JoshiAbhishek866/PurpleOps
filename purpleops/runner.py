"""Sends the requests in a finding and decides the verdict."""
from __future__ import annotations

import hashlib
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import httpx

from purpleops import __version__
from purpleops.case import Case, CaseError, Probe
from purpleops.redact import redact_string
from purpleops.scope import ScopeEnforcer

PROVEN = "PROVEN"
NOT_FIXED = "NOT_FIXED"
PARTIAL = "PARTIAL"
BREAKS_USERS = "BREAKS_USERS"
MITIGATED = "MITIGATED"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_TESTED = "NOT_TESTED"

MEANING = {
    PROVEN: "The attack worked before, fails now, and normal users still get through.",
    NOT_FIXED: "The attack still works.",
    PARTIAL: "The reported request is fixed, but the same attack still works somewhere else.",
    BREAKS_USERS: "The attack is stopped, but normal requests that used to work now fail.",
    MITIGATED: "A firewall stops the attack, but the application behind it is still vulnerable.",
    INCONCLUSIVE: "There is not enough evidence to say the fix works. Do not close the finding.",
    NOT_TESTED: "This finding was not tested.",
}

# Statuses that say "I could not answer", not "the attack was handled".
_UNCLEAR = {408, 425, 429}
_ENV = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")


def _expand(value: str) -> str:
    """Replace ${NAME} with an environment variable, so secrets stay out of finding files."""
    def repl(m: "re.Match") -> str:
        if not os.environ.get(m.group(1)):
            raise CaseError(f"environment variable {m.group(1)} is not set")
        return os.environ[m.group(1)]
    return _ENV.sub(repl, value)


def _secrets(case: Case) -> List[str]:
    """Header values that came from the environment, longest first, with each cookie and token on its own."""
    found = set()
    for probe in case.probes:
        for raw in probe.headers.values():
            value = _expand(raw)
            if value != raw:
                found.add(value)
                for part in re.split(r"[;\s]+", value):
                    found.add(part)
                    found.add(part.partition("=")[2])
    return sorted((s for s in found if len(s) >= 6), key=len, reverse=True)


def _raw_target(base: str, probe: Probe) -> bytes:
    """
    The exact path and query to send.

    HTTP libraries tidy URLs up: "/a/../b" becomes "/b". For a path traversal
    finding that would quietly remove the attack, so the path is sent as written.
    Only characters that are illegal on the wire are encoded.
    """
    target = urlsplit(base).path.rstrip("/") + probe.path
    if probe.params:
        target += ("&" if "?" in target else "?") + str(httpx.QueryParams(probe.params))
    return re.sub(rb"[^\x21-\x7e]", lambda m: b"%%%02X" % m.group()[0], target.encode())


def _send(client: httpx.Client, base: str, probe: Probe, secrets: List[str]) -> Dict[str, Any]:
    """Send one request. Redirects are recorded, never followed, so we cannot leave scope."""
    started = time.monotonic()
    record: Dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    try:
        r = client.request(
            probe.method, base, headers={k: _expand(v) for k, v in probe.headers.items()},
            json=probe.json_body, data=probe.form or None,
            content=probe.body.encode() if probe.body else None,
            extensions={"target": _raw_target(base, probe)},
        )
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return {**record, "error": type(exc).__name__, "matched": False, "clear": False}
    # Redact first and cut second, or half a secret could survive at the cut.
    text = r.text
    for secret in secrets:
        text = text.replace(secret, "[REDACTED_SECRET]")
    login_refused = r.status_code == 401 and bool(probe.login)
    return {
        **record,
        "status": r.status_code,
        "ms": int((time.monotonic() - started) * 1000),
        "bytes": len(r.content),
        "body_sha256": hashlib.sha256(r.content).hexdigest(),
        "body_start": redact_string(text[:5000])[:300],
        "matched": probe.match.matches(r.status_code, r.text),
        "clear": r.status_code not in _UNCLEAR and r.status_code < 500,
        **({"login_refused": True} if login_refused else {}),
    }


def observe(case: Case, target: str, *, scope: Optional[ScopeEnforcer] = None, repeat: int = 3,
            allow_writes: bool = False, delay: float = 0.1, timeout: float = 10.0,
            verify_tls: bool = True) -> Dict[str, Any]:
    """Run every request in the finding against one target and record what came back."""
    (scope or ScopeEnforcer()).enforce(target)
    if urlsplit(target).scheme not in ("http", "https"):
        raise CaseError("the target must start with http:// or https://")
    if case.writes and not allow_writes:
        raise CaseError(f"these requests could change data: {', '.join(case.writes)}. "
                        "Use --allow-writes if that is safe on this target.")
    if repeat < 1:
        raise CaseError("repeat must be at least 1")
    secrets = _secrets(case)

    def run(client: httpx.Client, probe: Probe) -> Dict[str, Any]:
        tries = []
        for _ in range(repeat):
            tries.append(_send(client, target, probe, secrets))
            time.sleep(delay)
        return {
            "name": probe.name,
            "request": {"method": probe.method, "path": probe.path, "params": probe.params,
                        "logged_in": bool(probe.login)},
            "tries": tries,
            "any_match": any(t["matched"] for t in tries),
            "all_match": all(t["matched"] for t in tries),
            "all_clear": all(t["clear"] for t in tries),
        }

    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False, verify=verify_tls,
                      headers={"User-Agent": f"PurpleOps/{__version__} (authorised fix retest)"}) as client:
        return {
            "target": target,
            "case_digest": case.digest,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "repeat": repeat,
            "tls_verified": verify_tls,
            "attack": run(client, case.attack),
            "related": [run(client, p) for p in case.related],
            "good_traffic": [run(client, p) for p in case.good_traffic],
        }


def judge(case: Case, before: Dict[str, Any], after: Dict[str, Any],
          origin: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Compare before and after. PROVEN has to be earned: any doubt gives INCONCLUSIVE.

    An attack counts as working if it worked even once. A good request counts
    as healthy only if it worked every time.
    """
    runs = [("before", before), ("after", after)] + ([("origin", origin)] if origin else [])
    changed = [name for name, seen in runs if seen.get("case_digest") != case.digest]
    if changed:
        # The recorded rows may not line up with this file any more, so do not compare them.
        return _result(INCONCLUSIVE, [f"The finding file was edited after the '{n}' run. Capture again." for n in changed], [])

    bad: List[tuple] = []      # (verdict, reason)
    unclear: List[str] = []

    if not before["attack"]["any_match"]:
        unclear.append("The attack did not work before the fix, so blocking it now proves nothing.")

    if after["attack"]["any_match"]:
        bad.append((NOT_FIXED, "The reported attack still works."))
    elif not after["attack"]["all_clear"]:
        unclear.append("The attack got an error, a rate limit or no answer. That is not the same as being fixed.")

    for r in after["related"]:
        if r["any_match"]:
            bad.append((PARTIAL, f"The same attack still works on: {r['name']}"))
        elif not r["all_clear"]:
            unclear.append(f"No clear answer from related endpoint: {r['name']}")

    if not after["good_traffic"]:
        unclear.append("No normal requests were tested, so a site that is simply down would look fixed.")
    # Many sites answer 200 with a maintenance or login page, so at least one
    # normal request has to look at what came back, not just the status.
    real = [p for p in case.good_traffic if p.match.reads_body]
    if case.good_traffic and not real:
        unclear.append("The normal requests only check the status code, so a maintenance page would pass. "
                       "Add body_contains to at least one.")
    # An attack sent with an expired login also "fails". A normal request with
    # the same login shows that the login still works.
    if any(p.login and not any(p.login <= g.login for g in real) for p in [case.attack, *case.related]):
        unclear.append("The attack uses a login, but no normal request uses the same login and checks the page "
                       "content. An expired login would look like a fix.")
    was_ok = [g["all_match"] for g in before["good_traffic"]]
    for i, g in enumerate(after["good_traffic"]):
        if g["all_match"]:
            continue
        if any(t.get("login_refused") for t in g["tries"]):
            unclear.append(f"The login was refused (401), so it may have expired: {g['name']}")
        elif not g["all_clear"]:
            unclear.append(f"Normal request got an error or no answer: {g['name']}")
        elif was_ok[i]:
            bad.append((BREAKS_USERS, f"Normal request worked before and fails now: {g['name']}"))
        else:
            unclear.append(f"Normal request already failed before the fix, so it tells us nothing: {g['name']}")

    if origin is not None:
        behind = [origin["attack"], *origin["related"]]
        if any(p["any_match"] for p in behind):
            bad.append((MITIGATED, "The attack still works when the firewall is bypassed."))
        elif not all(p["all_clear"] for p in behind):
            unclear.append("No clear answer from the application behind the firewall.")
        elif not all(g["all_match"] for g in origin["good_traffic"]):
            unclear.append("Normal requests fail behind the firewall, so the attack failing there proves nothing.")

    order = [NOT_FIXED, PARTIAL, BREAKS_USERS, MITIGATED]
    if bad:
        verdict = min((v for v, _ in bad), key=order.index)
    else:
        verdict = INCONCLUSIVE if unclear else PROVEN

    notes = ["Only the requests listed here were sent. Other ways to exploit the same bug were not tried."]
    if any(t.get("status", 0) < 300 for t in after["attack"]["tries"] if "status" in t):
        notes.append("The server still answers the attack with a normal page. The result is based on what the page "
                     "contains, so check that the data it looks for was not simply removed.")
    if origin is None:
        notes.append("Only this address was tested. If a firewall sits in front of it, the application "
                     "behind the firewall was not tested directly.")
    if not case.related:
        notes.append("No related endpoints were listed, so this covers the reported request only.")
    if before["target"] != after["target"]:
        notes.append(f"Before and after were run on different addresses: {before['target']} and {after['target']}.")
    if not all(seen["tls_verified"] for _, seen in runs):
        notes.append("Certificate checks were turned off, so the server's identity was not confirmed.")
    return _result(verdict, [r for _, r in bad] + unclear, notes)


def _result(verdict: str, reasons: List[str], notes: List[str]) -> Dict[str, Any]:
    return {"verdict": verdict, "meaning": MEANING[verdict], "reasons": reasons, "notes": notes}
