"""Sends the requests in a case and decides the verdict."""
from __future__ import annotations

import hashlib
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from src.proof.case import Case, CaseError, Probe
from src.utils.pii_redactor import redact_string
from src.utils.scope_enforcer import ScopeEnforcer

PROVEN = "PROVEN"
NOT_FIXED = "NOT_FIXED"
PARTIAL = "PARTIAL"
BREAKS_USERS = "BREAKS_USERS"
MITIGATED = "MITIGATED"
INCONCLUSIVE = "INCONCLUSIVE"

MEANING = {
    PROVEN: "The attack worked before, fails now, and normal users still get through.",
    NOT_FIXED: "The attack still works.",
    PARTIAL: "The reported request is fixed, but the same attack still works somewhere else.",
    BREAKS_USERS: "The attack is stopped, but normal requests that used to work now fail.",
    MITIGATED: "A firewall stops the attack, but the application behind it is still vulnerable.",
    INCONCLUSIVE: "There is not enough evidence to say the fix works. Do not close the finding.",
}

# Statuses that say "I could not answer", not "the attack was handled".
_UNCLEAR = {408, 425, 429}
_ENV = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")


def _expand(value: str) -> str:
    """Replace ${NAME} with an environment variable, so secrets stay out of case files."""
    def repl(m: re.Match) -> str:
        if m.group(1) not in os.environ:
            raise CaseError(f"environment variable {m.group(1)} is not set")
        return os.environ[m.group(1)]
    return _ENV.sub(repl, value)


def _secrets(case: Case) -> List[str]:
    """Header values that came from the environment, longest first, plus the part after 'Bearer '."""
    found = set()
    for probe in case.probes:
        for raw in probe.headers.values():
            value = _expand(raw)
            if value != raw:
                found.update({value, value.split()[-1] if value.split() else value})
    return sorted((s for s in found if s), key=len, reverse=True)


def _send(client: httpx.Client, base: str, probe: Probe, secrets: List[str]) -> Dict[str, Any]:
    """Send one request. Redirects are recorded, never followed, so we cannot leave scope."""
    started = time.monotonic()
    record: Dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat()}
    headers = {k: _expand(v) for k, v in probe.headers.items()}
    try:
        r = client.request(
            probe.method, base.rstrip("/") + probe.path, params=probe.params or None,
            headers=headers, json=probe.json_body, data=probe.form or None,
        )
    except httpx.HTTPError as exc:
        return {**record, "error": type(exc).__name__, "matched": False, "clear": False}
    # Redact first and cut second, or half a secret could survive at the cut.
    text = r.text
    for secret in secrets:
        text = text.replace(secret, "[REDACTED_SECRET]")
    return {
        **record,
        "status": r.status_code,
        "ms": int((time.monotonic() - started) * 1000),
        "bytes": len(r.content),
        "body_sha256": hashlib.sha256(r.content).hexdigest(),
        "body_start": redact_string(text[:5000])[:300],
        "matched": probe.match.matches(r.status_code, r.text),
        "clear": r.status_code not in _UNCLEAR and r.status_code < 500,
    }


def observe(case: Case, target: str, *, scope: Optional[ScopeEnforcer] = None, repeat: int = 3,
            allow_writes: bool = False, delay: float = 0.1, timeout: float = 10.0) -> Dict[str, Any]:
    """Run every request in the case against one target and record what came back."""
    (scope or ScopeEnforcer()).enforce(target)
    if case.writes and not allow_writes:
        raise CaseError(f"these requests could change data: {case.writes}. "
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
            "request": {"method": probe.method, "path": probe.path, "params": probe.params},
            "tries": tries,
            "any_match": any(t["matched"] for t in tries),
            "all_match": all(t["matched"] for t in tries),
            "all_clear": all(t["clear"] for t in tries),
        }

    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                      headers={"User-Agent": "PurpleOps-FixProof/0.1"}) as client:
        return {
            "target": target,
            "case_digest": case.digest,
            "at": datetime.now(timezone.utc).isoformat(),
            "repeat": repeat,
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
    bad: List[tuple] = []      # (verdict, reason)
    unclear: List[str] = []

    for name, seen in (("before", before), ("after", after), ("origin", origin)):
        if seen is not None and seen.get("case_digest") != case.digest:
            unclear.append(f"The '{name}' run used a different version of the case file.")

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
    was_ok = {i: g["all_match"] for i, g in enumerate(before["good_traffic"])}
    for i, g in enumerate(after["good_traffic"]):
        if g["all_match"]:
            continue
        if not g["all_clear"]:
            unclear.append(f"Normal request got an error or no answer: {g['name']}")
        elif was_ok.get(i):
            bad.append((BREAKS_USERS, f"Normal request worked before and fails now: {g['name']}"))
        else:
            unclear.append(f"Normal request already failed before the fix, so it tells us nothing: {g['name']}")

    if origin is not None:
        behind = [origin["attack"], *origin["related"]]
        if any(p["any_match"] for p in behind):
            bad.append((MITIGATED, "The attack still works when the firewall is bypassed."))
        elif not all(p["all_clear"] for p in behind):
            unclear.append("No clear answer from the application behind the firewall.")

    order = [NOT_FIXED, PARTIAL, BREAKS_USERS, MITIGATED]
    if bad:
        verdict = min((v for v, _ in bad), key=order.index)
    elif unclear:
        verdict = INCONCLUSIVE
    else:
        verdict = PROVEN

    notes = ["Only the requests listed here were sent. Other ways to exploit the same bug were not tried."]
    if origin is None:
        notes.append("Only the public address was tested. If a firewall sits in front, pass --origin "
                     "to check whether the application itself was fixed.")
    if not case.related:
        notes.append("No related endpoints were listed, so this covers the reported request only.")
    if before["target"] != after["target"]:
        notes.append(f"Before and after were run on different addresses: {before['target']} and {after['target']}.")
    return {"verdict": verdict, "meaning": MEANING[verdict],
            "reasons": [r for _, r in bad] + unclear, "notes": notes}
