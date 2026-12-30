"""Compares the recorded runs and decides the verdict. Nothing is sent from here."""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

from purpleops.case import Case, Match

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
_GONE = ("The attack worked before and now gets 'not found' (404), and normal users still get through. "
         "If the page has moved, test its new address too.")


def codes(row: Dict[str, Any]) -> str:
    """What came back, in order, without repeats: '403' or '200, 403'."""
    return ", ".join(dict.fromkeys(
        str(t.get("status", t.get("error", "no answer"))) + (" but too long or endless" if t.get("cut_short") and not t["matched"] else "")
        for t in row["tries"]))


def gaps(case: Case) -> List[str]:
    """What is missing from the finding file itself, so that no retest could prove the fix."""
    if not case.good_traffic:
        return ["No normal requests are listed, so a site that is simply down would look fixed."]
    out = []
    # Many sites answer 200 with a maintenance or login page, so at least one
    # normal request has to look at what came back, not just the status.
    real = [p for p in case.good_traffic if p.match.looks_inside]
    if not real:
        out.append("The normal requests only check the status code, so a maintenance page would pass. "
                   "Add body_contains to at least one.")
    # An attack sent with an expired login also "fails". A normal request with
    # the same login shows that the login still works.
    if any(p.login and not any(p.login <= g.login for g in real) for p in [case.attack, *case.related]):
        out.append("The attack uses a login, but no normal request uses the same login and checks the page "
                   "content. An expired login would look like a fix.")
    # The same goes for a form token, unless fixed_if says what the right refusal looks like.
    if any(p.one_time and not (p.fixed and p.fixed.looks_inside) and not any(p.one_time <= g.one_time for g in real)
           for p in [case.attack, *case.related]):
        out.append("The attack sends a form token that may run out, and then it would fail without any fix. "
                   "Add fixed_if with text from the right refusal, or send the same token in a normal request.")
    return out


Found = Tuple[List[Tuple[str, str]], List[str]]  # (verdict, reason) for each problem, and what is unclear


def judge(case: Case, before: Dict[str, Any], after: Dict[str, Any],
          origin: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Compare before and after. PROVEN has to be earned: any doubt gives INCONCLUSIVE.

    An attack counts as working if it worked even once. A good request counts
    as healthy only if it worked every time.
    """
    runs = [before, after] + ([origin] if origin else [])
    if any(run["attack"].get("digest") != case.attack.digest for run in runs):
        return _result(INCONCLUSIVE, ["The attack, or how it is recognised, was edited after the capture. Undo that "
                                      "edit, or capture again where the bug still exists."])
    stopped_by = _who_stopped(runs)
    found = [_attacks(case, after, origin, stopped_by), _users(before, after, stopped_by)] + ([_behind(origin)] if origin else [])
    bad = [b for problems, _ in found for b in problems]
    unclear = [u for _, doubts in found for u in doubts] + gaps(case)
    if not before["attack"]["any_match"]:
        unclear.append("The attack did not work before the fix, so blocking it now proves nothing.")

    order = [NOT_FIXED, PARTIAL, BREAKS_USERS, MITIGATED]
    verdict = min((v for v, _ in bad), key=order.index) if bad else INCONCLUSIVE if unclear else PROVEN
    gone = verdict == PROVEN and case.attack.fixed is None and all(t["status"] in (404, 410) for t in after["attack"]["tries"])
    return _result(verdict, [r for _, r in bad] + unclear, _notes(case, before, after, origin), _GONE if gone else "")


def _who_stopped(runs: List[Dict[str, Any]]) -> Callable[[Dict[str, Any]], str]:
    """Returns a function that names who answered a request instead of the application, if anyone did."""
    # Every server that gave an answer we were looking for. If another one
    # answers, the request was stopped on the way to the application.
    usual = {t.get("server", "") for run in runs for row in [run["attack"], *run["related"], *run["good_traffic"]]
             for t in row["tries"] if t["matched"]}

    def stopped_by(t: Dict[str, Any]) -> str:
        if t.get("firewall") == "challenge":
            return "a CAPTCHA or browser check, which a person can pass"
        if t.get("firewall"):
            return "a firewall's block page"
        if t.get("server") and t["server"] not in usual:
            return f"{t['server']} and not by {' or '.join(sorted(usual - {''})) or 'the usual server'}"
        return ""
    return stopped_by


def _attacks(case: Case, after: Dict[str, Any], origin: Optional[Dict[str, Any]], stopped_by: Callable) -> Found:
    """Does the reported attack, or the same attack on a related endpoint, still work?"""
    def doubt(row: Dict[str, Any], fixed: Optional[Match]) -> str:
        """Why 'the attack failed' may not mean 'the application was fixed'."""
        # A gateway that is meant to stop the attack can be named: fixed_if: {header_regex: {Server: kong}}
        named = fixed is not None and any(n.lower() == "server" for n in fixed.header_regex)
        who = "" if named else next(filter(None, map(stopped_by, row["tries"])), "")
        if who:
            return (f"The attack was answered by {who}, so the application itself was not tested. "
                    "Use --origin to test behind the firewall, or let this tester through it.")
        if all(t.get("from_cache") for t in row["tries"]):
            return "The answer to the attack came from a cache, so it may be older than the fix. Clear the cache and run again."
        if fixed is not None and not all(t.get("fixed") for t in row["tries"]):
            return f"The attack fails, but not with the answer that fixed_if describes. It got: {codes(row)}."
        return ""

    bad: List[Tuple[str, str]] = []
    doubts: Dict[str, List[str]] = {}
    # The origin shows the application itself, so if it was tested, it settles the doubts about the front.
    shown = origin or after
    for probe, row, deciding in zip([case.attack, *case.related], [after["attack"], *after["related"]],
                                    [shown["attack"], *shown["related"]], strict=True):
        if row["any_match"]:
            text = ("The reported attack still works." if probe is case.attack else f"The same attack still works on: {row['name']}.")
            if all(t.get("from_cache") for t in row["tries"] if t["matched"]):
                text += " The answer came from a cache, so clear the cache and run again."
            bad.append((NOT_FIXED if probe is case.attack else PARTIAL, text))
            continue
        if not row["all_clear"]:
            why = f"The attack got an error, a rate limit or no answer ({codes(row)}). That is not the same as being fixed."
        elif deciding["any_match"] or not deciding["all_clear"]:
            continue  # _behind() reports this
        else:
            why = doubt(deciding, probe.fixed)
        if why:
            doubts.setdefault(why, []).append(row["name"])
    # Say each doubt once, and name the requests if it is not just about the reported one.
    return bad, [why if names == [after["attack"]["name"]] else f"{why} Requests: {', '.join(names)}." for why, names in doubts.items()]


def _users(before: Dict[str, Any], after: Dict[str, Any], stopped_by: Callable) -> Found:
    """Do normal users still get through?"""
    first = [g["tries"][0] for g in after["good_traffic"]]  # sent before the attack, so nothing we did changed the answer
    if first and not any(t["matched"] or t.get("login_refused") for t in first):
        who = [stopped_by(t) for t in first]
        if all(who):
            return [], [f"Every normal request was answered by {who[0]}. That may stop this tool and not real users."]
        # The same normal-looking page for everything is what a site in maintenance does.
        pages = first if len(first) > 1 else [*first, after["attack"]["tries"][0]]
        if first[0].get("status", 999) < 400 and len({t.get("body_sha256") for t in pages}) == 1:
            return [], [f"The target gave the same answer to every request ({first[0]['status']}), so it may be in maintenance."]

    bad, unclear = [], []
    was_ok = {g["digest"]: g["all_match"] for g in before["good_traffic"]}
    for g in after["good_traffic"]:
        if g["all_match"]:
            continue
        what = f"{g['name']} ({codes(g)})"
        worked = [t["matched"] for t in g["tries"]]
        if any(t.get("login_refused") for t in g["tries"]):
            unclear.append(f"The login was refused, so it may be wrong or have expired: {what}")
        elif any(t.get("firewall") == "challenge" for t in g["tries"]):
            unclear.append(f"A normal request got a CAPTCHA or browser check. That stops this tool, but maybe not real users: {what}")
        elif not g["all_clear"]:
            unclear.append(f"Normal request got an error or no answer: {what}")
        elif worked[0] and worked == sorted(worked, reverse=True):  # worked, then stopped working for good
            unclear.append(f"Normal request worked until the attack was sent. The target may have blocked this tester: {what}")
        elif was_ok.get(g["digest"]):
            check = ". It uses a login, so make sure that login is still valid" if g["request"]["logged_in"] else ""
            bad.append((BREAKS_USERS, f"Normal request worked before and fails now: {what}{check}"))
        elif g["digest"] in was_ok:
            unclear.append(f"Normal request already failed before the fix, so it tells us nothing: {what}")
        else:
            unclear.append(f"Normal request fails now, and there is no earlier answer to compare it with: {what}")
    return bad, unclear


def _behind(origin: Dict[str, Any]) -> Found:
    """Is the application behind the firewall still vulnerable?"""
    attacks = [origin["attack"], *origin["related"]]
    if any(p["any_match"] for p in attacks):
        return [(MITIGATED, "The attack still works when the firewall is bypassed.")], []
    if not all(p["all_clear"] for p in attacks):
        return [], ["No clear answer from the application behind the firewall."]
    failed = [f"{g['name']} ({codes(g)})" for g in origin["good_traffic"] if not g["all_match"]]
    if failed:
        return [], [f"Normal requests fail behind the firewall, so the attack failing there proves nothing: {', '.join(failed)}. "
                    "If the application goes by another site name there, set --origin-host."]
    return [], []


def _notes(case: Case, before: Dict[str, Any], after: Dict[str, Any], origin: Optional[Dict[str, Any]]) -> List[str]:
    """What the result does not cover, said out loud."""
    notes = ["Only the requests listed here were sent. Other ways to exploit the same bug were not tried."]
    if before.get("source"):
        notes.append(f"The answer from before the fix was not collected by this tool. It was saved in {before['source']['file']}.")
    reads_page = case.attack.match.body_contains or case.attack.match.body_regex
    if reads_page and case.attack.fixed is None and any(t.get("status", 999) < 300 for t in after["attack"]["tries"]):
        notes.append("The server still answers the attack with a normal page. The result is based on what the page "
                     "contains, so check that the data it looks for was not simply removed.")
    if origin is None:
        notes.append("Only this address was tested. If a firewall sits in front of it, the application "
                     "behind the firewall was not tested directly.")
    if not case.related:
        notes.append("No related endpoints were listed, so this covers the reported request only.")
    for r in after["related"]:
        if all(t.get("status") in (404, 405, 410) for t in r["tries"]):
            notes.append(f"This related endpoint answered {codes(r)}, so check that its address is right: {r['name']}")
    if before["target"] != after["target"]:
        notes.append(f"Before and after were run on different addresses: {before['target']} and {after['target']}.")
    if any(run["tls_verified"] is False for run in (before, after, origin) if run):
        notes.append("Certificate checks were turned off, so the server's identity was not confirmed.")
    return notes


def _result(verdict: str, reasons: List[str], notes: Optional[List[str]] = None, meaning: str = "") -> Dict[str, Any]:
    return {"verdict": verdict, "meaning": meaning or MEANING[verdict], "reasons": reasons, "notes": notes or []}
