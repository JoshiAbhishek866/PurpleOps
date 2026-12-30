"""
Tests for the purpleops tool. Verdicts come from real local HTTP servers, not mocks.

The most important tests are the ones that try to get a PROVEN that was not earned.
"""
import base64
import copy
import datetime
import gzip
import itertools
import json
import re
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import httpx
import pytest
import yaml

import purpleops.evidence
from purpleops import audit
from purpleops.case import CaseError, load_case
from purpleops.cli import main as cli
from purpleops.demo.run import main as run_demo
from purpleops.demo.shop import _Server, running
from purpleops.evidence import SigningKeyError, check, create_key, seal
from purpleops.importers import import_file, parse_request, saved_answer
from purpleops.runner import observe
from purpleops.scope import ScopeEnforcer, ScopeError
from purpleops.verdict import gaps, judge
from purpleops.waf_logs import good_traffic_from_waf_logs

FINDING = Path(purpleops.__file__).parent / "demo" / "finding.yaml"
FAST = {"scope": ScopeEnforcer(["127.0.0.1"]), "repeat": 2, "delay": 0}
NOWHERE = "http://127.0.0.1:1"


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    monkeypatch.delenv("PURPLEOPS_SIGNING_KEY", raising=False)
    monkeypatch.setattr(purpleops.evidence, "DEFAULT_KEY", tmp_path / "no-default" / "signing.key")
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1")


@pytest.fixture
def raw():
    return yaml.safe_load(FINDING.read_text(encoding="utf-8"))


@pytest.fixture
def key(monkeypatch, tmp_path):
    path = tmp_path / "keys" / "signing.key"
    create_key(path)
    monkeypatch.setenv("PURPLEOPS_SIGNING_KEY", str(path))
    return path


def make(tmp_path, raw, name="finding.yaml"):
    f = tmp_path / name
    f.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return load_case(f)


@contextmanager
def server(reply, tls=None):
    """reply(handler) -> (status, body, headers), where headers is a dict or a list of pairs"""
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # keeps the connection open, as real servers do

        def log_message(self, *_):
            pass

        def _do(self):
            answer = reply(self)
            if answer is None:  # it has already written its own answer
                self.close_connection = True
                return
            status, body, headers = answer
            self.send_response_only(status)  # without Python's own Server header
            for k, v in headers.items() if isinstance(headers, dict) else headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            self.wfile.write(body.encode())
        do_GET = do_POST = _do
    s = _Server(("127.0.0.1", 0), H)
    if tls:
        s.socket = tls.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, args=(0.02,), daemon=True).start()
    try:
        yield f"http://127.0.0.1:{s.server_port}"
    finally:
        s.shutdown()
        s.server_close()


def before_fix(case):
    with running("vulnerable") as url:
        return observe(case, url, **FAST)


def verdict_against(case, reply, before=None):
    before = before or before_fix(case)
    with server(reply) as url:
        return judge(case, before, observe(case, url, **FAST))["verdict"]


# ── The demo ─────────────────────────────────────────────────────────────────

def test_demo_gives_the_right_verdict_for_each_attempt(tmp_path):
    out = tmp_path / "demo"
    assert run_demo(str(out)) == ["NOT_FIXED", "PARTIAL", "BREAKS_USERS", "MITIGATED", "PROVEN"]
    assert all(ok for _, ok, _ in audit.check_path(out))
    run_demo(str(out))  # can be run again


def test_demo_never_deletes_a_folder_it_did_not_make(tmp_path):
    (tmp_path / "mine.txt").write_text("keep")
    with pytest.raises(CaseError):
        run_demo(str(tmp_path))
    assert (tmp_path / "mine.txt").exists()


# ── Things that must never be called PROVEN ──────────────────────────────────

def test_attack_that_never_worked():
    case = load_case(FINDING)
    with running("fixed") as url:
        seen = observe(case, url, **FAST)
    assert judge(case, seen, seen)["verdict"] == "INCONCLUSIVE"


def test_site_down():
    case = load_case(FINDING)
    assert judge(case, before_fix(case), observe(case, NOWHERE, **FAST))["verdict"] == "INCONCLUSIVE"


@pytest.mark.parametrize("status", [408, 429, 500, 503])
def test_errors_and_rate_limits(status):
    assert verdict_against(load_case(FINDING), lambda h: (status, "no", {})) == "INCONCLUSIVE"


def test_maintenance_page_with_status_200(tmp_path, raw):
    page = lambda h: (200, "Back soon", {})  # noqa: E731
    assert verdict_against(load_case(FINDING), page) == "INCONCLUSIVE"
    raw["good_traffic"] = [{"path": "/search", "params": {"q": "mouse"}}]  # checks the status only
    assert verdict_against(make(tmp_path, raw), page) == "INCONCLUSIVE"


def test_no_normal_requests(tmp_path, raw):
    raw["good_traffic"] = []
    case = make(tmp_path, raw)
    with running("fixed") as url:
        assert judge(case, before_fix(case), observe(case, url, **FAST))["verdict"] == "INCONCLUSIVE"


def test_only_edits_to_the_attack_need_a_new_capture(tmp_path, raw):
    before = before_fix(make(tmp_path, raw))
    edited = copy.deepcopy(raw)
    edited.update(title="Typo corrected", severity="Low")
    edited["attack"].update(name="Better name", fixed_if={"body_contains": "[]"})
    edited["related"].append({"path": "/api/search?q=' OR '1'='1", "name": "Added later"})
    edited["good_traffic"].insert(0, {"path": "/reviews?q=nobody", "expect": {"body_contains": "No reviews"}})
    changes = [{"path": "/other"}, {"params": {"q": "x"}}, {"headers": {"X-A": "1"}}, {"vulnerable_if": {"body_contains": "never"}}]
    with running("fixed") as url:
        case = make(tmp_path, edited)
        assert judge(case, before, observe(case, url, **FAST))["verdict"] == "PROVEN"
        for change in changes:
            case = make(tmp_path, {**raw, "attack": {**raw["attack"], **change}})
            result = judge(case, before, observe(case, url, **FAST))
            assert result["verdict"] == "INCONCLUSIVE" and "edited after the capture" in result["reasons"][0]


def test_attack_that_works_only_sometimes(tmp_path, raw):
    raw["related"] = []
    case = make(tmp_path, raw)
    hits = []

    def flaky(h):
        if "OR" in h.path:
            hits.append(1)
            return 200, "INTERNAL supplier price list" if len(hits) == 2 else "[]", {}
        return 200, "Wireless mouse Great bag", {}
    assert verdict_against(case, flaky) == "NOT_FIXED"


# A small site where any user can read any account, until it is fixed.
def accounts(fixed=False, live="tok-alice-123", expired_page=None):
    def reply(h):
        if h.headers.get("Authorization") != f"Bearer {live}":
            return expired_page or (401, "log in", {})
        if h.path == "/account/1":
            return 200, "alice balance", {}
        return (403, "no", {}) if fixed else (200, "bob secret", {})
    return reply


def account_finding(good_login=True):
    login = {"headers": {"Authorization": "Bearer ${TOKEN}"}}
    return {
        "id": "A-1", "title": "Read another account",
        "attack": {"path": "/account/2", **login, "vulnerable_if": {"body_contains": "bob secret"}},
        "good_traffic": [{"path": "/account/1", **(login if good_login else {}), "expect": {"body_contains": "alice"}}],
    }


@pytest.mark.parametrize("expired_page", [
    None, (302, "", {"Location": "/login?next=/"}), (200, '<form><input name="p" type="password"></form>', {}), (200, "Please log in", {}),
    (403, "no", {})])
def test_expired_login_is_not_a_fix(tmp_path, monkeypatch, expired_page):
    monkeypatch.setenv("TOKEN", "tok-alice-123")
    case = make(tmp_path, account_finding())
    with server(accounts()) as url:
        before = observe(case, url, **FAST)
    assert verdict_against(case, accounts(fixed=True), before) == "PROVEN"
    # Still vulnerable, but the login has expired, so the attack "fails".
    with server(accounts(live="new", expired_page=expired_page)) as url:
        result = judge(case, before, observe(case, url, **FAST))
    if expired_page and expired_page[0] == 403:  # could be either, so the report asks to check the login first
        assert result["verdict"] == "BREAKS_USERS" and "login is still valid" in result["reasons"][0]
    else:
        assert result["verdict"] == "INCONCLUSIVE"


def test_login_that_no_normal_request_uses(tmp_path, monkeypatch):
    monkeypatch.setenv("TOKEN", "tok-alice-123")
    raw = account_finding(good_login=False)
    raw["good_traffic"][0]["path"] = "/public"
    case = make(tmp_path, raw)

    def site(live, fixed):
        inner = accounts(fixed, live)
        return lambda h: (200, "alice", {}) if h.path == "/public" else inner(h)
    with server(site("tok-alice-123", False)) as url:
        before = observe(case, url, **FAST)
    assert verdict_against(case, site("new", False), before) == "INCONCLUSIVE"


# A site that leaks unless "fixed", for trying out what can stand between the attack and the application.
NGINX = {"Server": "nginx/1.24"}


def simple_finding(**attack):
    return {"id": "S-1", "title": "Leak",
            "attack": {"path": "/a?q=bad", "vulnerable_if": {"body_contains": "LEAK"}, **attack},
            "good_traffic": [{"path": "/ok", "expect": {"body_contains": "hello"}}]}


def site(attack=(200, "LEAK", NGINX), normal=(200, "hello", NGINX)):
    return lambda h: attack if "bad" in h.path else normal


def retest(tmp_path, after, raw=None, origin=None, before=None):
    case = make(tmp_path, raw or simple_finding())
    with server(before or site()) as url:
        first = observe(case, url, **FAST)
    with server(after) as url:
        second = observe(case, url, **FAST)
    if origin:
        with server(origin) as url:
            return judge(case, first, second, observe(case, url, **FAST))
    return judge(case, first, second)


FIREWALLS = [
    (403, "Request blocked. Generated by cloudfront (CloudFront)", {"Server": "CloudFront"}),
    (403, "<h1>403 Forbidden</h1>", {"Server": "awselb/2.0"}),
    (403, "Sorry, you have been blocked", NGINX),
    (200, "The requested URL was rejected. Please consult with your administrator.", NGINX),
    (405, "", {"x-amzn-waf-action": "captcha"}),
    (202, "", {"x-amzn-waf-action": "challenge"}),
    (403, "Just a moment...", {"cf-mitigated": "challenge"}),
]


@pytest.mark.parametrize("block", FIREWALLS)
def test_firewall_rule_alone_is_never_proven(tmp_path, block):
    result = retest(tmp_path, site(attack=block))
    assert result["verdict"] == "INCONCLUSIVE" and "--origin" in result["reasons"][0]
    challenge = "waf-action" in str(block) or "cf-mitigated" in str(block)
    assert ("CAPTCHA" in result["reasons"][0]) == challenge
    # Testing behind the firewall settles it, one way or the other.
    assert retest(tmp_path, site(attack=block), origin=site())["verdict"] == "MITIGATED"
    assert retest(tmp_path, site(attack=block), origin=site(attack=(400, "bad input", NGINX)))["verdict"] == "PROVEN"


@pytest.mark.parametrize("status", [408, 425, 429, 500, 502, 503])
def test_error_on_the_attack_alone_is_not_a_fix(tmp_path, status):
    broken, fixed = site(attack=(status, "", NGINX)), site(attack=(403, "", NGINX))
    result = retest(tmp_path, broken)  # normal pages still work
    assert result["verdict"] == "INCONCLUSIVE" and str(status) in result["reasons"][0]
    assert retest(tmp_path, fixed, origin=broken)["verdict"] == "INCONCLUSIVE"
    related = {**simple_finding(), "related": [{"path": "/b?bad2"}]}
    half = lambda h: (status, "", NGINX) if "bad2" in h.path else fixed(h)  # noqa: E731
    assert retest(tmp_path, half, related)["verdict"] == "INCONCLUSIVE"


def test_refusal_by_the_application_itself_is_a_fix(tmp_path):
    for answer in [(403, "no", NGINX), (400, "bad input", {"Server": "nginx/1.25"}), (302, "", {**NGINX, "Location": "/login"})]:
        assert retest(tmp_path, site(attack=answer))["verdict"] == "PROVEN"
    # A new web server for the whole site is not a firewall.
    new = {"Server": "caddy"}
    assert retest(tmp_path, site(attack=(403, "no", new), normal=(200, "hello", new)))["verdict"] == "PROVEN"


def test_gateway_that_is_meant_to_stop_it_can_be_named(tmp_path):
    kong = site(attack=(401, "no key", {"Server": "kong/3.4"}))
    assert retest(tmp_path, kong)["verdict"] == "INCONCLUSIVE"
    assert retest(tmp_path, kong, simple_finding(fixed_if={"status": 401, "header_regex": {"Server": "kong"}}))["verdict"] == "PROVEN"


def test_answers_from_an_old_cache(tmp_path):
    old = {**NGINX, "Age": "3600"}
    assert "cache" in retest(tmp_path, site(attack=(200, "[]", old)))["reasons"][0]
    assert retest(tmp_path, site(attack=(200, "[]", {**NGINX, "Age": "0"})))["verdict"] == "PROVEN"
    still = retest(tmp_path, site(attack=(200, "LEAK", old)))
    assert still["verdict"] == "NOT_FIXED" and "cache" in still["reasons"][0]


def test_tester_being_blocked_is_not_blamed_on_the_fix(tmp_path):
    hit = []

    def ban(h):
        if "bad" in h.path:
            hit.append(1)
        return (403, "blocked", NGINX) if hit else (200, "hello", NGINX)
    result = retest(tmp_path, ban)
    assert result["verdict"] == "INCONCLUSIVE" and "blocked this tester" in result["reasons"][0]
    # Bot protection that stops everything this tool sends, good or bad.
    block = FIREWALLS[0]
    assert retest(tmp_path, site(attack=block, normal=block))["verdict"] == "INCONCLUSIVE"
    # But normal requests that the application itself now refuses do count.
    assert retest(tmp_path, site(attack=(403, "", NGINX), normal=(403, "", NGINX)))["verdict"] == "BREAKS_USERS"


def test_fix_that_reached_only_some_servers(tmp_path):
    """Behind a load balancer each connection can land on another server, so every try uses a new one."""
    connections, n = set(), []

    def half_fixed(h):
        connections.add(h.client_address)
        if "bad" not in h.path:
            return 200, "hello", {}
        n.append(1)
        return (200, "LEAK", {}) if len(n) % 2 == 0 else (403, "", {})
    assert retest(tmp_path, half_fixed)["verdict"] == "NOT_FIXED"
    assert len(connections) == 5  # one look, two attacks, two normal requests


def test_cookies_do_not_carry_over_between_requests(tmp_path):
    seen = []

    def reply(h):
        seen.append(h.headers.get("Cookie"))
        return 200, "hello", {"Set-Cookie": "sid=from-the-server"}
    with server(reply) as url:
        observe(make(tmp_path, simple_finding()), url, **FAST)
    assert seen == [None] * 5


def test_fixed_if_must_match_when_it_is_given(tmp_path):
    raw = simple_finding(fixed_if={"status": 403, "body_contains": "not yours"})
    assert retest(tmp_path, site(attack=(403, "not yours", {})), raw)["verdict"] == "PROVEN"
    result = retest(tmp_path, site(attack=(403, "session expired", {})), raw)
    assert result["verdict"] == "INCONCLUSIVE" and "fixed_if" in result["reasons"][0]


@pytest.mark.parametrize("place", [
    {"path": "/a?bad=1&csrf_token=t1"}, {"params": {"_wpnonce": "t1"}}, {"body": '{"csrfToken": "t1"}'},
    {"body": "a=1&__RequestVerificationToken=t1"}])
def test_form_token_that_may_have_run_out(tmp_path, place):
    refused = site(attack=(403, "no", {}))
    assert retest(tmp_path, refused, simple_finding(**place))["verdict"] == "INCONCLUSIVE"
    exact = {"fixed_if": {"body_contains": "no"}}
    assert retest(tmp_path, refused, simple_finding(**place, **exact))["verdict"] == "PROVEN"
    alive = simple_finding(**place)
    alive["good_traffic"][0].update(place, path=place.get("path", "/ok").replace("/a?bad", "/ok?x"))
    assert retest(tmp_path, refused, alive)["verdict"] == "PROVEN"


def test_report_says_when_the_page_is_gone(tmp_path):
    result = retest(tmp_path, site(attack=(404, "", {})))
    assert result["verdict"] == "PROVEN" and "404" in result["meaning"]


def test_report_warns_when_the_data_may_just_be_gone():
    case = load_case(FINDING)
    with running("fixed") as url:
        notes = judge(case, before_fix(case), observe(case, url, **FAST))["notes"]
    assert any("simply removed" in n for n in notes)


def test_firewall_bypass_address_that_is_down_proves_nothing():
    case = load_case(FINDING)
    before = before_fix(case)
    with running("fixed") as url, server(lambda h: (404, "wrong host", {})) as wrong:
        after, origin = observe(case, url, **FAST), observe(case, wrong, **FAST)
    assert judge(case, before, after, origin)["verdict"] == "INCONCLUSIVE"


def test_every_combination_of_conditions(tmp_path, monkeypatch):
    """A vulnerable application is never PROVEN, whatever stands in front of it. A healthy, fixed one always is."""
    monkeypatch.setenv("TOKEN", "tok-alice-123")
    login = {"headers": {"Authorization": "Bearer ${TOKEN}"}}
    raw = simple_finding(path="/doc/2?bad", **login)
    raw["related"] = [{"path": "/api/doc/2?bad", **login}]
    raw["good_traffic"] = [{"path": "/doc/1", **login, "expect": {"body_contains": "mine"}}, {"path": "/home", "expect": {"body_contains": "welcome"}}]
    case, client = make(tmp_path, raw), httpx.Client
    fronts = {"none": None, "cloudfront": FIREWALLS[0], "alb": FIREWALLS[1], "captcha": FIREWALLS[4]}
    sessions = {"401": (401, "", NGINX), "302": (302, "", {**NGINX, "Location": "/login"}), "403": (403, "", NGINX)}

    def run(leaks, session, health, front, blocks_all, cached, bans):
        hits = []

        def application(path):
            if health != "ok":
                return (500, "oops", NGINX) if health == "500" else (200, "back soon", NGINX)
            if path == "/home":
                return 200, "welcome", NGINX
            if session != "valid":
                return sessions[session]
            return (200, "LEAK", NGINX) if path in leaks else (403, "not yours", NGINX) if "bad" in path else (200, "mine", NGINX)

        def reply(request):
            path = request.extensions["target"].decode()
            if bans and hits:
                answer = (403, "denied", NGINX)
            elif fronts[front] and (blocks_all or "bad" in path):
                answer = fronts[front]
            else:
                answer = application(path)
                answer = (*answer[:2], {**answer[2], "Age": "999"}) if cached and "bad" in path else answer
            hits.extend(["bad"] if "bad" in path else [])
            return httpx.Response(answer[0], text=answer[1], headers=answer[2])
        monkeypatch.setattr("purpleops.runner.httpx.Client", lambda **k: client(transport=httpx.MockTransport(reply), headers=k["headers"]))
        return observe(case, "http://127.0.0.1", **FAST)

    both = {"/doc/2?bad", "/api/doc/2?bad"}
    before, count = run(both, "valid", "ok", "none", False, False, False), 0
    for leaks in ({*both}, {"/doc/2?bad"}, {"/api/doc/2?bad"}, set()):
        for session, health in itertools.product(["valid", *sessions], ["ok", "500", "maintenance"]):
            behind = run(leaks, session, health, "none", False, False, False)
            for front, blocks_all, cached, bans in itertools.product(fronts, *[[False, True]] * 3):
                after = run(leaks, session, health, front, blocks_all, cached, bans)
                for origin in (None, behind):
                    verdict = judge(case, before, after, origin)["verdict"]
                    count += 1
                    where = (leaks, session, health, front, blocks_all, cached, bans, bool(origin))
                    healthy = (session, health, blocks_all, bans) == ("valid", "ok", False, False)
                    if leaks:
                        assert verdict != "PROVEN", where
                    elif healthy and (origin or front == "none" and not cached):
                        assert verdict == "PROVEN", where
                    # Nothing here breaks real users. Only a bare 403 on a login can look like it.
                    assert verdict != "BREAKS_USERS" or session == "403", where
    assert count == 3072


# ── Findings that only show in the headers ───────────────────────────────────

@pytest.mark.parametrize("check,vulnerable,half,fixed", [
    ({"header_regex": {"location": "^https://evil"}}, {"Location": "https://evil.test/"}, None, {"Location": "/home?next=https://evil.test"}),
    ({"header_missing": ["X-Frame-Options", "Content-Security-Policy"]}, {}, {"X-Frame-Options": "DENY"},
     {"x-frame-options": "DENY", "Content-Security-Policy": "default-src 'self'"}),
    ({"header_regex": {"Set-Cookie": "^sid=(?!.*httponly)"}}, [("Set-Cookie", "a=1; HttpOnly"), ("Set-Cookie", "sid=s3cret99; Path=/")],
     None, [("Set-Cookie", "a=1"), ("Set-Cookie", "sid=s3cret99; Path=/; HttpOnly")]),
    ({"header_regex": {"Access-Control-Allow-Origin": "evil"}}, {"Access-Control-Allow-Origin": "https://evil.test"}, None, {}),
])
def test_header_checks(tmp_path, check, vulnerable, half, fixed):
    raw = simple_finding(vulnerable_if=check)
    was = site(attack=(200, "", vulnerable))
    assert retest(tmp_path, site(attack=(200, "", fixed)), raw, before=was)["verdict"] == "PROVEN"
    if half:  # one of two missing headers was added
        assert retest(tmp_path, site(attack=(200, "", half)), raw, before=was)["verdict"] == "NOT_FIXED"
    with server(was) as url:
        seen = json.dumps(observe(make(tmp_path, raw), url, **FAST))
    assert "s3cret99" not in seen and ("Path=/" in seen) == ("Set-Cookie" in str(check))


def test_values_are_sent_as_they_were_typed(tmp_path):
    (tmp_path / "f.yaml").write_text("""
id: 007
title: x
attack: {path: /a, params: {country: no, at: 12:30, day: 2026-01-01, n: 010, on: true}, vulnerable_if: {status: 200}}
good_traffic: [{path: /b, method: POST, json: {day: 2026-01-01, n: 5, f: 1.5, t: true, z: null}}]
""")
    case, got = load_case(tmp_path / "f.yaml"), []

    def reply(h):
        got.append((h.path, h.rfile.read(int(h.headers.get("Content-Length") or 0))))
        return 200, "", {}
    with server(reply) as url:
        observe(case, url, allow_writes=True, **FAST)
    assert case.id == "007" and json.loads(got[0][1]) == {"day": "2026-01-01", "n": 5, "f": 1.5, "t": True, "z": None}
    assert got[1][0] == "/a?country=no&at=12%3A30&day=2026-01-01&n=010&on=true"


def test_a_key_that_is_there_twice_is_reported(tmp_path):
    text = yaml.safe_dump(simple_finding()) + "related: [{path: /b}]\nrelated: []\n"
    (tmp_path / "f.yaml").write_text(text)
    with pytest.raises(CaseError, match="'related' is listed twice"):
        load_case(tmp_path / "f.yaml")


@pytest.mark.parametrize("bad", [
    {"relatd": []}, {"related": {"path": "/x"}}, {"secrets": ["token"]}, {"secrets": "TOKEN"},
    {"attack": {"path": "/a", "vulnerable_if": {"status": 200}, "parms": {}}},
    {"attack": {"path": "/a", "vulnerable_if": {"header": {"a": "b"}}}},
    {"attack": {"path": "/a", "vulnerable_if": {"header_regex": "x"}}},
    {"attack": {"path": "/a", "vulnerable_if": {"header_missing": ["Bad Name"]}}},
    {"attack": {"path": "/a", "vulnerable_if": {"body_regex": "("}}},
    {"attack": {"path": "/a", "vulnerable_if": {"body_contains": ""}}},
    {"attack": {"path": "/a", "vulnerable_if": {}}},
    {"attack": {"path": "/a", "vulnerable_if": {"status": 200}, "headers": {"Bad Name": "x"}}},
    {"good_traffic": [{"path": "/ok", "vulnerable_if": {"status": 200}}]},
])
def test_mistakes_in_a_finding_are_reported(tmp_path, bad):
    with pytest.raises(CaseError):
        make(tmp_path, {**simple_finding(), **bad})


# ── Staying in scope ─────────────────────────────────────────────────────────

def test_target_outside_scope_sends_nothing():
    with server(lambda h: pytest.fail("a request was sent")) as url, pytest.raises(ScopeError):
        observe(load_case(FINDING), url, scope=ScopeEnforcer([]))


def test_redirect_to_another_host_is_not_followed():
    hits = []
    with server(lambda h: (hits.append(1), (200, "INTERNAL supplier price list", {}))[1]) as other:
        with server(lambda h: (302, "", {"Location": other})) as url:
            seen = observe(load_case(FINDING), url, **FAST)
    assert hits == [] and not seen["attack"]["any_match"]


@pytest.mark.parametrize("path", ["http://evil.test/", "//evil.test/", "search", "/\\evil.test", ""])
def test_finding_cannot_name_its_own_host(tmp_path, raw, path):
    raw["attack"]["path"] = path
    with pytest.raises(CaseError):
        make(tmp_path, raw)


@pytest.mark.parametrize("target", ["http://127.0.0.1@evil.test", "http://evil.test#127.0.0.1", "ftp://127.0.0.1"])
def test_tricky_targets_are_refused(target):
    with pytest.raises((ScopeError, CaseError)):
        observe(load_case(FINDING), target, **FAST)


def test_writes_need_permission(tmp_path, raw):
    raw["attack"].update(method="POST", body="a=1")
    del raw["attack"]["params"]
    case = make(tmp_path, raw)
    with pytest.raises(CaseError, match="change data"):
        observe(case, NOWHERE, **FAST)
    got = []

    def reply(h):
        if h.command == "POST":
            got.append(h.rfile.read(int(h.headers["Content-Length"])))
        return 200, "", {}
    with server(reply) as url:
        observe(case, url, allow_writes=True, **FAST)
    assert got == [b"a=1", b"a=1"]


@pytest.mark.parametrize("path,sent", [
    ("/files/../../etc/passwd", "/files/../../etc/passwd"),
    ("/files/..%2f..%2fetc", "/files/..%2f..%2fetc"),
    ("/a?q=%2527&q=2", "/a?q=%2527&q=2"),
    ("/a?q=' OR 1=1", "/a?q='%20OR%201=1"),
    ("/a\r\nX-Injected: 1", "/a%0D%0AX-Injected:%201"),
])
def test_attack_path_is_sent_exactly_as_written(tmp_path, raw, path, sent):
    raw["attack"].update(path=path, params={})
    case = make(tmp_path, raw)
    got = []
    with server(lambda h: (got.append(h.path), (200, "", {}))[1]) as url:
        observe(case, url, **FAST)
        observe(case, url + "/base/", **FAST)
    assert sent in got and "/base" + sent in got


# ── Evidence ─────────────────────────────────────────────────────────────────

def test_secrets_never_reach_the_evidence(tmp_path, monkeypatch):
    monkeypatch.setenv("TOKEN", "tok-alice-123")
    monkeypatch.setenv("JAR", "lang=en; sid=cookie-secret-9")
    raw = account_finding()
    raw["attack"]["headers"]["Cookie"] = "${JAR}"
    raw["attack"]["vulnerable_if"] = {"body_contains": "echo"}
    (tmp_path / "f").mkdir()
    make(tmp_path / "f", raw)
    echo = lambda h: (200, "x" * 200 + f"echo tok-alice-123 cookie-secret-9 {h.headers}", {})  # noqa: E731
    out = tmp_path / "proofs"
    with server(echo) as url:
        findings = audit.load_findings(tmp_path / "f")
        assert audit.capture(findings, url, out, **FAST)[0][1]
        audit.verify(findings, url, out, **FAST)
    text = "".join(f.read_text(encoding="utf-8") for f in out.rglob("*") if f.is_file())
    assert "REDACTED" in text and "tok-alice" not in text and "cookie-secret" not in text


def test_evidence_makes_sense_on_its_own(tmp_path):
    raw = simple_finding(method="POST", headers={"Origin": "https://evil.test", "Authorization": "Bearer typed-in-token"},
                         body='{"q": "1 or 1=1", "password": "typed-in-pass"}')
    raw["good_traffic"][0].update(headers={"Authorization": "Bearer typed-in-token"})
    (tmp_path / "f").mkdir()
    make(tmp_path / "f", raw)
    findings, out = audit.load_findings(tmp_path / "f"), tmp_path / "p"
    echo = lambda h: (200, "LEAK hello typed-in-token", {})  # noqa: E731
    with server(echo) as url:
        audit.capture(findings, url, out, allow_writes=True, **FAST)
        audit.verify(findings, url, out, allow_writes=True, **FAST)
    html = (out / "closure.html").read_text(encoding="utf-8")
    for text in ("POST /a?q=bad", "Origin: https://evil.test", "1 or 1=1", "the page contains <code>LEAK</code>", "[not shown]"):
        assert text in html
    assert not any("typed-in" in f.read_text(encoding="utf-8") for f in out.rglob("*") if f.is_file())


def test_secrets_can_go_anywhere_in_a_request(tmp_path, monkeypatch):
    monkeypatch.setenv("PASSWORD", 'p"w&99 x')
    monkeypatch.setenv("KEY", "key-12345\r\n")  # as read from a file in PowerShell
    got = []

    def reply(h):
        got.append((h.path, h.headers.get("X-Key"), h.rfile.read(int(h.headers.get("Content-Length") or 0)).decode()))
        return 200, "LEAK " + "".join(map(str, got[-1])), {}
    raw = simple_finding(path="/a?key=${KEY}&f=${IFS}", method="POST", json={"password": "${PASSWORD}", "n": 1}, headers={"X-Key": "${KEY}"})
    raw["secrets"] = ["PASSWORD", "KEY"]
    raw["good_traffic"][0].update(method="POST", form={"password": "${PASSWORD}"}, params={"key": "${KEY}"})
    with server(reply) as url:
        seen = observe(make(tmp_path, raw), url, allow_writes=True, **FAST)
    assert ("/a?key=key-12345&f=${IFS}", "key-12345") == got[1][:2] and json.loads(got[1][2]) == {"password": 'p"w&99 x', "n": 1}
    assert got[0][0] == "/ok?key=key-12345" and got[0][2] == "password=p%22w%2699+x"
    text = json.dumps(seen)
    assert "${PASSWORD}" in text and "key-12345" not in text and "w&99" not in text


@pytest.mark.parametrize("header,value,problem", [
    ("Authorization", "Bearer ${token}", "capitals"), ("Authorization", "Bearer ${TWO}", "one line"), ("X-A", "a\nb", "one line")])
def test_header_values_that_cannot_work_are_reported(tmp_path, monkeypatch, header, value, problem):
    monkeypatch.setenv("token", "x")
    monkeypatch.setenv("TWO", "line one\nline two")
    with pytest.raises(CaseError, match=problem):
        observe(make(tmp_path, simple_finding(headers={header: value})), NOWHERE, **FAST)


def test_header_values_are_sent_as_meant(tmp_path):
    got = []
    with server(lambda h: (got.append((h.headers["X-Admin"], h.headers["X-Name"])), (200, "", {}))[1]) as url:
        observe(make(tmp_path, simple_finding(headers={"X-Admin": True, "X-Name": "Jos\u00e9"})), url, **FAST)
    assert got[1][0] == "true" and got[1][1].encode("latin-1").decode() == "Jos\u00e9"


def test_login_in_the_address(tmp_path, monkeypatch):
    monkeypatch.setenv("TOKEN", "tok-alice-123")
    got = []

    def reply(h, right="Basic c3RhZ2luZzpQYXNzdzByZDk5"):  # staging:Passw0rd99
        got.append(h.headers.get("Authorization"))
        return (200, "LEAK hello Passw0rd99", {}) if got[-1] in (right, "Bearer tok-alice-123") else (401, "", {})
    raw = simple_finding()
    raw["related"] = [{"path": "/b?bad", "headers": {"Authorization": "Bearer ${TOKEN}"}}]
    case = make(tmp_path, raw)
    with server(reply) as url:
        address = url.replace("http://", "http://staging:Passw0rd99@")
        seen = observe(case, address, **FAST)
        late = observe(case, address.replace("rd99", "rd00"), **FAST)
    assert seen["target"] == url and "Passw0rd99" not in json.dumps(seen)
    assert got[1].startswith("Basic") and got[3] == "Bearer tok-alice-123"  # a login in the finding comes first
    assert any("login was refused" in r for r in judge(case, seen, late)["reasons"])


def test_missing_secret_stops_the_run(tmp_path, monkeypatch):
    monkeypatch.delenv("TOKEN", raising=False)
    with pytest.raises(CaseError, match="TOKEN"):
        observe(make(tmp_path, account_finding()), NOWHERE, **FAST)


def _audit(tmp_path, *codes):
    out = tmp_path / "proofs"
    findings = audit.load_findings(FINDING)
    with running("vulnerable") as url:
        audit.capture(findings, url, out, **FAST)
    for code in codes:
        with running(code) as url:
            doc = audit.verify(findings, url, out, **FAST)
    return out, doc


def problems(path, public_key=""):
    return [name for name, ok, _ in audit.check_path(path, public_key) if not ok]


def test_signed_audit_checks_out_and_catches_every_kind_of_edit(tmp_path, key):
    out, _ = _audit(tmp_path, "vulnerable", "one-endpoint", "fixed")
    pub = key.with_suffix(".pub").read_text()
    assert problems(out, pub) == []

    folder = out / "DEMO-001"
    r1 = (folder / "round-1.json").read_text(encoding="utf-8")
    (folder / "round-1.json").write_text(r1.replace("NOT_FIXED", "PROVEN"), encoding="utf-8")
    assert "round-1.json" in " ".join(problems(out, pub))
    (folder / "round-1.json").unlink()  # hide the failed round
    assert problems(out, pub)
    (folder / "round-1.json").write_text(r1, encoding="utf-8")
    assert problems(out, pub) == []

    html = (out / "closure.html").read_text(encoding="utf-8")
    (out / "closure.html").write_text(html.replace("High", "Low"), encoding="utf-8")
    assert problems(out, pub) == ["closure.html"]


def test_someone_else_cannot_sign_as_the_auditor(tmp_path, key):
    out, doc = _audit(tmp_path, "vulnerable")
    pub = key.with_suffix(".pub").read_text()
    other = tmp_path / "other" / "signing.key"
    create_key(other)
    forged = seal(doc["evidence"], purpleops.evidence.ser.load_pem_private_key(other.read_bytes(), None))
    assert check(forged)[0] and not check(forged, pub)[0]
    assert not check(seal(doc["evidence"], None), pub)[0]  # signature stripped


@pytest.mark.parametrize("doc", [None, [], {}, {"evidence": {}}, {"evidence": {}, "seal": {"digest": 1}},
                                 {"evidence": {}, "seal": None}])
def test_junk_is_not_evidence(doc):
    assert not check(doc)[0]


def test_keys_are_never_overwritten(tmp_path):
    path = tmp_path / "k" / "signing.key"
    create_key(path)
    with pytest.raises(SigningKeyError):
        create_key(path)


def test_wrong_key_path_does_not_silently_leave_evidence_unsigned(monkeypatch, tmp_path):
    monkeypatch.setenv("PURPLEOPS_SIGNING_KEY", str(tmp_path / "missing.key"))
    with pytest.raises(SigningKeyError):
        audit.verify(audit.load_findings(FINDING), NOWHERE, tmp_path / "p", **FAST)


# ── Behind the firewall ──────────────────────────────────────────────────────

def test_origin_is_asked_for_the_public_site_name(tmp_path):
    findings, hosts = audit.load_findings(FINDING), []

    def reply(h):
        assert h.headers["X-Forwarded-Proto"] == "http"
        hosts.append(h.headers["Host"])
        return 200, "", {}
    with running("vulnerable") as url, server(reply) as origin:
        audit.capture(findings, url, tmp_path, **FAST)
        audit.verify(findings, url, tmp_path, origin=origin, **FAST)
        audit.verify(findings, url, tmp_path, origin=origin, origin_host="app.internal", **FAST)
    assert set(hosts) == {url.split("//")[1], "app.internal"}
    assert "(as app.internal)" in (tmp_path / "closure.html").read_text(encoding="utf-8")


def test_origin_certificate_is_checked_against_the_public_name(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    k, name, now = ec.generate_private_key(ec.SECP256R1()), "shop.example.test", datetime.datetime.now(datetime.timezone.utc)
    who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(k.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(k, hashes.SHA256()))
    pem = tmp_path / "s.pem"
    pem.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                    + cert.public_bytes(serialization.Encoding.PEM))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(pem)
    trust = ssl.create_default_context(cadata=cert.public_bytes(serialization.Encoding.PEM).decode())
    case = make(tmp_path, simple_finding())
    with server(site(), tls) as url:
        url = url.replace("http:", "https:")
        assert observe(case, url, site=f"https://{name}", verify_tls=trust, **FAST)["attack"]["any_match"]
        assert "error" in observe(case, url, verify_tls=trust, **FAST)["attack"]["tries"][0]  # reached by address only


# ── Whole audits ─────────────────────────────────────────────────────────────

def test_first_capture_is_kept(tmp_path):
    out, _ = _audit(tmp_path, "fixed")
    original = (out / "DEMO-001" / "before.json").read_bytes()
    findings = audit.load_findings(FINDING)
    with running("vulnerable") as url:
        assert not audit.capture(findings, url, out, **FAST)[0][1]
    with running("fixed") as url:  # even --force will not replace it with a run where the attack fails
        assert not audit.capture(findings, url, out, force=True, **FAST)[0][1]
    assert (out / "DEMO-001" / "before.json").read_bytes() == original
    with running("vulnerable") as url:
        assert audit.capture(findings, url, out, force=True, **FAST)[0][1]
    assert (out / "DEMO-001" / "before.replaced-1.json").read_bytes() == original


def test_hiding_a_failed_round_shows_in_the_next_report(tmp_path):
    out, _ = _audit(tmp_path, "vulnerable", "fixed")
    (out / "DEMO-001" / "round-1.json").unlink()
    with running("fixed") as url:
        row = audit.verify(audit.load_findings(FINDING), url, out, **FAST)["evidence"]["findings"][0]
    assert row["verdict"] == "NOT_TESTED" and "missing" in row["result"]["reasons"][0]


def test_nothing_is_left_out_of_the_report(tmp_path, raw):
    folder = tmp_path / "f"
    folder.mkdir()
    make(folder, raw, "a.yaml")
    make(folder, raw, "b-same-id.yaml")
    make(folder, {**raw, "id": "NEVER-CAPTURED"}, "c.yaml")
    (folder / "d.yaml").write_text("id: DRAFT-1\ntitle: x\nattack: FILL_ME_IN\n")
    (folder / "e.yaml").write_text(": not yaml :")
    (folder / "engagement.yaml").write_text("client: <b>Acme</b>\n")
    findings, out = audit.load_findings(folder), tmp_path / "proofs"
    with running("vulnerable") as url:
        audit.capture([f for f in findings if f.id != "NEVER-CAPTURED"], url, out, **FAST)
    with running("fixed") as url:
        doc = audit.verify(findings, url, out, engagement=audit.load_engagement(folder), **FAST)
    rows = [(r["id"], r["verdict"]) for r in doc["evidence"]["findings"]]
    assert len(rows) == 5 and [v for _, v in rows] == ["NOT_TESTED"] * 4 + ["PROVEN"]
    assert {"DRAFT-1", "NEVER-CAPTURED"} <= {i for i, _ in rows}
    html = (out / "closure.html").read_text(encoding="utf-8")
    assert "1 of 5 fixes proven" in html and "&lt;b&gt;Acme" in html


def test_capture_says_what_is_wrong(tmp_path):
    def message(target, raw):
        (tmp_path / "f").mkdir(exist_ok=True)
        make(tmp_path / "f", raw)
        return audit.capture(audit.load_findings(tmp_path / "f"), target, tmp_path / "p", force=True, **FAST)[0][2]
    typo = simple_finding()
    typo["good_traffic"][0]["expect"] = {"body_contains": "helo"}
    with server(site()) as url:
        assert message(url, simple_finding()) == "attack works, saved."
        assert "/ok (200)" in message(url, typo)
        assert "Add body_contains" in message(url, {**simple_finding(), "good_traffic": [{"path": "/ok"}]})
        assert "it got 200" in message(url, simple_finding(path="/a"))
    assert "no answer" in message(NOWHERE, simple_finding())


@pytest.mark.parametrize("env,text", [
    ("staging", "Production was not tested"), ("production", "All retests listed here ran on production"),
    ("", "environment was not stated")])
def test_report_says_where_it_was_tested(tmp_path, env, text):
    out = tmp_path / "p"
    findings = audit.load_findings(FINDING)
    with running("vulnerable") as url:
        audit.capture(findings, url, out, **FAST)
        audit.verify(findings, url, out, environment=env, **FAST)
    assert text in (out / "closure.html").read_text(encoding="utf-8")


def test_old_result_is_not_reused_after_the_finding_changes(tmp_path, raw):
    folder, out = tmp_path / "f", tmp_path / "p"
    folder.mkdir()
    make(folder, raw, "a.yaml")
    make(folder, {**raw, "id": "B"}, "b.yaml")
    with running("vulnerable") as url:
        audit.capture(audit.load_findings(folder), url, out, **FAST)
    with running("fixed") as url:
        audit.verify(audit.load_findings(folder), url, out, **FAST)
        make(folder, {**raw, "title": "Now about something else"}, "a.yaml")
        doc = audit.verify(audit.load_findings(folder), url, out, only="B", **FAST)
    assert {r["id"]: r["verdict"] for r in doc["evidence"]["findings"]} == {"DEMO-001": "NOT_TESTED", "B": "PROVEN"}


def test_report_and_csv_are_safe_to_open(tmp_path, raw):
    evil = "<script>alert(1)</script>"
    raw.update(id='"><img src=x onerror=1>', title="=cmd|'/c calc'!A1" + evil, severity=evil, cwe=evil)
    raw["attack"].update(name=evil, params={evil: evil, "q": "' OR '1'='1"})
    raw["related"][0]["name"] = raw["good_traffic"][0]["name"] = evil
    (tmp_path / "f").mkdir()
    make(tmp_path / "f", raw)
    findings, out = audit.load_findings(tmp_path / "f"), tmp_path / "p"
    with running("vulnerable") as url:
        audit.capture(findings, url, out, **FAST)
        audit.verify(findings, url, out, **FAST)
    html = (out / "closure.html").read_text(encoding="utf-8")
    assert "<script" not in html and "<img" not in html and "&lt;script&gt;" in html
    assert "'=cmd" in (out / "closure.csv").read_text(encoding="utf-8-sig")
    assert all(p.parent.parent == out for p in out.rglob("round-*.json"))


# ── Import ───────────────────────────────────────────────────────────────────

def burp(*requests, tag="items"):
    b64 = [base64.b64encode(r).decode() for r in requests]
    if tag == "items":
        body = "".join(f'<item><url><![CDATA[http://shop.test/x]]></url><request base64="true"><![CDATA[{r}]]></request>'
                       f"<comment>Finding {i}</comment></item>" for i, r in enumerate(b64))
    else:
        body = "".join("<issue><name>SQL injection</name><host ip='1.2.3.4'>https://shop.test</host><severity>High</severity>"
                       "<vulnerabilityClassifications><![CDATA[<a>CWE-89: SQL</a>]]></vulnerabilityClassifications>"
                       f'<requestresponse><request base64="true"><![CDATA[{r}]]></request></requestresponse></issue>' for r in b64)
    return f'<?xml version="1.0"?><!DOCTYPE {tag} [<!ELEMENT {tag} (x*)>]><{tag}>{body}</{tag}>'


REQUEST = (b"POST /login?next=%2F HTTP/2\r\nHost: shop.test\r\nCookie: sid=very-secret\r\nAuthorization: Bearer abc.def\r\n"
           b"Content-Type: application/json\r\nContent-Length: 7\r\nSec-Fetch-Mode: cors\r\n\r\n{\"a\":1}")


def test_import_keeps_the_request_and_leaves_out_the_login(tmp_path):
    src, out = tmp_path / "b.xml", tmp_path / "f"
    src.write_text(burp(REQUEST, REQUEST, b"\xff\xfe"))
    r = import_file(src, out)
    assert len(r["files"]) == 2 and len(r["skipped"]) == 1
    assert [v[0] for v in r["variables"]] == ["F001_COOKIE", "F001_AUTHORIZATION"]  # asked for once, not twice
    text = r["files"][0].read_text(encoding="utf-8")
    assert "very-secret" not in text and "abc.def" not in text
    attack = yaml.safe_load(text)["attack"]
    assert (attack["method"], attack["path"], attack["body"]) == ("POST", "/login?next=%2F", '{"a":1}')
    assert attack["headers"] == {"Cookie": "${F001_COOKIE}", "Authorization": "Bearer ${F001_AUTHORIZATION}",
                                 "Content-Type": "application/json"}
    with pytest.raises(CaseError, match="draft"):
        load_case(r["files"][0])
    again = import_file(src, out)  # numbering goes on, nothing is overwritten
    assert again["files"][0].name.startswith("F-003")


def test_import_burp_issues_and_raw_text(tmp_path):
    (tmp_path / "i.xml").write_text(burp(REQUEST, tag="issues"))
    d = yaml.safe_load(import_file(tmp_path / "i.xml", tmp_path / "a")["files"][0].read_text(encoding="utf-8"))
    assert (d["title"], d["severity"], d["cwe"]) == ("SQL injection", "High", "CWE-89")
    (tmp_path / "xss in name.txt").write_text("GET https://shop.test/a?b=1 HTTP/1.1\nHost: shop.test\n\n")
    d = yaml.safe_load(import_file(tmp_path / "xss in name.txt", tmp_path / "b")["files"][0].read_text(encoding="utf-8"))
    assert (d["title"], d["attack"]["path"]) == ("xss in name", "/a?b=1")


def test_import_points_out_what_needs_a_look(tmp_path):
    pair = f'<requestresponse><request base64="true">{base64.b64encode(REQUEST).decode()}</request></requestresponse>'
    (tmp_path / "i.xml").write_text(burp(REQUEST, tag="issues").replace("</issue>", pair + "</issue>"))
    text = import_file(tmp_path / "i.xml", tmp_path / "a")["files"][0].read_text(encoding="utf-8")
    assert "Burp saved 2 requests" in text and "secrets:" not in text
    (tmp_path / "login.txt").write_text("POST /login HTTP/1.1\nHost: a\n\nuser=me&password=hunter22")
    text = import_file(tmp_path / "login.txt", tmp_path / "b")["files"][0].read_text(encoding="utf-8")
    assert "secrets: [NAME]" in text and yaml.safe_load(text)["title"] == "login"


def test_import_cannot_add_yaml_through_outside_text(tmp_path):
    src = tmp_path / "x.txt"
    src.write_bytes(b"GET / HTTP/1.1\r\nHost: a\x0btitle: hacked\r\nX-Note: ok\r\n\r\n")
    d = yaml.safe_load(import_file(src, tmp_path / "f")["files"][0].read_text(encoding="utf-8"))
    assert d["title"] == "x"


@pytest.mark.parametrize("data", ['<!DOCTYPE a [<!ENTITY x "y">]><items>&x;</items>', "<other/>", "<items>", "<items/>", "hello", ""])
def test_bad_exports_are_refused(tmp_path, data):
    src = tmp_path / "x.xml"
    src.write_text(data)
    try:
        assert import_file(src, tmp_path / "f")["files"] == []
    except CaseError:
        pass


def test_parse_request_without_headers():
    assert parse_request(b"GET / HTTP/1.1") == ({"method": "GET", "path": "/"}, "")


# ── The fix is already live, but Burp still has the original answer ─────────

def burp_with_answer(request, answer, tag="items"):
    a = f'<response base64="true"><![CDATA[{base64.b64encode(answer).decode()}]]></response>'
    return (burp(request, tag=tag).replace("]]></request>", "]]></request>" + a)
            .replace(f"<{tag}>", f'<{tag} burpVersion="2026.11" exportTime="Wed Dec 30 10:00:00 IST 2026">'))


SAVED_REQUEST = b"GET /a?q=bad HTTP/2\r\nHost: shop.test\r\nCookie: sid=very-secret\r\n\r\n"
SAVED_ANSWER = b"HTTP/2 200 OK\r\nServer: nginx\r\n%s\r\n%s"


@pytest.mark.parametrize("tag", ["items", "issues"])
@pytest.mark.parametrize("headers,body", [
    (b"", b"LEAK for very-secret"),
    (b"Content-Encoding: gzip\r\n", gzip.compress(b"LEAK for very-secret")),
    (b"Content-Encoding: gzip\r\n", b"LEAK for very-secret"),  # unpacked, but the header was left in
    (b"Transfer-Encoding: chunked\r\n", b"5\r\nLEAK \r\nf\r\nfor very-secret\r\n0\r\n\r\n"),
    (b"Transfer-Encoding: chunked\r\n", b"LEAK for very-secret"),
])
def test_proof_from_a_burp_export(tmp_path, tag, headers, body):
    export, out = tmp_path / "burp.xml", tmp_path / "p"
    export.write_text(burp_with_answer(SAVED_REQUEST, SAVED_ANSWER % (headers, body), tag))
    (tmp_path / "f").mkdir()
    make(tmp_path / "f", simple_finding())
    findings = audit.load_findings(tmp_path / "f")
    assert audit.capture(findings, "", out, source=export, **FAST)[0][1]
    assert not audit.capture(findings, "", out, source=export, **FAST)[0][1]  # the first one is kept
    with server(site(attack=(400, "no", NGINX))) as url:
        doc = audit.verify(findings, url, out, **FAST)
    with server(site(attack=FIREWALLS[1])) as url:
        assert audit.verify(findings, url, out, **FAST)["evidence"]["findings"][0]["verdict"] == "INCONCLUSIVE"
    result = doc["evidence"]["findings"][0]["result"]
    assert result["verdict"] == "PROVEN" and any("burp.xml" in n for n in result["notes"])
    assert "burp.xml, saved Wed Dec 30" in (out / "closure.html").read_text(encoding="utf-8")
    assert not any("very-secret" in f.read_text(encoding="utf-8") for f in out.rglob("*") if f.is_file())
    assert problems(out) == []


def test_burp_answer_must_fit_the_finding(tmp_path):
    export = tmp_path / "burp.xml"
    export.write_text(burp_with_answer(SAVED_REQUEST, SAVED_ANSWER % (b"", b"nothing here")))

    def message(raw):
        (tmp_path / "f").mkdir(exist_ok=True)
        make(tmp_path / "f", raw)
        return audit.capture(audit.load_findings(tmp_path / "f"), "", tmp_path / "p", source=export, **FAST)[0]
    assert "it got 200" in message(simple_finding())[2]
    assert "no saved answer" in message(simple_finding(path="/other"))[2]
    assert not (tmp_path / "p").exists()
    assert cli(["capture", str(tmp_path / "f")]) == 3
    assert cli(["capture", str(tmp_path / "f"), "--target", NOWHERE, "--from", str(export)]) == 3
    assert cli(["capture", str(tmp_path / "f"), "--from", str(export), "--out", str(tmp_path / "p")]) == 2


@pytest.mark.parametrize("sent,body", [
    ({"json": {"b": 2, "a": "${KEY}"}}, '{"a": "secret value", "b": 2}'), ({"form": {"a": "x y", "k": "${KEY}"}}, "k=s%26t&a=x+y"),
    ({"body": "raw ${KEY}!"}, "raw thing!")])
def test_burp_answer_is_found_however_the_body_is_written(tmp_path, sent, body):
    request = b"POST /a?q=bad HTTP/1.1\r\nHost: shop.test\r\n\r\n" + body.encode()
    (tmp_path / "b.xml").write_text(burp_with_answer(request, SAVED_ANSWER % (b"", b"LEAK")))
    case = make(tmp_path, {**simple_finding(method="POST", **sent), "secrets": ["KEY"]})
    assert saved_answer(case, tmp_path / "b.xml")["attack"]["any_match"]


# ── WAF logs ─────────────────────────────────────────────────────────────────

def _log(uri="/search", args="q=mouse", action="ALLOW", method="GET", **extra):
    return json.dumps({"action": action, "httpRequest": {"uri": uri, "args": args, "httpMethod": method}, **extra})


def test_waf_logs_keep_only_safe_normal_requests():
    out = good_traffic_from_waf_logs([
        _log(), _log(args="q=O%27Brien"), _log(uri="/about", args=""),
        _log(uri="/blocked", action="BLOCK"), _log(uri="/post", method="POST"),
        _log(uri="/reset", args="token=abc"), _log(uri="/me", args="q=a@b.com"),
        _log(uri="/counted", nonTerminatingMatchingRules=[{"ruleId": "sqli"}]),
        _log(uri="/group", ruleGroupList=[{"nonTerminatingMatchingRules": [{"ruleId": "x"}]}]),
        "not json", "[]", "{}",
    ])
    assert [g["path"] for g in out] == ["/search", "/about"] and out[0]["params"] == {"q": "O'Brien"}


# ── Command line ─────────────────────────────────────────────────────────────

def test_command_line_end_to_end(tmp_path, monkeypatch, capsys):
    out = ["--out", str(tmp_path / "p"), "--repeat", "1", "--delay", "0"]
    with running("vulnerable") as url:
        assert cli(["verify", str(FINDING), "--target", url, *out]) == 2  # nothing captured yet
        assert cli(["capture", str(FINDING), "--target", url, *out]) == 0
        assert cli(["verify", str(FINDING), "--target", url, *out]) == 1
    assert cli(["keygen", "--path", str(tmp_path / "k.key")]) == 0
    monkeypatch.setenv("PURPLEOPS_SIGNING_KEY", str(tmp_path / "k.key"))
    with running("fixed") as url:
        assert cli(["verify", str(FINDING), "--target", url, "--env", "staging", *out]) == 0
    assert cli(["check", str(tmp_path / "p")]) == 0
    assert cli(["check", str(tmp_path / "p" / "closure.json"), "--public-key", str(tmp_path / "k.pub")]) == 0
    monkeypatch.setenv("ALLOWED_TARGETS", "")
    assert cli(["capture", str(FINDING), "--target", NOWHERE, *out, "--force"]) == 3
    assert cli(["verify", str(tmp_path / "nope"), "--target", NOWHERE]) == 3
    assert "Could not run" in capsys.readouterr().err


def test_examples_in_the_documentation_work(tmp_path):
    root = Path(__file__).parent.parent
    blocks = [b for f in ("README.md", "docs/findings.md") for b in re.findall(r"```yaml\n(id: .*?)```", (root / f).read_text(encoding="utf-8"), re.S)]
    assert len(blocks) == 6
    for i, block in enumerate(blocks):
        (tmp_path / f"{i}.yaml").write_text(block, encoding="utf-8")
        assert gaps(load_case(tmp_path / f"{i}.yaml")) == []
    for f in (root / "examples" / "juice-shop").glob("F-*.yaml"):
        assert gaps(load_case(f)) == []


def test_command_line_import(tmp_path, capsys):
    (tmp_path / "b.xml").write_text(burp(REQUEST))
    assert cli(["import", str(tmp_path / "b.xml"), "--out", str(tmp_path / "f")]) == 0
    assert "F001_COOKIE" in capsys.readouterr().out
    (tmp_path / "b.xml").write_text(burp_with_answer(SAVED_REQUEST, SAVED_ANSWER % (b"", b"LEAK")))
    assert cli(["import", str(tmp_path / "b.xml"), "--out", str(tmp_path / "f")]) == 0
    assert "--from" in capsys.readouterr().out


def test_endless_or_huge_answers_do_not_hang_the_tool(tmp_path, monkeypatch):
    done = threading.Event()

    def stream(h):  # like an event stream: sends something and then keeps the connection open
        h.send_response_only(200)
        h.end_headers()
        h.wfile.write(b"LEAK" if "bad" in h.path else b"hell")
        h.wfile.flush()
        done.wait(5)
    case = make(tmp_path, simple_finding())
    with server(stream) as url:
        seen = observe(case, url, timeout=0.2, **{**FAST, "repeat": 1})
        done.set()
    assert seen["attack"]["any_match"]                      # judged on what arrived
    assert not seen["good_traffic"][0]["all_clear"]         # not found so far is not the same as not there
    monkeypatch.setattr("purpleops.runner.MAX_BYTES", 1000)
    with server(lambda h: (200, "x" * 500_000 + "LEAK", {})) as url:
        assert not observe(case, url, **FAST)["attack"]["all_clear"]


@pytest.mark.parametrize("body", ["QUJD" * 25_000, "a-" * 50_000])
def test_large_request_bodies_do_not_slow_it_down(tmp_path, body):
    case = make(tmp_path, simple_finding(method="POST", body=body))
    started = time.monotonic()
    assert case.attack.for_evidence()["request"]["body"] == body and not case.attack.one_time
    assert time.monotonic() - started < 5  # it used to take minutes


def test_hung_server_does_not_hang_the_tool():
    s = socket.create_server(("127.0.0.1", 0))
    try:
        case = load_case(FINDING)
        seen = observe(case, f"http://127.0.0.1:{s.getsockname()[1]}", timeout=0.2, **{**FAST, "repeat": 1})
        assert not seen["attack"]["all_clear"]
    finally:
        s.close()
