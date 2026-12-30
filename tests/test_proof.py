"""Tests for src/proof. Each verdict is produced by a real local HTTP server, not a mock."""
import copy
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

from demo.run import main as run_demo
from demo.shop import running
from src.proof.__main__ import main as cli
from src.proof.case import CaseError, load_case
from src.proof.report import build_evidence, check_evidence, render_html
from src.proof.runner import judge, observe
from src.proof.waf_logs import good_traffic_from_waf_logs
from src.utils.scope_enforcer import ScopeEnforcer, ScopeError

CASE = Path("demo/case.yaml")
FAST = {"scope": ScopeEnforcer(["127.0.0.1"]), "repeat": 2, "delay": 0}


@pytest.fixture
def raw():
    return yaml.safe_load(CASE.read_text(encoding="utf-8"))


def make(tmp_path, raw):
    f = tmp_path / "case.yaml"
    f.write_text(yaml.safe_dump(raw), encoding="utf-8")
    return load_case(f)


@contextmanager
def server(reply):
    """reply(handler) -> (status, body, headers)"""
    class H(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def _do(self):
            status, body, headers = reply(self)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body.encode())
        do_GET = do_POST = _do
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{s.server_port}"
    finally:
        s.shutdown()
        s.server_close()


def vulnerable_before(case):
    with running("vulnerable") as url:
        return observe(case, url, **FAST)


# ── The five demo attempts ───────────────────────────────────────────────────

def test_demo_gives_the_right_verdict_for_each_attempt(tmp_path):
    assert run_demo(str(tmp_path)) == ["NOT_FIXED", "PARTIAL", "BREAKS_USERS", "MITIGATED", "PROVEN"]


# ── Things that must never be called PROVEN ──────────────────────────────────

def test_attack_that_never_worked_is_inconclusive():
    case = load_case(CASE)
    with running("fixed") as url:
        seen = observe(case, url, **FAST)
    assert judge(case, seen, seen)["verdict"] == "INCONCLUSIVE"


def test_site_down_is_inconclusive():
    case = load_case(CASE)
    before = vulnerable_before(case)
    after = observe(case, "http://127.0.0.1:1", **FAST)
    assert judge(case, before, after)["verdict"] == "INCONCLUSIVE"


@pytest.mark.parametrize("status", [429, 500, 503])
def test_errors_and_rate_limits_are_inconclusive(status):
    case = load_case(CASE)
    before = vulnerable_before(case)
    with server(lambda h: (status, "nope", {})) as url:
        after = observe(case, url, **FAST)
    assert judge(case, before, after)["verdict"] == "INCONCLUSIVE"


def test_no_good_traffic_is_inconclusive(tmp_path, raw):
    raw["good_traffic"] = []
    case = make(tmp_path, raw)
    before = vulnerable_before(case)
    with running("fixed") as url:
        after = observe(case, url, **FAST)
    assert judge(case, before, after)["verdict"] == "INCONCLUSIVE"


def test_case_edited_between_runs_is_inconclusive(tmp_path, raw):
    before = vulnerable_before(make(tmp_path, raw))
    raw["title"] = "Something else"
    case = make(tmp_path, raw)
    with running("fixed") as url:
        after = observe(case, url, **FAST)
    assert judge(case, before, after)["verdict"] == "INCONCLUSIVE"


def test_attack_that_works_only_sometimes_is_not_fixed():
    case = load_case(CASE)
    before = vulnerable_before(case)
    with running("fixed") as url:
        after = observe(case, url, **FAST)
    flaky = copy.deepcopy(after)
    flaky["attack"]["any_match"] = True
    assert judge(case, before, flaky)["verdict"] == "NOT_FIXED"


def test_everything_blocked_with_a_200_block_page_breaks_users():
    """Some firewalls answer 200 with a block page. Status alone would miss it."""
    case = load_case(CASE)
    before = vulnerable_before(case)
    with server(lambda h: (200, "Please verify you are human", {})) as url:
        after = observe(case, url, **FAST)
    assert judge(case, before, after)["verdict"] == "BREAKS_USERS"


# ── Staying in scope ─────────────────────────────────────────────────────────

def test_target_outside_scope_sends_nothing():
    with pytest.raises(ScopeError):
        observe(load_case(CASE), "http://127.0.0.1:1", scope=ScopeEnforcer([]))


def test_redirect_to_another_host_is_not_followed():
    hits = []
    case = load_case(CASE)
    with server(lambda h: (hits.append(h.path), (200, "INTERNAL supplier price list", {}))[1]) as other:
        with server(lambda h: (302, "", {"Location": other})) as url:
            seen = observe(case, url, **FAST)
    assert hits == [] and not seen["attack"]["any_match"]


@pytest.mark.parametrize("path", ["http://evil.test/", "//evil.test/", "search", "/\\evil.test"])
def test_case_cannot_name_its_own_host(tmp_path, raw, path):
    raw["attack"]["path"] = path
    with pytest.raises(CaseError):
        make(tmp_path, raw)


def test_path_cannot_change_the_host(tmp_path, raw):
    raw["attack"]["path"] = "/@evil.test/"
    case = make(tmp_path, raw)
    with server(lambda h: (200, "ok", {})) as url:
        assert observe(case, url, **FAST)["attack"]["tries"][0]["status"] == 200


def test_target_with_userinfo_trick_is_rejected():
    with pytest.raises(ScopeError):
        observe(load_case(CASE), "http://127.0.0.1@evil.test", **FAST)


def test_writes_need_permission(tmp_path, raw):
    raw["attack"]["method"] = "POST"
    case = make(tmp_path, raw)
    with pytest.raises(CaseError, match="change data"):
        observe(case, "http://127.0.0.1:1", **FAST)


# ── Evidence ─────────────────────────────────────────────────────────────────

def test_secret_headers_never_reach_the_evidence(tmp_path, raw, monkeypatch):
    monkeypatch.setenv("SESSION_TOKEN", "s3cr3t-value")
    raw["attack"]["headers"] = {"Authorization": "Bearer ${SESSION_TOKEN}"}
    case = make(tmp_path, raw)
    got = []

    def echo(h):
        got.append(h.headers.get("Authorization"))
        return 200, f"you sent {h.headers.get('Authorization')} token s3cr3t-value", {}
    with server(echo) as url:
        seen = observe(case, url, **FAST)
    assert got[0] == "Bearer s3cr3t-value"
    doc = build_evidence(case, seen, seen, None, judge(case, seen, seen))
    assert "s3cr3t-value" not in json.dumps(doc) + render_html(doc)


def test_missing_secret_stops_the_run(tmp_path, raw):
    raw["attack"]["headers"] = {"Authorization": "${NOT_SET_ANYWHERE}"}
    with pytest.raises(CaseError, match="NOT_SET_ANYWHERE"):
        observe(make(tmp_path, raw), "http://127.0.0.1:1", **FAST)


def test_report_escapes_attack_strings(tmp_path, raw):
    evil = "<script>alert(1)</script>"
    raw["title"] = raw["attack"]["name"] = raw["related"][0]["name"] = evil
    raw["attack"]["params"] = {evil: evil}
    case = make(tmp_path, raw)
    before = vulnerable_before(case)
    html = render_html(build_evidence(case, before, before, before, judge(case, before, before, before)))
    assert "<script" not in html and "&lt;script&gt;" in html


def test_signed_evidence_detects_edits(monkeypatch):
    monkeypatch.setenv("PROOF_SIGNING_KEY", "k")
    case = load_case(CASE)
    before = vulnerable_before(case)
    doc = json.loads(json.dumps(build_evidence(case, before, before, None, judge(case, before, before))))
    assert check_evidence(doc)[0]
    doc["evidence"]["result"]["verdict"] = "PROVEN"
    assert not check_evidence(doc)[0]


def test_unsigned_file_fails_when_a_key_is_expected(monkeypatch):
    monkeypatch.delenv("PROOF_SIGNING_KEY", raising=False)
    case = load_case(CASE)
    before = vulnerable_before(case)
    doc = build_evidence(case, before, before, None, judge(case, before, before))
    assert check_evidence(doc)[0]
    monkeypatch.setenv("PROOF_SIGNING_KEY", "k")
    assert not check_evidence(doc)[0]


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
    assert [g["path"] for g in out] == ["/search", "/about"]
    assert out[0]["params"] == {"q": "O'Brien"}


# ── Command line ─────────────────────────────────────────────────────────────

def test_cli_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1")
    out = ["--out", str(tmp_path), "--repeat", "1"]
    with running("vulnerable") as url:
        assert cli(["verify", str(CASE), "--target", url, *out]) == 3  # nothing captured yet
        assert cli(["capture", str(CASE), "--target", url, *out]) == 0
        assert cli(["verify", str(CASE), "--target", url, *out]) == 1
    with running("fixed") as url:
        assert cli(["verify", str(CASE), "--target", url, *out]) == 0
    assert cli(["check", str(tmp_path / "DEMO-001.evidence.json")]) == 0
    assert "PROVEN" in (tmp_path / "DEMO-001.report.html").read_text(encoding="utf-8")
    monkeypatch.setenv("ALLOWED_TARGETS", "")
    assert cli(["capture", str(CASE), "--target", "http://127.0.0.1:1", *out]) == 3
