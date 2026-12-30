"""
Tests for the purpleops tool. Verdicts come from real local HTTP servers, not mocks.

The most important tests are the ones that try to get a PROVEN that was not earned.
"""
import base64
import json
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

import purpleops.evidence
from purpleops import audit
from purpleops.case import CaseError, load_case
from purpleops.cli import main as cli
from purpleops.demo.run import main as run_demo
from purpleops.demo.shop import running
from purpleops.evidence import SigningKeyError, check, create_key, seal
from purpleops.importers import import_file, parse_request
from purpleops.runner import judge, observe
from purpleops.scope import ScopeEnforcer, ScopeError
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
    assert verdict_against(load_case(FINDING), page) == "BREAKS_USERS"
    raw["good_traffic"] = [{"path": "/search", "params": {"q": "mouse"}}]  # checks the status only
    assert verdict_against(make(tmp_path, raw), page) == "INCONCLUSIVE"


def test_no_normal_requests(tmp_path, raw):
    raw["good_traffic"] = []
    case = make(tmp_path, raw)
    with running("fixed") as url:
        assert judge(case, before_fix(case), observe(case, url, **FAST))["verdict"] == "INCONCLUSIVE"


def test_finding_edited_between_runs(tmp_path, raw):
    before = before_fix(make(tmp_path, raw))
    raw["related"] = []
    raw["good_traffic"].append(raw["good_traffic"][0])
    case = make(tmp_path, raw)
    with running("fixed") as url:
        assert judge(case, before, observe(case, url, **FAST))["verdict"] == "INCONCLUSIVE"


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


@pytest.mark.parametrize("expired_page", [None, (200, "Please log in", {}), (302, "", {"Location": "/login"}), (403, "no", {})])
def test_expired_login_is_not_a_fix(tmp_path, monkeypatch, expired_page):
    monkeypatch.setenv("TOKEN", "tok-alice-123")
    case = make(tmp_path, account_finding())
    with server(accounts()) as url:
        before = observe(case, url, **FAST)
    assert verdict_against(case, accounts(fixed=True), before) == "PROVEN"
    # Still vulnerable, but the login has expired, so the attack "fails".
    assert verdict_against(case, accounts(live="new", expired_page=expired_page), before) != "PROVEN"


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
    assert got[0] == sent and "/base" + sent in got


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


def test_command_line_import(tmp_path, capsys):
    (tmp_path / "b.xml").write_text(burp(REQUEST))
    assert cli(["import", str(tmp_path / "b.xml"), "--out", str(tmp_path / "f")]) == 0
    assert "F001_COOKIE" in capsys.readouterr().out


def test_hung_server_does_not_hang_the_tool():
    s = socket.create_server(("127.0.0.1", 0))
    try:
        case = load_case(FINDING)
        seen = observe(case, f"http://127.0.0.1:{s.getsockname()[1]}", timeout=0.2, **{**FAST, "repeat": 1})
        assert not seen["attack"]["all_clear"]
    finally:
        s.close()
