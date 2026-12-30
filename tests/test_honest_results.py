"""Agents must not report results they did not measure."""
import pytest

from src.agents.credential_testing import CredentialTestingAgent
from src.agents.hardening import HardeningAgent
from src.agents.recon import ReconAgent
from src.agents.scanner import ScannerAgent
from src.agents.threat_detection import ThreatDetectionAgent


@pytest.fixture(autouse=True)
def scope(monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGETS", "localhost,127.0.0.1")


def test_recon_returns_real_addresses():
    result = ReconAgent().execute("http://localhost:1234/path")
    assert result.success and {"127.0.0.1", "::1"} & set(result.data["ip_addresses"])


def test_scanner_reports_only_ports_that_answered():
    from purpleops.demo.shop import running
    with running() as url:
        port = int(url.rsplit(":", 1)[1])
        data = ScannerAgent().execute("127.0.0.1", [port, 1]).data
    assert [p["port"] for p in data["open_ports"]] == [port]


def test_unbuilt_agents_fail_instead_of_saying_all_clear():
    assert not CredentialTestingAgent().execute("localhost").success
    assert not ThreatDetectionAgent().execute({}).success


def test_hardening_does_not_claim_to_have_changed_anything():
    assert HardeningAgent().execute("localhost").data["applied_count"] == 0


def test_report_never_passes_untested_controls(monkeypatch):
    from src.agents import blue_agent
    saved = {}

    class S3:
        def put_object(self, **kw):
            saved.update(kw)
    monkeypatch.setattr(blue_agent, "_get_s3_client", lambda: S3())
    monkeypatch.setattr(blue_agent, "_log_audit", lambda *a, **k: None)
    blue_agent.generate_compliance_report.func("c1", "f", "r", True)
    assert "PASSED" not in saved["Body"] and "COMPLIANT" not in saved["Body"]
    assert saved["Body"].count("NOT_TESTED") == 2


def test_verify_does_not_pass_when_a_probe_gets_no_answer(monkeypatch):
    """Two blocked and one timeout used to count as verified."""
    import httpx
    from src.agents import blue_agent
    calls = []

    def reply(request):
        calls.append(1)
        if len(calls) == 1:
            return httpx.Response(403)
        raise httpx.ConnectTimeout("x")
    real = httpx.Client
    monkeypatch.setattr(blue_agent.httpx, "Client", lambda **k: real(transport=httpx.MockTransport(reply)))
    monkeypatch.setattr(blue_agent, "_log_audit", lambda *a, **k: None)
    out = blue_agent.verify_remediation.func("http://localhost", "SQL Injection")
    assert out["verified"] is False and out["outcome"] == "INCONCLUSIVE"
