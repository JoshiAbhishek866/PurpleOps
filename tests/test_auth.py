"""
Tests for authentication enforcement on protected endpoints.
"""
import pytest


@pytest.mark.unit
async def test_campaigns_requires_auth(async_client):
    """POST /campaigns/start should return 401 without token."""
    response = await async_client.post("/campaigns/start", json={
        "target_url": "http://test.example.com",
        "target_description": "Test target",
        "iam_role": "test-role",
        "actor_id": "tester"
    })
    assert response.status_code == 401


@pytest.mark.unit
async def test_campaigns_get_requires_auth(async_client):
    """GET /campaigns/{id} should return 401 without token."""
    response = await async_client.get("/campaigns/some-campaign-id")
    assert response.status_code == 401


@pytest.mark.unit
@pytest.mark.parametrize("path", [
    "/api/security/agents/status",
    "/api/security/results/some-result-id",
    "/api/security/statistics",
    "/api/v1/campaigns/some-campaign-id",
])
async def test_protected_routes_require_auth(async_client, path):
    """/agents, /results and /workflows were removed from the app; these are the live routes."""
    assert (await async_client.get(path)).status_code == 401


@pytest.mark.unit
async def test_missing_signing_key_refuses_tokens(async_client, client_token, monkeypatch):
    """An empty key would accept forged tokens, so the API must refuse instead."""
    from src.config import Config
    monkeypatch.setattr(Config, "JWT_SECRET", "")
    response = await async_client.get("/campaigns/x", headers={"Authorization": f"Bearer {client_token}"})
    assert response.status_code == 503


@pytest.mark.unit
async def test_scan_out_of_scope_is_refused(async_client, client_token, monkeypatch):
    monkeypatch.setenv("ALLOWED_TARGETS", "allowed.test")
    response = await async_client.post(
        "/api/security/scan", json={"workflow": "quick_scan", "target": "other.test"},
        headers={"Authorization": f"Bearer {client_token}"})
    assert response.status_code == 403


@pytest.mark.unit
async def test_expired_token_rejected(async_client, expired_token):
    """Expired token should return 401."""
    response = await async_client.get(
        "/campaigns/some-campaign-id",
        headers={"Authorization": f"Bearer {expired_token}"}
    )
    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


@pytest.mark.unit
async def test_invalid_token_rejected(async_client):
    """Garbage token should return 401."""
    response = await async_client.get(
        "/campaigns/some-campaign-id",
        headers={"Authorization": "Bearer not.a.valid.token"}
    )
    assert response.status_code == 401


@pytest.mark.unit
async def test_security_scan_requires_auth(async_client):
    """POST /api/security/scan should return 401 without token."""
    response = await async_client.post("/api/security/scan", json={
        "workflow": "quick_scan",
        "target": "test.example.com"
    })
    assert response.status_code == 401
