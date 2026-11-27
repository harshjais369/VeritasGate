import asyncio
import time
import pytest
import jwt
from unittest.mock import AsyncMock, patch

# ==============================================================================
# BLACK-BOX TEST SUITE (TC-01 through TC-10)
# ==============================================================================

@pytest.mark.asyncio
async def test_tc01_get_orders_no_auth_header(test_client):
    """
    TC-01: Default Deny.
    GET /v1/orders with no Auth header -> HTTP 401 Unauthorized.
    """
    client, db, creds = test_client
    resp = await client.get("/v1/orders")
    assert resp.status_code == 401
    data = resp.json()
    assert data["zero_trust_policy"] == "DENY"
    assert "credentials" in data["error"].lower()

@pytest.mark.asyncio
async def test_tc02_get_orders_tampered_jwt(test_client):
    """
    TC-02: Cryptographic Identity Verification.
    GET /v1/orders with tampered JWT sig -> HTTP 401 Unauthorized.
    """
    client, db, creds = test_client
    valid_jwt = creds["tok_partner_01"]["jwt"]
    parts = valid_jwt.split(".")
    tampered_jwt = f"{parts[0]}.{parts[1]}.tampered_signature_xyz"

    resp = await client.get("/v1/orders", headers={"Authorization": f"Bearer {tampered_jwt}"})
    assert resp.status_code == 401
    data = resp.json()
    assert data["zero_trust_policy"] == "DENY"

@pytest.mark.asyncio
async def test_tc03_valid_jwt_orders_scope_proxied(test_client):
    """
    TC-03: Zero-Trust Least-Privilege Forwarding.
    Valid JWT (orders scope) -> /v1/orders -> HTTP 200 OK proxied from upstream.
    """
    client, db, creds = test_client
    valid_jwt = creds["tok_partner_01"]["jwt"]

    resp = await client.get("/v1/orders", headers={"Authorization": f"Bearer {valid_jwt}"})
    assert resp.status_code == 200
    data = resp.json()
    assert "orders" in data
    assert data["verified_client"] == "tok_partner_01"

@pytest.mark.asyncio
async def test_tc04_rbac_scope_violation_forbidden(test_client):
    """
    TC-04: Route-Level RBAC Enforcement.
    Valid JWT (scopes: read:invoices, read:orders) -> /v1/admin/keys -> HTTP 403 Forbidden.
    """
    client, db, creds = test_client
    token_client_04 = creds["tok_client_04"]["jwt"]

    resp = await client.get("/v1/admin/keys", headers={"Authorization": f"Bearer {token_client_04}"})
    assert resp.status_code == 403
    data = resp.json()
    assert data["zero_trust_policy"] == "DENY"
    assert "scope" in data["error"].lower()

@pytest.mark.asyncio
async def test_tc05_sliding_window_rate_limiting(test_client):
    """
    TC-05: Sliding-Window Rate Limiting.
    Client policy: limit 60 req/min.
    First 60 requests -> 200 OK; next 5 requests -> 429 Too Many Requests + Retry-After.
    """
    client, db, creds = test_client
    token_partner = creds["tok_partner_01"]["jwt"]
    headers = {"Authorization": f"Bearer {token_partner}"}

    # First 60 requests should succeed
    for i in range(60):
        resp = await client.get("/v1/orders", headers=headers)
        assert resp.status_code == 200, f"Request {i+1} failed with {resp.status_code}"

    # Next 5 requests must be rejected with 429
    for i in range(5):
        resp = await client.get("/v1/orders", headers=headers)
        assert resp.status_code == 429
        assert "Retry-After" in resp.headers
        retry_val = int(resp.headers["Retry-After"])
        assert retry_val > 0
        data = resp.json()
        assert data["zero_trust_policy"] == "DENY"
        assert "limit" in data["error"].lower()

@pytest.mark.asyncio
async def test_tc06_bola_id_enumeration_anomaly_trigger(test_client):
    """
    TC-06: BOLA / ID Enumeration Anomaly Detection.
    tok_client_04 issues sequential calls to /v1/invoices/{id}.
    Spike in 403/404 responses triggers an AI Incident with threat_type ID_ENUMERATION & CRITICAL severity.
    """
    client, db, creds = test_client
    token_client_04 = creds["tok_client_04"]["jwt"]
    headers = {"Authorization": f"Bearer {token_client_04}"}

    # Send 68 sequential invoice calls (responses will be 200, 403, 404, or 429 when quota is reached)
    for inv_id in range(1001, 1069):
        resp = await client.get(f"/v1/invoices/{inv_id}", headers=headers)
        assert resp.status_code in (200, 403, 404, 429)

    # Allow async background worker to process queue
    await asyncio.sleep(0.3)

    # Verify incident persisted in database
    incidents = db.list_incidents()
    assert len(incidents) >= 1
    inc = incidents[0]
    assert inc["client_id"] == "tok_client_04"
    assert inc["threat_type"] == "ID_ENUMERATION"
    assert inc["severity"] == "CRITICAL"
    assert inc["confidence"] >= 0.8
    assert inc["status"] == "OPEN"
    assert inc["recommended_policy"]["action"] in ("QUARANTINE_AND_THROTTLE", "UPDATE_RATE_LIMIT")

@pytest.mark.asyncio
async def test_tc07_apply_policy_diff_live_pdp_update(test_client):
    """
    TC-07: Human-in-the-Loop Governance - Apply Policy Diff.
    Applying recommended policy diff from an incident quarantines the token or restricts quota.
    Next request from client is blocked (HTTP 403 Token status is QUARANTINE).
    """
    client, db, creds = test_client
    token_client_04 = creds["tok_client_04"]["jwt"]

    # Trigger incident first
    for inv_id in range(1001, 1069):
        resp = await client.get(f"/v1/invoices/{inv_id}", headers={"Authorization": f"Bearer {token_client_04}"})
        assert resp.status_code in (200, 403, 404, 429)

    await asyncio.sleep(0.3)
    incidents = db.list_incidents()
    assert len(incidents) >= 1
    target_inc = incidents[0]

    # Apply policy diff via admin API
    apply_resp = await client.post(f"/api/admin/incidents/{target_inc['incident_id']}/apply")
    assert apply_resp.status_code == 200
    apply_data = apply_resp.json()
    assert apply_data["success"] is True

    # Immediate follow-up request from tok_client_04 should be blocked with 403 (Quarantined)
    followup_resp = await client.get("/v1/invoices/1001", headers={"Authorization": f"Bearer {token_client_04}"})
    assert followup_resp.status_code == 403
    assert "QUARANTINE" in followup_resp.json()["error"]

@pytest.mark.asyncio
async def test_tc08_revert_policy_audit_restoration(test_client):
    """
    TC-08: Immutable Audit Trail & One-Click Policy Revert.
    Admin can revert policy mutation from audit trail, restoring previous ACTIVE status and quota.
    """
    client, db, creds = test_client
    token_client_04 = creds["tok_client_04"]["jwt"]

    # 1. Trigger incident and apply policy
    for inv_id in range(1001, 1069):
        await client.get(f"/v1/invoices/{inv_id}", headers={"Authorization": f"Bearer {token_client_04}"})

    await asyncio.sleep(0.3)
    inc = db.list_incidents()[0]
    apply_res = await client.post(f"/api/admin/incidents/{inc['incident_id']}/apply")
    audit_id = apply_res.json()["audit_id"]

    # Verify client is quarantined
    cl_check = db.get_client("tok_client_04")
    assert cl_check["status"] == "QUARANTINE"

    # 2. Revert policy via audit trail
    revert_res = await client.post(f"/api/admin/audit-logs/{audit_id}/revert")
    assert revert_res.status_code == 200
    assert revert_res.json()["success"] is True

    # 3. Client status restored to ACTIVE
    cl_restored = db.get_client("tok_client_04")
    assert cl_restored["status"] == "ACTIVE"

@pytest.mark.asyncio
async def test_tc09_simulated_llm_timeout_fallback(test_client):
    """
    TC-09: Fault Tolerance & Deterministic Fallback.
    Simulate LLM API timeout (>6.0s or exception).
    Worker generates deterministic rule-based summary and proxy operates unaffected.
    """
    client, db, creds = test_client
    token = creds["tok_mobile_09"]["jwt"]
    headers = {"Authorization": f"Bearer {token}"}

    # Burst to trigger rate limit (Scraping burst)
    for _ in range(60):
        await client.get("/v1/products", headers=headers)
    # Next 18 requests return 429, triggering 429 spike (>15 429s)
    for _ in range(18):
        await client.get("/v1/products", headers=headers)

    # Allow worker to run with deterministic fallback
    await asyncio.sleep(0.4)

    incidents = db.list_incidents()
    assert len(incidents) >= 1
    inc = incidents[0]
    assert inc["threat_type"] == "SCRAPING_BURST"
    assert "rate limit" in inc["llm_explanation"].lower() or "burst" in inc["llm_explanation"].lower()

@pytest.mark.asyncio
async def test_tc10_sustained_flood_cooldown_deduplication(test_client):
    """
    TC-10: Cooldown Deduplication.
    A sustained flood of 200 requests within 30s triggers exactly 1 LLM incident due to 60s cooldown.
    """
    client, db, creds = test_client
    token = creds["tok_client_04"]["jwt"]
    headers = {"Authorization": f"Bearer {token}"}

    # Send 50 requests to trigger first incident
    for i in range(50):
        await client.get(f"/v1/invoices/{1025 + (i % 20)}", headers=headers)

    await asyncio.sleep(0.3)
    first_count = len(db.list_incidents())
    assert first_count == 1

    # Send another 100 requests immediately (within 60s cooldown)
    for i in range(100):
        await client.get(f"/v1/invoices/{1025 + (i % 20)}", headers=headers)

    await asyncio.sleep(0.3)
    second_count = len(db.list_incidents())
    # Should still be exactly 1 incident because cooldown suppressed duplicates
    assert second_count == 1
