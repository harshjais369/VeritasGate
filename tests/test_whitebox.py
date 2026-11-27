import asyncio
import time
import pytest
from pydantic import ValidationError

from policy_engine.pdp import PolicyDecisionPoint
from telemetry.trigger import TelemetryTriggerEngine, IncidentEvent
from llm_explainer.schemas import IncidentAnalysis, RecommendedPolicy
from llm_explainer.worker import AsyncLLMExplainerWorker
from storage.db import Database

# ==============================================================================
# WHITE-BOX TEST SUITE (WT-01 through WT-06)
# ==============================================================================

def test_wt01_pdp_sliding_window_monotonic_clock_eviction(temp_db):
    """
    WT-01: Monotonic Clock Eviction in pdp._check_sliding_window().
    Injects synthetic monotonic clock jumps at t=59.9s and t=60.1s to verify exact deque eviction.
    """
    db, creds, _ = temp_db
    pdp = PolicyDecisionPoint(jwt_secret="veritasgate-test-secret-key-32bytes-long-super-secure!", policy_store=db)

    client_id = "test_client_01"
    pattern = "/v1/test/*"
    limit = 3

    # Mock time.monotonic
    simulated_time = 100.0

    def mock_time():
        return simulated_time

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(time, "monotonic", mock_time)

        # 3 requests at t=100.0
        assert pdp._check_sliding_window(client_id, pattern, limit) == (True, 0)
        assert pdp._check_sliding_window(client_id, pattern, limit) == (True, 0)
        assert pdp._check_sliding_window(client_id, pattern, limit) == (True, 0)

        # 4th request at t=100.0 must be rejected
        allowed, retry_after = pdp._check_sliding_window(client_id, pattern, limit)
        assert allowed is False
        assert retry_after == 60

        # Jump to t=159.9 (59.9s later) -> still within 60s window, must be rejected
        simulated_time = 159.9
        allowed, retry_after = pdp._check_sliding_window(client_id, pattern, limit)
        assert allowed is False
        assert retry_after == 1

        # Jump to t=160.1 (60.1s later) -> oldest 3 events evicted, should allow!
        simulated_time = 160.1
        allowed, retry_after = pdp._check_sliding_window(client_id, pattern, limit)
        assert allowed is True
        assert retry_after == 0

@pytest.mark.asyncio
async def test_wt02_pdp_authenticate_exceptions(temp_db):
    """
    WT-02: Cryptographic Authentication Error Branches.
    Tests expired exp claims, invalid HS256 secret, and malformed Bearer headers.
    """
    import jwt
    from fastapi import Request

    db, creds, _ = temp_db
    secret = "veritasgate-test-secret-key-32bytes-long-super-secure!"
    pdp = PolicyDecisionPoint(jwt_secret=secret, policy_store=db)

    def make_mock_request(auth_header: str = None, api_key_header: str = None) -> Request:
        headers = []
        if auth_header:
            headers.append((b"authorization", auth_header.encode()))
        if api_key_header:
            headers.append((b"x-api-key", api_key_header.encode()))
        scope = {"type": "http", "headers": headers}
        return Request(scope)

    # 1. Expired JWT
    expired_token = jwt.encode(
        {"sub": "tok_partner_01", "exp": int(time.time()) - 3600},
        secret,
        algorithm="HS256"
    )
    req1 = make_mock_request(auth_header=f"Bearer {expired_token}")
    assert await pdp._authenticate(req1) is None

    # 2. Invalid Secret JWT
    bad_secret_token = jwt.encode(
        {"sub": "tok_partner_01", "exp": int(time.time()) + 3600},
        "wrong-secret-key-32bytes-long-super-secure!",
        algorithm="HS256"
    )
    req2 = make_mock_request(auth_header=f"Bearer {bad_secret_token}")
    assert await pdp._authenticate(req2) is None

    # 3. Malformed Bearer header
    req3 = make_mock_request(auth_header="NotBearer token123")
    assert await pdp._authenticate(req3) is None

    req4 = make_mock_request(auth_header="Bearer token1 token2 token3")
    assert await pdp._authenticate(req4) is None

@pytest.mark.asyncio
async def test_wt03_telemetry_ratio_boundary_and_cooldown(temp_db):
    """
    WT-03: Boundary Testing on 403/404 ratio (59% no trigger vs. 61% trigger) & Cooldown Lock.
    """
    db, _, _ = temp_db
    queue = asyncio.Queue()
    engine = TelemetryTriggerEngine(store=db, queue=queue, cooldown_sec=60.0)

    client_id = "test_boundary_client"

    # Case A: 59% ratio (e.g., 9x 200 OK + 13x 403 Forbidden = 13/22 = 59.09% < 60%)
    for _ in range(9):
        await engine.record_and_check(client_id, "/v1/test", "GET", 200, 1.0)
    for _ in range(13):
        await engine.record_and_check(client_id, "/v1/test", "GET", 403, 1.0)

    assert queue.empty(), "Should not trigger at 59% ratio"

    # Reset engine history
    engine.reset()

    # Case B: 61% ratio (e.g., 8x 200 OK + 13x 403 Forbidden = 13/21 = 61.9% > 60% and count > 12)
    for _ in range(8):
        await engine.record_and_check(client_id, "/v1/test", "GET", 200, 1.0)
    for _ in range(13):
        await engine.record_and_check(client_id, "/v1/test", "GET", 403, 1.0)

    assert not queue.empty(), "Must trigger when ratio > 60% and count > 12"
    ev = queue.get_nowait()
    assert ev.threat_hint == "ID_ENUMERATION"
    assert "403_404_RATIO_BREACH" in ev.reason

    # Case C: Cooldown lock prevents second trigger
    for _ in range(20):
        await engine.record_and_check(client_id, "/v1/test", "GET", 403, 1.0)
    assert queue.empty(), "Must not trigger second incident while under cooldown"

@pytest.mark.asyncio
async def test_wt04_worker_analyze_with_fallback(temp_db):
    """
    WT-04: Worker Fallback Handling.
    Simulated asyncio.TimeoutError and invalid JSON string to verify deterministic fallback.
    """
    db, _, _ = temp_db
    queue = asyncio.Queue()

    class MockFailingClient:
        def __init__(self, mode="timeout"):
            self.mode = mode

        async def generate_structured_json(self, prompt, schema):
            if self.mode == "timeout":
                await asyncio.sleep(10.0)
                return "{}"
            elif self.mode == "invalid_json":
                return "this is not json at all"
            elif self.mode == "schema_mismatch":
                return '{"threat_type": "INVALID_THREAT", "confidence": 5.0}'

    # 1. Test Timeout fallback
    worker_timeout = AsyncLLMExplainerWorker(queue, db, MockFailingClient(mode="timeout"))
    event = IncidentEvent("INC-991", "tok_client_04", "/v1/invoices/1", "403_404_RATIO_BREACH (80%)", "ID_ENUMERATION", time.time())
    policy = {"route_pattern": "/v1/invoices/*", "rate_limit_per_min": 60}
    logs = [{"endpoint": "/v1/invoices/1", "http_method": "GET", "status_code": 403, "latency_ms": 2.0}]

    res_timeout = await worker_timeout._analyze_with_fallback(event, logs, policy)
    assert isinstance(res_timeout, IncidentAnalysis)
    assert res_timeout.threat_type == "ID_ENUMERATION"
    assert res_timeout.severity == "CRITICAL"
    assert res_timeout.recommended_policy.action == "QUARANTINE_AND_THROTTLE"

    # 2. Test Invalid JSON fallback
    worker_bad_json = AsyncLLMExplainerWorker(queue, db, MockFailingClient(mode="invalid_json"))
    res_bad_json = await worker_bad_json._analyze_with_fallback(event, logs, policy)
    assert isinstance(res_bad_json, IncidentAnalysis)
    assert res_bad_json.threat_type == "ID_ENUMERATION"

def test_wt05_pydantic_schema_validation():
    """
    WT-05: Pydantic Schema Validation.
    Passed out-of-range confidence (1.5) and unknown enum; verified ValidationError raised.
    """
    # 1. Out-of-range confidence (> 1.0)
    with pytest.raises(ValidationError):
        IncidentAnalysis(
            threat_type="ID_ENUMERATION",
            severity="CRITICAL",
            confidence=1.5,  # Invalid: le=1.0
            explanation="Valid explanation string exceeding 20 chars.",
            recommended_policy=RecommendedPolicy(
                action="UPDATE_RATE_LIMIT",
                route_pattern="/v1/*",
                new_limit_per_min=10,
                ttl_sec=900
            )
        )

    # 2. Unknown Threat Enum
    with pytest.raises(ValidationError):
        IncidentAnalysis(
            threat_type="SQL_INJECTION",  # Invalid enum value
            severity="HIGH",
            confidence=0.9,
            explanation="Valid explanation string exceeding 20 chars.",
            recommended_policy=RecommendedPolicy(
                action="UPDATE_RATE_LIMIT",
                route_pattern="/v1/*"
            )
        )

    # 3. Explanation too short (< 20 chars)
    with pytest.raises(ValidationError):
        IncidentAnalysis(
            threat_type="SCRAPING_BURST",
            severity="HIGH",
            confidence=0.9,
            explanation="Too short",  # min_length=20
            recommended_policy=RecommendedPolicy(
                action="UPDATE_RATE_LIMIT",
                route_pattern="/v1/*"
            )
        )

def test_wt06_atomic_sqlite_wal_apply_policy_diff(temp_db):
    """
    WT-06: Atomic SQLite WAL Transaction in db.apply_policy_diff().
    Verified atomic transaction updating policies and inserting policy_audit_log.
    """
    db, _, _ = temp_db
    client_id = "tok_client_04"
    incident_id = "INC-TEST-01"

    # Save test incident
    analysis = IncidentAnalysis(
        threat_type="ID_ENUMERATION",
        severity="CRITICAL",
        confidence=0.95,
        explanation="Detected automated BOLA enumeration on invoices endpoint.",
        recommended_policy=RecommendedPolicy(
            action="QUARANTINE_AND_THROTTLE",
            route_pattern="/v1/invoices/*",
            new_limit_per_min=10,
            ttl_sec=900
        )
    )
    db.save_incident(incident_id, client_id, "403_404_RATIO_BREACH (75%)", analysis)

    # Apply diff atomically
    result = db.apply_policy_diff(incident_id, admin_user="admin_security")
    assert result["success"] is True
    assert result["audit_id"] > 0
    assert result["new_rule"]["status"] == "QUARANTINE"
    assert result["new_rule"]["rate_limit_per_min"] == 10

    # Verify client table updated
    client = db.get_client(client_id)
    assert client["status"] == "QUARANTINE"

    # Verify policies table updated
    policy = db.get_effective_policy(client_id, "/v1/invoices/123")
    assert policy["rate_limit_per_min"] == 10

    # Verify audit log recorded
    audit_logs = db.list_audit_logs()
    assert len(audit_logs) >= 1
    assert audit_logs[0]["incident_id"] == incident_id
    assert audit_logs[0]["admin_user"] == "admin_security"
