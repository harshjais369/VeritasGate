import time
import os
import httpx
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from policy_engine.pdp import PolicyDecisionPoint
from telemetry.trigger import TelemetryTriggerEngine

UPSTREAM_BASE_URL = os.getenv("UPSTREAM_BASE_URL", "http://127.0.0.1:9000")

async def forward_request(
    request: Request,
    path: str,
    pdp: PolicyDecisionPoint,
    telemetry: TelemetryTriggerEngine,
    http_client: httpx.AsyncClient,
) -> Response:
    t0 = time.perf_counter()
    route = f"/{path}"
    method = request.method

    # 1. Zero-Trust Identity & Policy Decision (Deterministic Hot Path)
    decision = await pdp.evaluate(request=request, route=route, method=method)
    if not decision.allowed:
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        await telemetry.record_and_check(
            client_id=decision.client_id or "anon_unauth",
            endpoint=route,
            method=method,
            status_code=decision.status_code,
            latency_ms=latency_ms,
        )
        headers = {"Retry-After": str(decision.retry_after)} if decision.retry_after else {}
        return JSONResponse(
            status_code=decision.status_code,
            content={"error": decision.reason, "zero_trust_policy": "DENY"},
            headers=headers,
        )

    # 2. Strip untrusted hop-by-hop / auth headers before upstream forwarding
    fwd_headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in {"host", "authorization", "x-api-key", "cookie"}
    }
    fwd_headers["X-Verified-Client"] = decision.client_id or "verified_client"

    # 3. Asynchronous Upstream Proxy Forwarding
    body = await request.body()
    try:
        upstream_resp = await http_client.request(
            method=method,
            url=f"{UPSTREAM_BASE_URL}{route}",
            params=request.query_params,
            headers=fwd_headers,
            content=body,
            timeout=5.0,
        )
    except (httpx.ConnectError, httpx.TimeoutException) as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        await telemetry.record_and_check(
            client_id=decision.client_id,
            endpoint=route,
            method=method,
            status_code=502,
            latency_ms=latency_ms,
        )
        return JSONResponse(
            status_code=502,
            content={"error": f"Upstream service unavailable: {str(exc)}", "zero_trust_policy": "ERROR"}
        )

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)

    # 4. Log telemetry & check anomaly thresholds (non-blocking)
    await telemetry.record_and_check(
        client_id=decision.client_id,
        endpoint=route,
        method=method,
        status_code=upstream_resp.status_code,
        latency_ms=latency_ms,
    )

    return Response(
        content=upstream_resp.content,
        status_code=upstream_resp.status_code,
        media_type=upstream_resp.headers.get("content-type", "application/json"),
    )
