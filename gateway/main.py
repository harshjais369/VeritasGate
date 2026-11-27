import os
import asyncio
import logging
from contextlib import asynccontextmanager
import httpx
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from storage.db import Database
from policy_engine.pdp import PolicyDecisionPoint
from telemetry.trigger import TelemetryTriggerEngine
from llm_explainer.client import LLMClientAdapter
from llm_explainer.worker import AsyncLLMExplainerWorker
from gateway.proxy import forward_request
from simulator.engine import TrafficSimulator

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("veritasgate")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # 1. Initialize SQLite WAL Database & Seed Data
    db_path = os.getenv("DATABASE_PATH", os.path.join("db", "veritasgate.db"))
    jwt_secret = os.getenv("JWT_SECRET", "veritasgate-super-secret-key-2026-production-zt")
    db = Database(db_path)
    credentials = db.seed_demo_data(jwt_secret=jwt_secret)

    # 2. Print Startup Console Banner
    print("\n" + "=" * 80)
    print("  VERITASGATE — ZERO-TRUST API GATEWAY (NIST SP 800-207 PEP/PDP)")
    print(f"  Database Mode: SQLite WAL ({db_path})")
    print(f"  Upstream Service Target: {os.getenv('UPSTREAM_BASE_URL', 'http://127.0.0.1:9000')}")
    print("=" * 80)
    print("  SEEDED DEMO CLIENTS & USABLE CREDENTIALS:")
    for cid, cred in credentials.items():
        print(f"  • Client ID: {cid} ({cred['name']})")
        print(f"    Scopes   : {cred['scopes']}")
        print(f"    API Key  : {cred['api_key']}")
        print(f"    JWT Token: {cred['jwt'][:40]}... (HS256)")
    print("=" * 80 + "\n")

    # 3. Initialize PDP, Telemetry & LLM Explainer Pipeline
    pdp = PolicyDecisionPoint(jwt_secret=jwt_secret, policy_store=db)
    incident_queue: asyncio.Queue = asyncio.Queue()
    telemetry = TelemetryTriggerEngine(store=db, queue=incident_queue, cooldown_sec=60.0)

    llm_client = LLMClientAdapter(
        api_key=os.getenv("LLM_API_KEY") or os.getenv("GEMINI_API_KEY"),
        model_name=os.getenv("LLM_MODEL", "gemini-2.5-flash")
    )
    worker = AsyncLLMExplainerWorker(queue=incident_queue, store=db, llm_client=llm_client)
    worker.start()

    # 4. Connection-Pooled Async HTTP Client for PEP Forwarding
    http_client = httpx.AsyncClient(
        limits=httpx.Limits(max_keepalive_connections=50, max_connections=200),
        timeout=10.0
    )

    # 5. Attach singletons to app state
    app.state.db = db
    app.state.pdp = pdp
    app.state.telemetry = telemetry
    app.state.worker = worker
    app.state.http_client = http_client
    app.state.credentials = credentials
    app.state.simulator = TrafficSimulator(gateway_base_url="http://127.0.0.1:8000")

    yield

    # Shutdown lifecycle
    logger.info("VeritasGate shutting down: stopping worker and connection pool...")
    await worker.stop()
    await http_client.aclose()

app = FastAPI(
    title="VeritasGate Zero-Trust API Gateway",
    version="1.0.0",
    description="Dual-Plane NIST SP 800-207 Zero-Trust API Gateway with Asynchronous LLM-Assisted Incident Explainability",
    lifespan=lifespan
)

# --- Frontend Dashboard Route ---
@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/dashboard")

@app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
async def get_dashboard():
    dashboard_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), "dashboard", "index.html")
    if not os.path.exists(dashboard_file):
        dashboard_file = os.path.join(os.getcwd(), "dashboard", "index.html")
    if os.path.exists(dashboard_file):
        with open(dashboard_file, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h2>Dashboard template not found</h2>", status_code=404)

# --- Admin Governance APIs ---
@app.get("/api/admin/overview")
async def get_overview():
    stats = app.state.db.get_telemetry_stats()
    return stats

@app.get("/api/admin/incidents")
async def list_incidents(status: str = None):
    return app.state.db.list_incidents(status=status)

@app.get("/api/admin/incidents/{incident_id}")
async def get_incident(incident_id: str):
    inc = app.state.db.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return inc

@app.post("/api/admin/incidents/{incident_id}/apply")
async def apply_incident_policy(incident_id: str):
    try:
        res = app.state.db.apply_policy_diff(incident_id, admin_user="admin_harsh")
        return res
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/admin/incidents/{incident_id}/dismiss")
async def dismiss_incident(incident_id: str):
    success = app.state.db.dismiss_incident(incident_id)
    return {"success": success, "incident_id": incident_id}

@app.get("/api/admin/policies")
async def list_policies():
    return app.state.db.list_policies()

@app.put("/api/admin/policies/{policy_id}")
async def update_policy(policy_id: int, request: Request):
    data = await request.json()
    rate_limit = data.get("rate_limit_per_min")
    burst = data.get("burst_threshold")
    if rate_limit is None:
        raise HTTPException(status_code=400, detail="rate_limit_per_min is required")
    success = app.state.db.update_policy(policy_id, rate_limit, burst)
    return {"success": success, "policy_id": policy_id}

@app.get("/api/admin/clients")
async def list_clients():
    clients = app.state.db.list_clients()
    creds = getattr(app.state, "credentials", {})
    for c in clients:
        cid = c["client_id"]
        if cid in creds:
            c["test_jwt"] = creds[cid]["jwt"]
            c["api_key"] = creds[cid]["api_key"]
    return clients

@app.post("/api/admin/clients/{client_id}/status")
async def set_client_status(client_id: str, request: Request):
    data = await request.json()
    status = data.get("status")
    if status not in ("ACTIVE", "QUARANTINE", "REVOKED"):
        raise HTTPException(status_code=400, detail="Invalid status. Must be ACTIVE, QUARANTINE, or REVOKED")
    success = app.state.db.update_client_status(client_id, status)
    return {"success": success, "client_id": client_id, "status": status}

@app.get("/api/admin/audit-logs")
async def list_audit_logs():
    return app.state.db.list_audit_logs()

@app.post("/api/admin/audit-logs/{audit_id}/revert")
async def revert_policy(audit_id: int):
    try:
        res = app.state.db.revert_policy(audit_id, admin_user="admin_harsh")
        return res
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# --- Traffic Simulator API ---
@app.post("/api/admin/simulator/run")
async def run_simulator(request: Request):
    data = await request.json()
    scenario = data.get("scenario", "normal")
    creds = app.state.credentials
    sim: TrafficSimulator = app.state.simulator

    async def _runner():
        if scenario == "normal":
            token = creds.get("tok_partner_01", {}).get("jwt", "")
            await sim.run_scenario_1_normal(token=token, count=25)
        elif scenario == "bola":
            token = creds.get("tok_client_04", {}).get("jwt", "")
            await sim.run_scenario_2_bola(token=token, start_id=1001, total=70)
        elif scenario == "scraper":
            token = creds.get("tok_mobile_09", {}).get("jwt", "")
            await sim.run_scenario_3_scraper(token=token, count=45)
        elif scenario == "credential_stuffing":
            await sim.run_scenario_4_credential_stuffing(count=30)

    asyncio.create_task(_runner())
    return {"status": "started", "scenario": scenario}

@app.get("/api/admin/simulator/logs")
async def get_simulator_logs():
    sim: TrafficSimulator = app.state.simulator
    return {"logs": sim.log_history}

# --- Zero-Trust Catch-All PEP Proxy Route ---
@app.api_route("/v1/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"])
async def catch_all_proxy(path: str, request: Request):
    return await forward_request(
        request=request,
        path=f"v1/{path}",
        pdp=app.state.pdp,
        telemetry=app.state.telemetry,
        http_client=app.state.http_client,
    )
