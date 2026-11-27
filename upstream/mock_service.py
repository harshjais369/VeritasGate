from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI(title="VeritasGate Mock Upstream Service", version="1.0.0")

@app.get("/v1/users")
async def get_users(request: Request):
    client = request.headers.get("x-verified-client", "anonymous")
    return {
        "users": [
            {"id": 1, "username": "alice_corp", "role": "engineer", "department": "Security"},
            {"id": 2, "username": "bob_finance", "role": "auditor", "department": "Finance"},
            {"id": 3, "username": "carol_ops", "role": "devops", "department": "Infrastructure"}
        ],
        "verified_client": client,
        "status": "active"
    }

@app.get("/v1/orders")
async def get_orders(request: Request):
    client = request.headers.get("x-verified-client", "anonymous")
    return {
        "orders": [
            {"id": 501, "item": "Cloud Compute Node A100", "qty": 4, "status": "FULFILLED"},
            {"id": 502, "item": "Zero-Trust Edge Connector", "qty": 1, "status": "IN_TRANSIT"}
        ],
        "total": 2,
        "verified_client": client
    }

@app.post("/v1/orders")
async def create_order(request: Request):
    client = request.headers.get("x-verified-client", "anonymous")
    data = await request.json() if request.headers.get("content-type") == "application/json" else {}
    return {
        "message": "Order created successfully",
        "order_id": 503,
        "item": data.get("item", "Enterprise Gateway License"),
        "status": "PENDING",
        "verified_client": client
    }

@app.get("/v1/invoices/{invoice_id}")
async def get_invoice(invoice_id: str, request: Request):
    client = request.headers.get("x-verified-client", "anonymous")
    try:
        inv_id_int = int(invoice_id)
    except ValueError:
        return JSONResponse(status_code=400, content={"error": "Invalid invoice identifier format"})

    # Simulate Broken Object Level Authorization (BOLA) scenario:
    # Only IDs 1001 to 1020 are authorized for demo clients. Higher IDs trigger 403 Forbidden / 404 Not Found.
    if 1001 <= inv_id_int <= 1020:
        return {
            "invoice_id": inv_id_int,
            "tenant_id": "tenant_shared_corp",
            "amount": 2500.00 + (inv_id_int % 100),
            "currency": "USD",
            "status": "PAID",
            "verified_client": client
        }
    elif inv_id_int > 1050:
        return JSONResponse(
            status_code=404,
            content={"error": f"Invoice {inv_id_int} not found", "code": "RESOURCE_NOT_FOUND"}
        )
    else:
        return JSONResponse(
            status_code=403,
            content={"error": f"BOLA Security Alert: Access denied to object {inv_id_int}", "code": "OBJECT_ACCESS_DENIED"}
        )

@app.get("/v1/products")
async def get_products(request: Request):
    client = request.headers.get("x-verified-client", "anonymous")
    return {
        "products": [
            {"sku": "SEC-GATE-01", "name": "VeritasGate Appliance", "price": 12000.00},
            {"sku": "SEC-TOKEN-02", "name": "Hardware Security Key", "price": 75.00},
            {"sku": "SEC-AUDIT-03", "name": "LLM Governance Audit Addon", "price": 4500.00}
        ],
        "inventory": 84,
        "verified_client": client
    }

@app.get("/v1/admin/keys")
async def get_admin_keys(request: Request):
    client = request.headers.get("x-verified-client", "anonymous")
    return {
        "active_keys": [
            {"kid": "key_2026_primary", "algorithm": "HS256", "created": "2026-01-01"},
            {"kid": "key_2026_backup", "algorithm": "RS256", "created": "2026-01-15"}
        ],
        "admin_access": True,
        "verified_client": client
    }

@app.get("/v1/metrics")
async def get_metrics(request: Request):
    client = request.headers.get("x-verified-client", "anonymous")
    return {
        "gateway_qps": 482.5,
        "upstream_latency_p95_ms": 12.3,
        "active_tenants": 42,
        "verified_client": client
    }
