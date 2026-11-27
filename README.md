# VeritasGate: Zero-Trust API Gateway with Asynchronous LLM Incident Explainability

A dual-plane API security gateway modeled on the **NIST SP 800-207 Zero-Trust Architecture (ZTA)** Policy Enforcement Point (PEP) and Policy Decision Point (PDP) paradigm, augmented with **asynchronous Large Language Model (LLM)** root-cause triage and human-in-the-loop policy governance.

---

## Architecture Overview

```text
       Incoming Client HTTP Request
                  │
                  ▼
┌───────────────────────────────────────────────┐
│       PEP: Ingress & Header Sanitizer         │ (gateway/proxy.py)
└─────────────────┬─────────────────────────────┘
                  │
                  ▼
┌───────────────────────────────────────────────┐
│       PDP: Deterministic Security Hot Path    │ (policy_engine/pdp.py)
│  • Cryptographic Identity (JWT / Scoped Keys) │
│  • Token Status (ACTIVE / QUARANTINE / REVOKED│
│  • Route RBAC Scope Matching                  │
│  • O(1) Deque Sliding-Window Rate Limiter     │
└─────────────────┬─────────────────────────────┘
                  │
        ┌─────────┴─────────┐
    [ALLOW]              [DENY]
        │                   │
        ▼                   ▼
┌──────────────┐    ┌──────────────┐
│ Mock Upstream│    │ 401/403/429  │
│ Microservice │    │  Rejection   │
└───────┬──────┘    └───────┬──────┘
        └─────────┬─────────┘
                  │ (Non-blocking Telemetry Hook)
                  ▼
┌───────────────────────────────────────────────┐
│     Telemetry & Anomaly Trigger Engine        │ (telemetry/trigger.py)
│  • 15s Rolling Error Window                   │
│  • 60s Per-Client Cooldown Lock               │
└─────────────────┬─────────────────────────────┘
                  │ (IncidentEvent)
                  ▼
┌───────────────────────────────────────────────┐
│     Async LLM Explainer Worker (Background)   │ (llm_explainer/worker.py)
│  • Context Sanitizer (0 PII, 0 Secrets)       │
│  • Google GenAI (Gemini Structured JSON)      │
│  • Deterministic Rule Fallback (Timeout Guard)│
└─────────────────┬─────────────────────────────┘
                  │
                  ▼
┌───────────────────────────────────────────────┐
│     Admin Governance Console & Audit Trail    │ (dashboard/index.html)
│  • Real-Time Velocity & KPI Dashboard         │
│  • One-Click Policy Apply / Revert            │
└───────────────────────────────────────────────┘
```

---

## Directory Structure

```text
VeritasGate/
├── .env.example                # Environment variable template
├── .env                        # Local configuration
├── requirements.txt            # Python dependencies
├── pytest.ini                  # Pytest async configuration
├── run.py                      # Multi-server launcher (Upstream :9000 & Gateway :8000)
├── upstream/
│   ├── __init__.py
│   └── mock_service.py         # Mock upstream service (:9000)
├── gateway/
│   ├── __init__.py
│   ├── main.py                 # FastAPI application, lifespan & admin APIs
│   └── proxy.py                # PEP reverse proxy forwarder & telemetry hook
├── policy_engine/
│   ├── __init__.py
│   └── pdp.py                  # Policy Decision Point (JWT, RBAC, sliding window)
├── telemetry/
│   ├── __init__.py
│   └── trigger.py              # Telemetry logger & anomaly detection heuristics
├── llm_explainer/
│   ├── __init__.py
│   ├── schemas.py              # Pydantic v2 models (RecommendedPolicy & IncidentAnalysis)
│   ├── client.py               # Third-party LLM adapter (Gemini structured outputs)
│   └── worker.py               # Asynchronous LLM worker with deterministic fallback
├── storage/
│   ├── __init__.py
│   └── db.py                   # SQLite WAL database (5 tables, atomic transactions)
├── simulator/
│   ├── __init__.py
│   └── engine.py               # Attack & Traffic Simulator (4 core scenarios)
├── dashboard/
│   └── index.html              # Dark-mode Admin Governance Console
└── tests/
    ├── __init__.py
    ├── conftest.py             # Test fixtures & ASGI transport setup
    ├── test_blackbox.py        # TC-01 through TC-10 test suite
    └── test_whitebox.py        # WT-01 through WT-06 test suite
```

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Test Suites
```bash
pytest -v
```
All 16 tests (TC-01 through TC-10, WT-01 through WT-06) will execute and pass.

### 3. Launch VeritasGate
```bash
python run.py
```
This starts:
- **Upstream Mock Service** on `http://127.0.0.1:9000`
- **VeritasGate Gateway & Dashboard** on `http://127.0.0.1:8000`

Open `http://localhost:8000/dashboard` in your browser.

---

## Seed Demo Clients & Credentials

| Client ID | Role | Allowed Scopes | Rate Limit |
|---|---|---|---|
| `tok_partner_01` | Partner B2B Integration Service | `["read:orders", "write:orders", "read:users"]` | 60 req/min |
| `tok_client_04` | Client Tier 04 (Finance & Invoices) | `["read:invoices", "read:orders"]` | 60 req/min |
| `tok_mobile_09` | Mobile Consumer App Client | `["read:products", "read:orders"]` | 60 req/min |
| `tok_analytics_02` | Analytics & Metrics Ingestion Pipeline | `["read:metrics", "read:users"]` | 120 req/min |
| `tok_internal_svc` | Internal Fleet Admin Worker | `["*"]` | 90 req/min |
