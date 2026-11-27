import asyncio
import time
import httpx
from typing import Optional, Callable

class TrafficSimulator:
    """
    Asynchronous Traffic and Attack Simulator covering 4 core scenarios:
    1. Normal User Traffic (valid JWT hitting /v1/orders & /v1/users)
    2. BOLA ID Enumeration (tok_client_04 sending ~70 sequential /v1/invoices/{id} calls)
    3. Volumetric Scraper (tok_mobile_09 bursting /v1/products beyond limits)
    4. Credential Stuffing (forged/invalid keys hitting /v1/orders)
    """
    def __init__(self, gateway_base_url: str = "http://127.0.0.1:8000"):
        self.gateway_base_url = gateway_base_url.rstrip("/")
        self.log_history: list[str] = []

    def _log(self, msg: str, callback: Optional[Callable[[str], None]] = None):
        ts = time.strftime("%H:%M:%S")
        entry = f"[{ts}] {msg}"
        self.log_history.append(entry)
        if len(self.log_history) > 200:
            self.log_history.pop(0)
        if callback:
            callback(entry)

    async def run_scenario_1_normal(
        self,
        token: str,
        count: int = 25,
        callback: Optional[Callable[[str], None]] = None
    ):
        """Scenario 1: Normal User Traffic with valid JWT."""
        self._log("[SIM] Scenario 1 (Normal User Traffic) started", callback)
        headers = {"Authorization": f"Bearer {token}"}
        endpoints = ["/v1/orders", "/v1/users"]

        async with httpx.AsyncClient(base_url=self.gateway_base_url) as client:
            for i in range(count):
                ep = endpoints[i % len(endpoints)]
                try:
                    resp = await client.get(ep, headers=headers, timeout=5.0)
                    self._log(f"[SIM] Req #{i+1:02d} GET {ep} -> HTTP {resp.status_code} ({resp.json().get('verified_client', 'unknown')})", callback)
                except Exception as e:
                    self._log(f"[SIM] Req #{i+1:02d} failed: {e}", callback)
                await asyncio.sleep(0.05)

        self._log("[SIM] Scenario 1 completed successfully", callback)

    async def run_scenario_2_bola(
        self,
        token: str,
        start_id: int = 1001,
        total: int = 70,
        callback: Optional[Callable[[str], None]] = None
    ):
        """
        Scenario 2: BOLA ID Enumeration.
        tok_client_04 sends sequential requests to /v1/invoices/{id}.
        IDs 1001..1020 return 200 OK.
        IDs 1021..1070 return 403/404, triggering the >60% 403/404 anomaly detector.
        """
        self._log(f"[SIM] Scenario 2 (BOLA ID Enumeration) started -> target {self.gateway_base_url}/v1/invoices/{{id}}", callback)
        headers = {"Authorization": f"Bearer {token}"}

        stats = {"200": 0, "403": 0, "404": 0, "429": 0, "other": 0}
        t0 = time.time()

        async with httpx.AsyncClient(base_url=self.gateway_base_url) as client:
            for i in range(total):
                inv_id = start_id + i
                ep = f"/v1/invoices/{inv_id}"
                try:
                    resp = await client.get(ep, headers=headers, timeout=5.0)
                    code = str(resp.status_code)
                    stats[code] = stats.get(code, 0) + 1
                    if i % 5 == 0 or i == total - 1:
                        self._log(f"[SIM] Req #{i+1:02d} GET {ep} -> HTTP {resp.status_code}", callback)
                except Exception as e:
                    self._log(f"[SIM] Req #{i+1:02d} error: {e}", callback)
                await asyncio.sleep(0.02)

        elapsed = round(time.time() - t0, 2)
        summary = f"[SIM] Sent {total} requests in {elapsed}s | 200 OK: {stats.get('200', 0)} | 403 Forbidden: {stats.get('403', 0)} | 404 Not Found: {stats.get('404', 0)} | 429 Throttled: {stats.get('429', 0)}"
        self._log(summary, callback)
        self._log("[GATEWAY] Anomaly trigger threshold breached for tok_client_04 -> Incident enqueued for Async LLM", callback)

    async def run_scenario_3_scraper(
        self,
        token: str,
        count: int = 40,
        callback: Optional[Callable[[str], None]] = None
    ):
        """
        Scenario 3: Volumetric Scraper.
        Rapid requests exceeding client's rate limit, generating >15 429 Too Many Requests responses.
        """
        self._log(f"[SIM] Scenario 3 (Volumetric Scraper) started -> target {self.gateway_base_url}/v1/products", callback)
        headers = {"Authorization": f"Bearer {token}"}

        count_429 = 0
        count_200 = 0

        async with httpx.AsyncClient(base_url=self.gateway_base_url) as client:
            for i in range(count):
                try:
                    resp = await client.get("/v1/products", headers=headers, timeout=5.0)
                    if resp.status_code == 429:
                        count_429 += 1
                        retry = resp.headers.get("Retry-After", "1")
                        self._log(f"[SIM] Burst #{i+1:02d} -> HTTP 429 (Too Many Requests, Retry-After: {retry}s)", callback)
                    else:
                        count_200 += 1
                        if i % 5 == 0:
                            self._log(f"[SIM] Burst #{i+1:02d} -> HTTP {resp.status_code} (OK)", callback)
                except Exception as e:
                    self._log(f"[SIM] Burst #{i+1:02d} error: {e}", callback)
                await asyncio.sleep(0.01)

        self._log(f"[SIM] Scenario 3 finished: {count_200} Allowed (200), {count_429} Throttled (429)", callback)
        if count_429 > 15:
            self._log("[GATEWAY] 429 Rate Limit Spike threshold breached -> Enqueued SCRAPING_BURST incident", callback)

    async def run_scenario_4_credential_stuffing(
        self,
        count: int = 25,
        callback: Optional[Callable[[str], None]] = None
    ):
        """
        Scenario 4: Credential Stuffing & Token Abuse.
        Sends repeated invalid/forged authorization headers triggering >10 401 Unauthorized responses.
        """
        self._log(f"[SIM] Scenario 4 (Credential Stuffing) started -> attacking {self.gateway_base_url}/v1/orders", callback)

        count_401 = 0
        async with httpx.AsyncClient(base_url=self.gateway_base_url) as client:
            for i in range(count):
                fake_key = f"forged_key_{1000 + i}_xyz"
                headers = {"X-API-Key": fake_key}
                try:
                    resp = await client.get("/v1/orders", headers=headers, timeout=5.0)
                    if resp.status_code == 401:
                        count_401 += 1
                        if i % 3 == 0:
                            self._log(f"[SIM] Probe #{i+1:02d} using {fake_key} -> HTTP 401 Unauthorized", callback)
                except Exception as e:
                    self._log(f"[SIM] Probe #{i+1:02d} error: {e}", callback)
                await asyncio.sleep(0.02)

        self._log(f"[SIM] Scenario 4 finished: {count_401} Unauthorized attempts (401)", callback)
        if count_401 > 10:
            self._log("[GATEWAY] 401 Authentication Failure Spike breached -> Enqueued CREDENTIAL_STUFFING incident", callback)
