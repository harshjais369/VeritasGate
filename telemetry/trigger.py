import time
import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional

@dataclass
class IncidentEvent:
    incident_id: str
    client_id: str
    route: str
    reason: str
    threat_hint: str
    timestamp: float

class TelemetryTriggerEngine:
    def __init__(self, store, queue: asyncio.Queue, cooldown_sec: float = 60.0):
        self.store = store
        self.queue = queue
        self.cooldown_sec = cooldown_sec

        # Rolling 15-second window per client: list of (timestamp, status_code, endpoint, method)
        self._history: dict[str, deque[tuple[float, int, str, str]]] = defaultdict(deque)

        # Per-client cooldown tracker: client_id -> timestamp of last incident trigger
        self._last_triggered: dict[str, float] = {}

        # Counter for deterministic incident IDs (e.g. INC-409)
        self._counter = 400

    async def record_and_check(
        self,
        client_id: str,
        endpoint: str,
        method: str,
        status_code: int,
        latency_ms: float
    ):
        """
        Logs request telemetry to SQLite WAL and checks behavioral anomaly thresholds.
        Non-blocking: if thresholds are breached and cooldown elapsed, enqueues an IncidentEvent.
        """
        now = time.time()

        # 1. Persist to SQLite WAL store
        self.store.log_request(
            client_id=client_id,
            endpoint=endpoint,
            http_method=method,
            status_code=status_code,
            latency_ms=latency_ms
        )

        # 2. Append to client's rolling window and purge entries older than 15s
        window = self._history[client_id]
        window.append((now, status_code, endpoint, method))
        while window and (now - window[0][0]) > 15.0:
            window.popleft()

        # 3. Check cooldown before evaluating expensive heuristics
        last_time = self._last_triggered.get(client_id, 0.0)
        if (now - last_time) < self.cooldown_sec:
            return

        # 4. Behavioral Anomaly Heuristics
        total = len(window)
        if total < 5:
            return

        count_401 = sum(1 for _, code, _, _ in window if code == 401)
        count_403_404 = sum(1 for _, code, _, _ in window if code in (403, 404))
        count_429 = sum(1 for _, code, _, _ in window if code == 429)

        duration = max(0.1, now - window[0][0])
        ratio_403_404 = count_403_404 / total

        triggered_threat: Optional[str] = None
        trigger_reason: Optional[str] = None

        # Condition 1: BOLA / ID Enumeration (>12 403/404s AND >60% ratio)
        if count_403_404 > 12 and ratio_403_404 > 0.60:
            triggered_threat = "ID_ENUMERATION"
            trigger_reason = f"403_404_RATIO_BREACH ({int(ratio_403_404 * 100)}% in {duration:.1f}s)"

        # Condition 2: Credential Stuffing (>10 401s)
        elif count_401 > 10:
            triggered_threat = "CREDENTIAL_STUFFING"
            trigger_reason = f"401_AUTH_FAILURE_SPIKE ({count_401} in {duration:.1f}s)"

        # Condition 3: Volumetric Scraping Burst (>15 429s)
        elif count_429 > 15:
            triggered_threat = "SCRAPING_BURST"
            trigger_reason = f"429_RATE_LIMIT_SPIKE ({count_429} in {duration:.1f}s)"

        if triggered_threat and trigger_reason:
            self._last_triggered[client_id] = now
            self._counter += 1
            incident_id = f"INC-{self._counter:03d}"

            event = IncidentEvent(
                incident_id=incident_id,
                client_id=client_id,
                route=endpoint,
                reason=trigger_reason,
                threat_hint=triggered_threat,
                timestamp=now
            )
            # Enqueue non-blocking
            self.queue.put_nowait(event)

    def reset(self):
        """Helper to clear history and cooldowns during testing."""
        self._history.clear()
        self._last_triggered.clear()
