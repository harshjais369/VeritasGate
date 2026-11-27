import asyncio
import json
import logging
from typing import Optional
from llm_explainer.schemas import IncidentAnalysis, RecommendedPolicy

logger = logging.getLogger("veritasgate.llm_worker")

class AsyncLLMExplainerWorker:
    def __init__(self, queue: asyncio.Queue, store, llm_client):
        self.queue = queue
        self.store = store
        self.llm_client = llm_client
        self._running = False
        self._task: Optional[asyncio.Task] = None

    def start(self):
        if not self._running:
            self._running = True
            self._task = asyncio.create_task(self.run_forever())

    async def stop(self):
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def run_forever(self):
        logger.info("Async LLM Explainer Worker started")
        while self._running:
            try:
                event = await self.queue.get()
            except asyncio.CancelledError:
                break

            try:
                # 1. Fetch last 50 sanitized metadata rows (0 PII, 0 raw tokens)
                recent_logs = self.store.get_sanitized_window(event.client_id, limit=50)
                active_policy = self.store.get_effective_policy(event.client_id, event.route)

                # 2. Analyze using LLM with deterministic fallback
                analysis = await self._analyze_with_fallback(event, recent_logs, active_policy)

                # 3. Persist incident to SQLite WAL store
                self.store.save_incident(
                    incident_id=event.incident_id,
                    client_id=event.client_id,
                    trigger_reason=event.reason,
                    analysis=analysis
                )
                logger.info(f"Persisted Incident {event.incident_id} [{analysis.threat_type}] for client {event.client_id}")
            except Exception as e:
                logger.error(f"Error processing incident event {event.incident_id}: {e}", exc_info=True)
            finally:
                self.queue.task_done()

    def _build_structured_prompt(self, event, logs: list[dict], policy: dict) -> str:
        """
        Constructs a sanitized, PII-stripped prompt with aggregated behavioral statistics.
        """
        status_counts = {}
        unique_paths = set()
        for log in logs:
            st = str(log.get("status_code", 0))
            status_counts[st] = status_counts.get(st, 0) + 1
            unique_paths.add(log.get("endpoint", ""))

        sanitized_summary = {
            "client_id": event.client_id,
            "trigger_reason": event.reason,
            "threat_hint": getattr(event, "threat_hint", "UNKNOWN"),
            "current_policy": {
                "route_pattern": policy.get("route_pattern", event.route),
                "rate_limit_per_min": policy.get("rate_limit_per_min", 60),
                "burst_threshold": policy.get("burst_threshold", 10),
            },
            "window_stats": {
                "total_reqs": len(logs),
                "status_counts": status_counts,
                "unique_paths_count": len(unique_paths),
                "sample_paths": list(unique_paths)[:5],
            }
        }

        return (
            "You are a Zero-Trust API Gateway Security Analyst. "
            "Analyze the following sanitized API request telemetry metadata. "
            "Identify the threat pattern, assign severity and confidence, write a concise explanation, "
            "and recommend a policy modification action.\n\n"
            f"SANITIZED_TELEMETRY:\n{json.dumps(sanitized_summary, indent=2)}\n\n"
            "Return strictly a JSON object matching the IncidentAnalysis schema."
        )

    async def _analyze_with_fallback(self, event, logs: list[dict], policy: dict) -> IncidentAnalysis:
        prompt = self._build_structured_prompt(event, logs, policy)
        try:
            raw_json = await asyncio.wait_for(
                self.llm_client.generate_structured_json(prompt, schema=IncidentAnalysis),
                timeout=6.0
            )
            return IncidentAnalysis.model_validate_json(raw_json)
        except Exception as exc:
            logger.warning(f"LLM API unavailable or timed out ({exc}). Engaging deterministic fallback engine.")
            return self._deterministic_fallback(event, logs, policy)

    def _deterministic_fallback(self, event, logs: list[dict], policy: dict) -> IncidentAnalysis:
        threat_hint = getattr(event, "threat_hint", None)
        if not threat_hint:
            if "429" in event.reason:
                threat_hint = "SCRAPING_BURST"
            elif "401" in event.reason:
                threat_hint = "CREDENTIAL_STUFFING"
            elif "403" in event.reason or "404" in event.reason:
                threat_hint = "ID_ENUMERATION"
            else:
                threat_hint = "UNKNOWN"

        route_pat = policy.get("route_pattern", event.route)
        current_limit = policy.get("rate_limit_per_min", 60)

        if threat_hint == "ID_ENUMERATION":
            return IncidentAnalysis(
                threat_type="ID_ENUMERATION",
                severity="CRITICAL",
                confidence=0.96,
                explanation=(
                    f"Client {event.client_id} triggered '{event.reason}' across {len(logs)} recent requests on {event.route}. "
                    "Rapid sequential object access pattern strongly indicates automated Broken Object Level Authorization (BOLA) enumeration."
                ),
                recommended_policy=RecommendedPolicy(
                    action="QUARANTINE_AND_THROTTLE",
                    route_pattern=route_pat,
                    new_limit_per_min=10,
                    ttl_sec=900,
                )
            )
        elif threat_hint == "CREDENTIAL_STUFFING":
            return IncidentAnalysis(
                threat_type="CREDENTIAL_STUFFING",
                severity="CRITICAL",
                confidence=0.92,
                explanation=(
                    f"Client {event.client_id} triggered '{event.reason}' with sustained 401 Unauthorized responses. "
                    "High frequency of invalid authentication attempts signifies credential stuffing or token replay abuse."
                ),
                recommended_policy=RecommendedPolicy(
                    action="QUARANTINE_TOKEN",
                    route_pattern=route_pat,
                    new_limit_per_min=5,
                    ttl_sec=1800,
                )
            )
        elif threat_hint == "SCRAPING_BURST":
            new_lim = max(5, current_limit // 3)
            return IncidentAnalysis(
                threat_type="SCRAPING_BURST",
                severity="HIGH",
                confidence=0.88,
                explanation=(
                    f"Client {event.client_id} exceeded sliding-window rate limits triggering '{event.reason}'. "
                    f"Volumetric burst detected on {event.route}; recommending quota reduction from {current_limit} to {new_lim} req/min."
                ),
                recommended_policy=RecommendedPolicy(
                    action="UPDATE_RATE_LIMIT",
                    route_pattern=route_pat,
                    new_limit_per_min=new_lim,
                    ttl_sec=900,
                )
            )
        else:
            return IncidentAnalysis(
                threat_type="ROUTE_PROBING",
                severity="MEDIUM",
                confidence=0.75,
                explanation=(
                    f"Client {event.client_id} triggered anomaly condition '{event.reason}' on route {event.route} across {len(logs)} requests."
                ),
                recommended_policy=RecommendedPolicy(
                    action="UPDATE_RATE_LIMIT",
                    route_pattern=route_pat,
                    new_limit_per_min=max(5, current_limit // 2),
                    ttl_sec=900,
                )
            )
