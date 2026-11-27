import time
import fnmatch
import hashlib
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional
import jwt
from fastapi import Request

@dataclass
class PolicyDecision:
    allowed: bool
    status_code: int = 200
    reason: str = "ALLOW"
    client_id: Optional[str] = None
    retry_after: Optional[int] = None

class PolicyDecisionPoint:
    def __init__(self, jwt_secret: str, policy_store):
        self.jwt_secret = jwt_secret
        self.store = policy_store
        # Key: (client_id, route_pattern) -> deque of monotonic timestamps
        self._windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    async def evaluate(self, request: Request, route: str, method: str) -> PolicyDecision:
        # Step 1: Extract & Verify Identity (JWT or Scoped API Key)
        client = await self._authenticate(request)
        if not client:
            return PolicyDecision(False, 401, "Missing or invalid credentials")

        client_id = client["client_id"]

        # Step 2: Check Dynamic Quarantine / Revocation Status
        if client["status"] != "ACTIVE":
            return PolicyDecision(
                False, 403, f"Token status is {client['status']}", client_id=client_id
            )

        # Step 3: Route-Level Least-Privilege RBAC Scope Check
        if not self._scope_permits(client.get("allowed_scopes", []), route, method):
            return PolicyDecision(
                False, 403, "Insufficient scope for requested route", client_id=client_id
            )

        # Step 4: Per-Client Sliding-Window Rate Limit Enforcement
        policy = self.store.get_effective_policy(client_id, route)
        limit = policy.get("rate_limit_per_min", 60)
        pattern = policy.get("route_pattern", route)

        allowed, retry_after = self._check_sliding_window(client_id, pattern, limit)
        if not allowed:
            return PolicyDecision(
                False, 429, "Sliding-window rate limit exceeded",
                client_id=client_id, retry_after=retry_after
            )

        return PolicyDecision(True, 200, "ALLOW", client_id=client_id)

    async def _authenticate(self, request: Request) -> Optional[dict]:
        """
        Extracts credentials from Authorization Bearer JWT or X-API-Key header.
        Validates signature, expiration, and looks up live status in store.
        """
        auth_header = request.headers.get("authorization") or request.headers.get("Authorization")
        api_key_header = request.headers.get("x-api-key") or request.headers.get("X-API-Key")

        # 1. Bearer JWT check
        if auth_header:
            parts = auth_header.strip().split(" ")
            if len(parts) != 2 or parts[0].lower() != "bearer":
                return None
            token = parts[1]
            try:
                payload = jwt.decode(token, self.jwt_secret, algorithms=["HS256"])
                client_id = payload.get("sub") or payload.get("client_id")
                if not client_id:
                    return None

                # Query live client info to respect dynamic quarantine/revocation in DB
                client = self.store.get_client(client_id)
                if not client:
                    return None
                return client
            except (jwt.ExpiredSignatureError, jwt.InvalidTokenError, Exception):
                return None

        # 2. API Key check
        if api_key_header:
            key_hash = hashlib.sha256(api_key_header.strip().encode("utf-8")).hexdigest()
            client = self.store.get_client_by_api_key_hash(key_hash)
            if client:
                return client

        return None

    def _scope_permits(self, allowed_scopes: list[str], route: str, method: str) -> bool:
        """
        Validates least-privilege RBAC scope against route pattern and HTTP method.
        """
        if not allowed_scopes:
            return False

        if "*" in allowed_scopes:
            return True

        action = "read" if method.upper() in ("GET", "HEAD", "OPTIONS") else "write"

        # Determine target resource from route (e.g., /v1/orders/123 -> orders)
        clean_route = route.strip("/")
        parts = clean_route.split("/")
        # Skip API version prefix (e.g., v1) if present
        resource_index = 1 if len(parts) > 1 and parts[0].lower().startswith("v") else 0
        resource = parts[resource_index] if len(parts) > resource_index else ""

        required_exact = f"{action}:{resource}"
        required_wildcard = f"{action}:*"
        resource_wildcard = f"{resource}:*"

        for scope in allowed_scopes:
            if scope == "*" or scope == resource or scope == required_exact or scope == required_wildcard or scope == resource_wildcard:
                return True
            if fnmatch.fnmatch(required_exact, scope) or fnmatch.fnmatch(route, scope):
                return True

        return False

    def _check_sliding_window(self, client_id: str, pattern: str, limit: int) -> tuple[bool, int]:
        """
        Thread/coroutine safe sliding-window log rate limiter using monotonic clock.
        O(1) amortized double-ended queue eviction.
        Returns (allowed: bool, retry_after: int).
        """
        now = time.monotonic()
        dq = self._windows[(client_id, pattern)]
        while dq and (now - dq[0]) > 60.0:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(60.0 - (now - dq[0])))
            return False, retry_after
        dq.append(now)
        return True, 0

    def reset_windows(self):
        """Helper to reset in-memory rate limiting windows (useful in tests)."""
        self._windows.clear()
