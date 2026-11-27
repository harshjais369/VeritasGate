from typing import Literal, Optional
from pydantic import BaseModel, Field

class RecommendedPolicy(BaseModel):
    action: Literal["UPDATE_RATE_LIMIT", "QUARANTINE_TOKEN", "QUARANTINE_AND_THROTTLE", "MONITOR_ONLY"]
    route_pattern: str
    new_limit_per_min: Optional[int] = Field(default=None, ge=1, le=5000)
    ttl_sec: int = Field(default=900, ge=60, le=86400)

class IncidentAnalysis(BaseModel):
    threat_type: Literal["ID_ENUMERATION", "CREDENTIAL_STUFFING", "SCRAPING_BURST", "ROUTE_PROBING", "UNKNOWN"]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    explanation: str = Field(..., min_length=20, max_length=600)
    recommended_policy: RecommendedPolicy
