from __future__ import annotations

from enum import IntEnum

from pydantic import BaseModel


class CircuitBreakerLevel(IntEnum):
    GREEN = 0
    YELLOW = 1
    RED = 2


class CircuitBreakerConfig(BaseModel):
    yellow_threshold: int = 5
    red_threshold: int = 10
    revocation_window_seconds: int = 300
    periodic_attenuation_seconds: int = 3600


class CircuitBreakerState(BaseModel):
    current_level: CircuitBreakerLevel = CircuitBreakerLevel.GREEN
    violation_count: int = 0
    last_violation_at: str | None = None
    activated_at: str | None = None