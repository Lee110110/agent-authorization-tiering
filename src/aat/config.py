from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta


@dataclass(frozen=True)
class AATConfig:
    default_risk_tier_floor: int = 0
    default_confirmation_floor: int = 0
    yellow_threshold: int = 5
    red_threshold: int = 10
    revocation_window: timedelta = timedelta(minutes=5)
    periodic_attenuation_interval: timedelta = timedelta(hours=1)
    max_delegation_depth: int = 10
    policy_cache_ttl: timedelta = timedelta(minutes=5)