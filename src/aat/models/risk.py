from __future__ import annotations

from enum import IntEnum

from pydantic import BaseModel

from aat.models.confirmation import ConfirmationLevel


class RiskTier(IntEnum):
    L0_INFORMATION = 0
    L1_EXECUTION = 1
    L2_NEGOTIATION = 2
    L3_COMMITMENT = 3
    L4_IDENTITY = 4


class RiskPolicy(BaseModel):
    tier: RiskTier
    confirmation_floor: ConfirmationLevel
    max_scope_depth: int
    max_data_access: int
    max_time_window_seconds: int
    allowed_dimensions: set[str]
    circuit_breaker_threshold: int
    description: str = ""


DEFAULT_RISK_POLICIES: dict[RiskTier, RiskPolicy] = {
    RiskTier.L0_INFORMATION: RiskPolicy(
        tier=RiskTier.L0_INFORMATION,
        confirmation_floor=ConfirmationLevel.SILENT,
        max_scope_depth=1,
        max_data_access=1,
        max_time_window_seconds=0,
        allowed_dimensions={"resource", "scope", "data"},
        circuit_breaker_threshold=50,
        description="Information-tier: read-only, no lasting impact",
    ),
    RiskTier.L1_EXECUTION: RiskPolicy(
        tier=RiskTier.L1_EXECUTION,
        confirmation_floor=ConfirmationLevel.NOTIFY,
        max_scope_depth=2,
        max_data_access=2,
        max_time_window_seconds=86400,
        allowed_dimensions={"resource", "scope", "depth", "data", "time"},
        circuit_breaker_threshold=20,
        description="Execution-tier: reversible, low-impact, rule-defined",
    ),
    RiskTier.L2_NEGOTIATION: RiskPolicy(
        tier=RiskTier.L2_NEGOTIATION,
        confirmation_floor=ConfirmationLevel.CONFIRM,
        max_scope_depth=3,
        max_data_access=3,
        max_time_window_seconds=86400 * 7,
        allowed_dimensions={"resource", "scope", "depth", "data", "time"},
        circuit_breaker_threshold=10,
        description="Negotiation-tier: requires judgment, moderate impact",
    ),
    RiskTier.L3_COMMITMENT: RiskPolicy(
        tier=RiskTier.L3_COMMITMENT,
        confirmation_floor=ConfirmationLevel.CONFIRM,
        max_scope_depth=4,
        max_data_access=4,
        max_time_window_seconds=86400 * 30,
        allowed_dimensions={"resource", "scope", "depth", "data", "time", "identity"},
        circuit_breaker_threshold=5,
        description="Commitment-tier: irreversible, high-impact, long-term binding",
    ),
    RiskTier.L4_IDENTITY: RiskPolicy(
        tier=RiskTier.L4_IDENTITY,
        confirmation_floor=ConfirmationLevel.CONFIRM_MFA,
        max_scope_depth=5,
        max_data_access=5,
        max_time_window_seconds=86400 * 365,
        allowed_dimensions={"resource", "scope", "depth", "data", "time", "identity"},
        circuit_breaker_threshold=3,
        description="Identity-tier: acts on behalf of user with legal consequence",
    ),
}