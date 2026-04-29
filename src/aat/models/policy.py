from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from aat.models.authorization import AuthorizationProfile
from aat.models.circuit_breaker import CircuitBreakerConfig, CircuitBreakerLevel
from aat.models.confirmation import ConfirmationLevel
from aat.models.dimension import AuthDimension
from aat.models.risk import RiskTier


class ActionRequest(BaseModel):
    action_id: str
    agent_id: str
    tool_name: str
    tool_input: dict[str, object] = {}
    risk_tier: RiskTier | None = None
    dimensions: dict[AuthDimension, object] = {}
    delegation_chain: list[str] = []


class DimensionDecision(BaseModel):
    allowed: bool
    constraint_source: str
    effective_value: object = None
    reason: str = ""


class AuthorizationDecision(BaseModel):
    decision_id: str = Field(default_factory=lambda: "")
    action_id: str
    allowed: bool
    confirmation_required: ConfirmationLevel = ConfirmationLevel.SILENT
    reason: str = ""
    violated_layer: str | None = None
    violated_dimensions: set[AuthDimension] = set()
    risk_tier: RiskTier = RiskTier.L0_INFORMATION
    circuit_breaker_level: CircuitBreakerLevel = CircuitBreakerLevel.GREEN
    timestamp: datetime = Field(default_factory=datetime.now)


class EnforcementResult(BaseModel):
    allowed: bool
    confirmation_required: ConfirmationLevel
    mfa_required: bool = False
    modified_input: dict[str, object] | None = None
    reason: str = ""


class AuditRecord(BaseModel):
    action_id: str
    agent_id: str
    decision: AuthorizationDecision
    enforcement: EnforcementResult
    outcome: str = ""
    outcome_risk_assessment: str = ""


class PolicyDocument(BaseModel):
    policy_id: str
    version: int = 1
    agent_id: str
    namespace: str = "default"
    authorization: AuthorizationProfile
    risk_tier: RiskTier = RiskTier.L1_EXECUTION
    delegation_depth: int = 0
    max_delegation_depth: int = 0
    circuit_breaker_config: CircuitBreakerConfig | None = None
    issued_at: datetime = Field(default_factory=datetime.now)
    expires_at: datetime | None = None
    signature: str = ""