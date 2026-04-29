from __future__ import annotations

from aat.models.authorization import (
    AuthorizationProfile,
    HardBound,
    SoftBound,
    ValuesConstraint,
)
from aat.models.circuit_breaker import CircuitBreakerConfig
from aat.models.confirmation import ConfirmationGradient, ConfirmationLevel
from aat.models.dimension import AuthDimension, DataAccessLevel, DimensionConstraint
from aat.models.policy import ActionRequest, PolicyDocument
from aat.models.risk import RiskTier


def _make_values_constraint(**overrides: object) -> ValuesConstraint:
    defaults = dict(
        principles={"no_unauthenticated_deletion", "human_review_required"},
        inviolable_floors=ConfirmationGradient(),
    )
    defaults.update(overrides)
    return ValuesConstraint(**defaults)  # type: ignore[arg-type]


def _make_hard_bound(**overrides: object) -> HardBound:
    defaults = dict(
        constraints=[
            DimensionConstraint(
                dimension=AuthDimension.SCOPE,
                scope_names={"read", "execute"},
            ),
            DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=3),
            DimensionConstraint(
                dimension=AuthDimension.DATA,
                data_access_level=DataAccessLevel.AGGREGATE,
            ),
        ],
        confirmation_floors={RiskTier.L2_NEGOTIATION: ConfirmationLevel.CONFIRM},
        max_risk_tier=RiskTier.L3_COMMITMENT,
    )
    defaults.update(overrides)
    return HardBound(**defaults)  # type: ignore[arg-type]


def _make_soft_bound(**overrides: object) -> SoftBound:
    defaults = dict(
        constraints=[
            DimensionConstraint(
                dimension=AuthDimension.SCOPE,
                scope_names={"read", "execute", "write"},
            ),
        ],
        confirm_escalation={RiskTier.L1_EXECUTION: ConfirmationLevel.NOTIFY},
        description="Default soft bounds",
    )
    defaults.update(overrides)
    return SoftBound(**overrides)  # type: ignore[arg-type]


def _make_authorization_profile(**overrides: object) -> AuthorizationProfile:
    defaults = dict(
        values=_make_values_constraint(),
        hard=_make_hard_bound(),
        soft=_make_soft_bound(),
    )
    defaults.update(overrides)
    return AuthorizationProfile(**defaults)  # type: ignore[arg-type]


def _make_policy(**overrides: object) -> PolicyDocument:
    defaults = dict(
        policy_id="test_policy_001",
        agent_id="aat:agent:test",
        namespace="test",
        authorization=_make_authorization_profile(),
        risk_tier=RiskTier.L1_EXECUTION,
        delegation_depth=0,
        max_delegation_depth=3,
        circuit_breaker_config=CircuitBreakerConfig(),
    )
    defaults.update(overrides)
    return PolicyDocument(**defaults)  # type: ignore[arg-type]


def _make_action_request(**overrides: object) -> ActionRequest:
    defaults = dict(
        action_id="action_001",
        agent_id="aat:agent:test",
        tool_name="Read",
        tool_input={},
        risk_tier=RiskTier.L0_INFORMATION,
        dimensions={},
        delegation_chain=[],
    )
    defaults.update(overrides)
    return ActionRequest(**defaults)  # type: ignore[arg-type]