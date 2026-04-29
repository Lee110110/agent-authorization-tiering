from __future__ import annotations

import pytest

from aat.models.authorization import (
    AuthorizationLayer,
    AuthorizationProfile,
    HardBound,
    LayerPrecedence,
    SoftBound,
    ValuesConstraint,
)
from aat.models.circuit_breaker import CircuitBreakerConfig, CircuitBreakerLevel
from aat.models.confirmation import ConfirmationGradient, ConfirmationLevel
from aat.models.dimension import AuthDimension, DataAccessLevel, DimensionConstraint
from aat.models.policy import PolicyDocument
from aat.models.risk import DEFAULT_RISK_POLICIES, RiskTier

from factories import (
    _make_action_request,
    _make_authorization_profile,
    _make_hard_bound,
    _make_policy,
    _make_soft_bound,
    _make_values_constraint,
)


class TestRiskTier:
    def test_ordering(self) -> None:
        assert RiskTier.L4_IDENTITY > RiskTier.L3_COMMITMENT
        assert RiskTier.L3_COMMITMENT > RiskTier.L2_NEGOTIATION
        assert RiskTier.L2_NEGOTIATION > RiskTier.L1_EXECUTION
        assert RiskTier.L1_EXECUTION > RiskTier.L0_INFORMATION

    def test_comparison_operators(self) -> None:
        assert RiskTier.L2_NEGOTIATION >= RiskTier.L2_NEGOTIATION
        assert RiskTier.L1_EXECUTION < RiskTier.L3_COMMITMENT

    def test_default_policies_exist(self) -> None:
        assert len(DEFAULT_RISK_POLICIES) == 5
        for tier in RiskTier:
            assert tier in DEFAULT_RISK_POLICIES


class TestConfirmationLevel:
    def test_ordering(self) -> None:
        assert ConfirmationLevel.CONFIRM_MFA > ConfirmationLevel.CONFIRM
        assert ConfirmationLevel.CONFIRM > ConfirmationLevel.NOTIFY
        assert ConfirmationLevel.NOTIFY > ConfirmationLevel.SILENT

    def test_gradient_defaults(self) -> None:
        g = ConfirmationGradient()
        assert g.l0_floor == ConfirmationLevel.SILENT
        assert g.l4_floor == ConfirmationLevel.CONFIRM_MFA

    def test_floor_for(self) -> None:
        g = ConfirmationGradient()
        assert g.floor_for(0) == ConfirmationLevel.SILENT
        assert g.floor_for(4) == ConfirmationLevel.CONFIRM_MFA


class TestAuthDimension:
    def test_all_six_dimensions(self) -> None:
        dims = {d.value for d in AuthDimension}
        assert dims == {"resource", "scope", "depth", "data", "time", "identity"}


class TestDataAccessLevel:
    def test_ordering(self) -> None:
        assert DataAccessLevel.RAW > DataAccessLevel.IDENTIFIABLE
        assert DataAccessLevel.IDENTIFIABLE > DataAccessLevel.AGGREGATE
        assert DataAccessLevel.NONE < DataAccessLevel.METADATA


class TestDimensionConstraint:
    def test_scope_constraint(self) -> None:
        c = DimensionConstraint(
            dimension=AuthDimension.SCOPE,
            scope_names={"read", "write"},
        )
        assert c.dimension == AuthDimension.SCOPE
        assert "read" in c.scope_names  # type: ignore[operator]

    def test_depth_validation(self) -> None:
        with pytest.raises(ValueError):
            DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=-1)

    def test_time_validation(self) -> None:
        with pytest.raises(ValueError):
            DimensionConstraint(dimension=AuthDimension.TIME, time_window_seconds=-1)


class TestValuesConstraint:
    def test_requires_principles(self) -> None:
        with pytest.raises(ValueError):
            ValuesConstraint(principles=set(), inviolable_floors=ConfirmationGradient())

    def test_valid_creation(self) -> None:
        v = _make_values_constraint()
        assert len(v.principles) >= 1


class TestCircuitBreaker:
    def test_default_config(self) -> None:
        c = CircuitBreakerConfig()
        assert c.yellow_threshold == 5
        assert c.red_threshold == 10

    def test_levels(self) -> None:
        assert CircuitBreakerLevel.GREEN < CircuitBreakerLevel.YELLOW
        assert CircuitBreakerLevel.YELLOW < CircuitBreakerLevel.RED


class TestAuthorizationProfile:
    def test_effective_constraint_scope(self) -> None:
        profile = _make_authorization_profile()
        effective = profile.effective_constraint(AuthDimension.SCOPE)
        assert effective.scope_names is not None
        assert "read" in effective.scope_names
        assert "execute" in effective.scope_names

    def test_effective_constraint_depth(self) -> None:
        profile = _make_authorization_profile()
        effective = profile.effective_constraint(AuthDimension.DEPTH)
        assert effective.max_depth == 3

    def test_precedence_hard_overrides_soft(self) -> None:
        profile = AuthorizationProfile(
            values=_make_values_constraint(),
            hard=HardBound(
                constraints=[
                    DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=2)
                ]
            ),
            soft=SoftBound(
                constraints=[
                    DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=5)
                ]
            ),
        )
        effective = profile.effective_constraint(AuthDimension.DEPTH)
        assert effective.max_depth == 2  # hard wins over soft

    def test_effective_confirmation_floor(self) -> None:
        profile = _make_authorization_profile()
        floor = profile.effective_confirmation_floor(RiskTier.L2_NEGOTIATION)
        assert floor >= ConfirmationLevel.CONFIRM

    def test_inviolable_floor_not_lowered(self) -> None:
        profile = AuthorizationProfile(
            values=ValuesConstraint(
                principles={"test"},
                inviolable_floors=ConfirmationGradient(
                    l2_floor=ConfirmationLevel.CONFIRM,
                ),
            ),
            hard=HardBound(
                confirmation_floors={RiskTier.L2_NEGOTIATION: ConfirmationLevel.SILENT}
            ),
        )
        floor = profile.effective_confirmation_floor(RiskTier.L2_NEGOTIATION)
        assert floor == ConfirmationLevel.CONFIRM  # values floor is inviolable


class TestPolicyDocument:
    def test_valid_creation(self) -> None:
        p = _make_policy()
        assert p.policy_id == "test_policy_001"
        assert p.risk_tier == RiskTier.L1_EXECUTION

    def test_default_values(self) -> None:
        p = PolicyDocument(
            policy_id="minimal",
            agent_id="aat:agent:minimal",
            authorization=_make_authorization_profile(),
        )
        assert p.version == 1
        assert p.delegation_depth == 0


class TestLayerPrecedence:
    def test_values_highest(self) -> None:
        assert LayerPrecedence.VALUES > LayerPrecedence.HARD
        assert LayerPrecedence.HARD > LayerPrecedence.SOFT