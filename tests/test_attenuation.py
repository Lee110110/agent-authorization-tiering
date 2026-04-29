from __future__ import annotations

import pytest

from aat.engine.attenuation import (
    attenuate_confirmation_floor,
    attenuate_dimensions,
    attenuate_policy,
)
from aat.exceptions import DelegationDepthExceeded
from aat.models.authorization import (
    AuthorizationProfile,
    HardBound,
    SoftBound,
    ValuesConstraint,
)
from aat.models.confirmation import ConfirmationGradient, ConfirmationLevel
from aat.models.dimension import AuthDimension, DataAccessLevel, DimensionConstraint
from aat.models.policy import PolicyDocument
from aat.models.risk import RiskTier

from factories import _make_policy


class TestAttenuatePolicy:
    def test_scope_reduction(self) -> None:
        parent = _make_policy(
            authorization=AuthorizationProfile(
                values=ValuesConstraint(
                    principles={"test"},
                    inviolable_floors=ConfirmationGradient(),
                ),
                hard=HardBound(
                    constraints=[
                        DimensionConstraint(
                            dimension=AuthDimension.SCOPE,
                            scope_names={"read", "write", "execute"},
                        )
                    ]
                ),
            ),
            max_delegation_depth=5,
        )
        child = _make_policy(
            policy_id="child_001",
            agent_id="aat:agent:child",
            authorization=AuthorizationProfile(
                values=ValuesConstraint(
                    principles={"test"},
                    inviolable_floors=ConfirmationGradient(),
                ),
                hard=HardBound(
                    constraints=[
                        DimensionConstraint(
                            dimension=AuthDimension.SCOPE,
                            scope_names={"read", "admin"},
                        )
                    ]
                ),
            ),
        )
        result = attenuate_policy(parent, child)
        effective = result.authorization.effective_constraint(AuthDimension.SCOPE)
        assert effective.scope_names == {"read"}  # intersection

    def test_depth_reduction(self) -> None:
        parent = _make_policy(
            authorization=AuthorizationProfile(
                values=ValuesConstraint(
                    principles={"test"},
                    inviolable_floors=ConfirmationGradient(),
                ),
                hard=HardBound(
                    constraints=[
                        DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=5)
                    ]
                ),
            ),
            max_delegation_depth=5,
        )
        child = _make_policy(
            policy_id="child_001",
            agent_id="aat:agent:child",
            authorization=AuthorizationProfile(
                values=ValuesConstraint(
                    principles={"test"},
                    inviolable_floors=ConfirmationGradient(),
                ),
                hard=HardBound(
                    constraints=[
                        DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=3)
                    ]
                ),
            ),
        )
        result = attenuate_policy(parent, child)
        effective = result.authorization.effective_constraint(AuthDimension.DEPTH)
        assert effective.max_depth == 3  # min(5, 3)

    def test_delegation_depth_increments(self) -> None:
        parent = _make_policy(
            delegation_depth=0,
            max_delegation_depth=3,
        )
        child = _make_policy(
            policy_id="child_001",
            agent_id="aat:agent:child",
        )
        result = attenuate_policy(parent, child)
        assert result.delegation_depth == 1
        assert result.max_delegation_depth == 2  # 3 - 1

    def test_delegation_depth_exceeded(self) -> None:
        parent = _make_policy(max_delegation_depth=0)
        child = _make_policy(
            policy_id="child_001",
            agent_id="aat:agent:child",
        )
        with pytest.raises(DelegationDepthExceeded):
            attenuate_policy(parent, child)

    def test_risk_tier_attenuated(self) -> None:
        parent = _make_policy(risk_tier=RiskTier.L2_NEGOTIATION)
        child = _make_policy(
            policy_id="child_001",
            agent_id="aat:agent:child",
            risk_tier=RiskTier.L1_EXECUTION,
        )
        result = attenuate_policy(parent, child)
        assert result.risk_tier == RiskTier.L1_EXECUTION  # min(L2, L1)


class TestAttenuateDimensions:
    def test_numeric_min(self) -> None:
        parent = [
            DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=5)
        ]
        child = [
            DimensionConstraint(dimension=AuthDimension.DEPTH, max_depth=3)
        ]
        result = attenuate_dimensions(parent, child)
        assert len(result) == 1
        assert result[0].max_depth == 3

    def test_scope_intersection(self) -> None:
        parent = [
            DimensionConstraint(
                dimension=AuthDimension.SCOPE,
                scope_names={"read", "write", "execute"},
            )
        ]
        child = [
            DimensionConstraint(
                dimension=AuthDimension.SCOPE,
                scope_names={"read", "admin"},
            )
        ]
        result = attenuate_dimensions(parent, child)
        assert len(result) == 1
        assert result[0].scope_names == {"read"}

    def test_empty_intersection_returns_none(self) -> None:
        parent = [
            DimensionConstraint(
                dimension=AuthDimension.SCOPE,
                scope_names={"read"},
            )
        ]
        child = [
            DimensionConstraint(
                dimension=AuthDimension.SCOPE,
                scope_names={"admin"},
            )
        ]
        result = attenuate_dimensions(parent, child)
        assert len(result) == 0  # empty intersection -> dropped

    def test_data_level_min(self) -> None:
        parent = [
            DimensionConstraint(
                dimension=AuthDimension.DATA,
                data_access_level=DataAccessLevel.IDENTIFIABLE,
            )
        ]
        child = [
            DimensionConstraint(
                dimension=AuthDimension.DATA,
                data_access_level=DataAccessLevel.ANONYMIZED,
            )
        ]
        result = attenuate_dimensions(parent, child)
        assert len(result) == 1
        assert result[0].data_access_level == DataAccessLevel.ANONYMIZED


class TestAttenuateConfirmationFloor:
    def test_floor_only_increases(self) -> None:
        parent = {RiskTier.L1_EXECUTION: ConfirmationLevel.NOTIFY}
        child = {RiskTier.L1_EXECUTION: ConfirmationLevel.SILENT}
        result = attenuate_confirmation_floor(parent, child)
        assert result[RiskTier.L1_EXECUTION] == ConfirmationLevel.NOTIFY

    def test_both_raise(self) -> None:
        parent = {RiskTier.L2_NEGOTIATION: ConfirmationLevel.CONFIRM}
        child = {RiskTier.L2_NEGOTIATION: ConfirmationLevel.CONFIRM_MFA}
        result = attenuate_confirmation_floor(parent, child)
        assert result[RiskTier.L2_NEGOTIATION] == ConfirmationLevel.CONFIRM_MFA

    def test_no_parent_defaults_silent(self) -> None:
        parent: dict = {}
        child = {RiskTier.L0_INFORMATION: ConfirmationLevel.NOTIFY}
        result = attenuate_confirmation_floor(parent, child)
        assert result[RiskTier.L0_INFORMATION] == ConfirmationLevel.NOTIFY