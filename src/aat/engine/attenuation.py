from __future__ import annotations

from aat.exceptions import DelegationDepthExceeded
from aat.models.authorization import AuthorizationProfile
from aat.models.confirmation import ConfirmationLevel
from aat.models.dimension import AuthDimension, DimensionConstraint
from aat.models.policy import PolicyDocument
from aat.models.risk import RiskTier


def attenuate_policy(
    parent_policy: PolicyDocument,
    child_requested: PolicyDocument,
) -> PolicyDocument:
    """Compute effective policy for a delegated agent.

    Permissions only decrease, never increase across delegation chains.
    At least one dimension must attenuate.
    """
    if parent_policy.max_delegation_depth <= 0:
        raise DelegationDepthExceeded(
            "Parent policy does not allow further delegation"
        )

    child_depth = parent_policy.delegation_depth + 1
    if child_depth > parent_policy.max_delegation_depth:
        raise DelegationDepthExceeded(
            f"Delegation depth {child_depth} exceeds "
            f"maximum {parent_policy.max_delegation_depth}"
        )

    attenuated_auth = _attenuate_authorization(
        parent_policy.authorization, child_requested.authorization
    )

    child_risk = min(parent_policy.risk_tier, child_requested.risk_tier)

    child_max_delegation = min(
        parent_policy.max_delegation_depth - child_depth,
        child_requested.max_delegation_depth,
    )

    return PolicyDocument(
        policy_id=f"{child_requested.policy_id}:attenuated",
        version=child_requested.version,
        agent_id=child_requested.agent_id,
        namespace=child_requested.namespace,
        authorization=attenuated_auth,
        risk_tier=child_risk,
        delegation_depth=child_depth,
        max_delegation_depth=max(child_max_delegation, 0),
        circuit_breaker_config=parent_policy.circuit_breaker_config,
        issued_at=child_requested.issued_at,
        expires_at=child_requested.expires_at,
    )


def _attenuate_authorization(
    parent: AuthorizationProfile,
    child: AuthorizationProfile,
) -> AuthorizationProfile:
    from aat.models.authorization import (
        HardBound,
        SoftBound,
        ValuesConstraint,
    )

    values = ValuesConstraint(
        principles=parent.values.principles | child.values.principles,
        inviolable_floors=_attenuate_gradient(
            parent.values.inviolable_floors,
            child.values.inviolable_floors,
        ),
    )

    hard_constraints = attenuate_dimensions(
        parent.hard.constraints, child.hard.constraints
    )
    hard_floors = attenuate_confirmation_floor(
        parent.hard.confirmation_floors, child.hard.confirmation_floors
    )
    hard_max_risk = min(
        parent.hard.max_risk_tier or RiskTier.L4_IDENTITY,
        child.hard.max_risk_tier or RiskTier.L4_IDENTITY,
    )
    hard = HardBound(
        constraints=hard_constraints,
        confirmation_floors=hard_floors,
        max_risk_tier=hard_max_risk if hard_max_risk < RiskTier.L4_IDENTITY else None,
    )

    soft_constraints = attenuate_dimensions(
        parent.soft.constraints, child.soft.constraints
    )
    soft_escalation = attenuate_confirmation_floor(
        parent.soft.confirm_escalation, child.soft.confirm_escalation
    )
    soft = SoftBound(
        constraints=soft_constraints,
        confirm_escalation=soft_escalation,
        description=child.soft.description,
    )

    return AuthorizationProfile(values=values, hard=hard, soft=soft)


def attenuate_dimensions(
    parent_constraints: list[DimensionConstraint],
    child_constraints: list[DimensionConstraint],
) -> list[DimensionConstraint]:
    """Intersect dimension constraints between parent and child.

    Numeric values: take minimum (most restrictive).
    Set values: take intersection (narrowest scope).
    """
    parent_map = {c.dimension: c for c in parent_constraints}
    result: list[DimensionConstraint] = []

    for child_c in child_constraints:
        parent_c = parent_map.get(child_c.dimension)
        if parent_c is None:
            continue

        merged = _merge_dimension(parent_c, child_c)
        if merged is not None:
            result.append(merged)

    return result


def attenuate_confirmation_floor(
    parent_floors: dict[RiskTier, ConfirmationLevel],
    child_floors: dict[RiskTier, ConfirmationLevel],
) -> dict[RiskTier, ConfirmationLevel]:
    """Confirmation floors can only increase, never decrease."""
    result: dict[RiskTier, ConfirmationLevel] = {}
    all_tiers = set(parent_floors.keys()) | set(child_floors.keys())
    for tier in all_tiers:
        p = parent_floors.get(tier, ConfirmationLevel.SILENT)
        c = child_floors.get(tier, ConfirmationLevel.SILENT)
        result[tier] = max(p, c)
    return result


def _merge_dimension(
    parent: DimensionConstraint, child: DimensionConstraint
) -> DimensionConstraint | None:
    dim = parent.dimension
    if dim != child.dimension:
        return None

    if dim == AuthDimension.RESOURCE:
        pp = parent.resource_pattern
        cp = child.resource_pattern
        pattern = pp if pp and cp else (pp or cp)
        return DimensionConstraint(
            dimension=dim,
            resource_pattern=pattern,
            conditions={**parent.conditions, **child.conditions},
        )

    if dim == AuthDimension.SCOPE:
        ps = parent.scope_names or set()
        cs = child.scope_names or set()
        intersected = ps & cs
        if not intersected:
            return None
        return DimensionConstraint(
            dimension=dim, scope_names=intersected
        )

    if dim == AuthDimension.DEPTH:
        pd = parent.max_depth
        cd = child.max_depth
        if pd is not None and cd is not None:
            depth = min(pd, cd)
        else:
            depth = pd or cd
        return DimensionConstraint(dimension=dim, max_depth=depth)

    if dim == AuthDimension.DATA:
        pd = parent.data_access_level
        cd = child.data_access_level
        if pd is not None and cd is not None:
            level = min(pd.value, cd.value)
        else:
            level = (pd or cd)
            if level is not None:
                level = level.value
        if level is None:
            return None
        from aat.models.dimension import DataAccessLevel
        return DimensionConstraint(
            dimension=dim, data_access_level=DataAccessLevel(level)
        )

    if dim == AuthDimension.TIME:
        pt = parent.time_window_seconds
        ct = child.time_window_seconds
        if pt is not None and ct is not None:
            window = min(pt, ct)
        else:
            window = pt or ct
        return DimensionConstraint(dimension=dim, time_window_seconds=window)

    if dim == AuthDimension.IDENTITY:
        pi = parent.identity_trust_min
        ci = child.identity_trust_min
        if pi is not None and ci is not None:
            trust = min(pi.value, ci.value)
        else:
            trust = (pi or ci)
            if trust is not None:
                trust = trust.value
        if trust is None:
            return None
        return DimensionConstraint(
            dimension=dim, identity_trust_min=RiskTier(trust)
        )

    return None


def _attenuate_gradient(
    parent: object,
    child: object,
) -> object:
    from aat.models.confirmation import ConfirmationGradient

    if not isinstance(parent, ConfirmationGradient) or not isinstance(
        child, ConfirmationGradient
    ):
        return parent

    floors = attenuate_confirmation_floor(
        {
            RiskTier(i): getattr(parent, f"l{i}_floor")
            for i in range(5)
        },
        {
            RiskTier(i): getattr(child, f"l{i}_floor")
            for i in range(5)
        },
    )

    return ConfirmationGradient(
        l0_floor=floors.get(RiskTier.L0_INFORMATION, ConfirmationLevel.SILENT),
        l1_floor=floors.get(RiskTier.L1_EXECUTION, ConfirmationLevel.NOTIFY),
        l2_floor=floors.get(RiskTier.L2_NEGOTIATION, ConfirmationLevel.CONFIRM),
        l3_floor=floors.get(RiskTier.L3_COMMITMENT, ConfirmationLevel.CONFIRM),
        l4_floor=floors.get(RiskTier.L4_IDENTITY, ConfirmationLevel.CONFIRM_MFA),
    )