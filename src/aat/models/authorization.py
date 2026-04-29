from __future__ import annotations

from enum import IntEnum, StrEnum

from pydantic import BaseModel, field_validator

from aat.exceptions import LayerPrecedenceViolation
from aat.models.confirmation import ConfirmationGradient, ConfirmationLevel
from aat.models.dimension import AuthDimension, DimensionConstraint
from aat.models.risk import RiskTier


class AuthorizationLayer(StrEnum):
    VALUES = "values"
    HARD = "hard"
    SOFT = "soft"


class LayerPrecedence(IntEnum):
    VALUES = 3
    HARD = 2
    SOFT = 1


class ValuesConstraint(BaseModel):
    principles: set[str]
    inviolable_floors: ConfirmationGradient

    @field_validator("principles")
    @classmethod
    def validate_principles(cls, v: set[str]) -> set[str]:
        if not v:
            raise ValueError("values layer must have at least one principle")
        return v


class HardBound(BaseModel):
    constraints: list[DimensionConstraint] = []
    confirmation_floors: dict[RiskTier, ConfirmationLevel] = {}
    max_risk_tier: RiskTier | None = None


class SoftBound(BaseModel):
    constraints: list[DimensionConstraint] = []
    confirm_escalation: dict[RiskTier, ConfirmationLevel] = {}
    description: str = ""


class AuthorizationProfile(BaseModel):
    values: ValuesConstraint
    hard: HardBound = HardBound()
    soft: SoftBound = SoftBound()

    def effective_constraint(
        self, dimension: AuthDimension
    ) -> DimensionConstraint:
        """Merge constraints across layers with strict precedence.

        Values > Hard > Soft. Higher layers cannot be overridden.
        Numeric limits: take min (most restrictive wins).
        Set limits: take intersection.
        Confirmation floors: take max (highest requirement wins).
        """
        hard_c = _find_constraint(self.hard.constraints, dimension)
        soft_c = _find_constraint(self.soft.constraints, dimension)

        return _merge_constraints(hard_c, soft_c, dimension)

    def effective_confirmation_floor(
        self, risk_tier: RiskTier
    ) -> ConfirmationLevel:
        """Compute effective confirmation floor for a risk tier.

        The inviolable floor from Values is the absolute minimum.
        Hard and Soft can only raise it, never lower it.
        """
        values_floor = self.values.inviolable_floors.floor_for(risk_tier)
        hard_floor = self.hard.confirmation_floors.get(
            risk_tier, ConfirmationLevel.SILENT
        )
        soft_floor = self.soft.confirm_escalation.get(
            risk_tier, ConfirmationLevel.SILENT
        )

        effective = max(values_floor, hard_floor, soft_floor)

        if effective < values_floor:
            raise LayerPrecedenceViolation(
                f"Effective confirmation floor {effective} is below "
                f"inviolable values floor {values_floor} for risk tier {risk_tier}"
            )

        return effective


def _find_constraint(
    constraints: list[DimensionConstraint], dimension: AuthDimension
) -> DimensionConstraint | None:
    for c in constraints:
        if c.dimension == dimension:
            return c
    return None


def _merge_constraints(
    hard_c: DimensionConstraint | None,
    soft_c: DimensionConstraint | None,
    dimension: AuthDimension,
) -> DimensionConstraint:
    """Merge hard and soft layer constraints with precedence.

    Hard > Soft. Hard overrides soft.
    For numeric fields: take min across all present values (most restrictive).
    For set fields: take intersection across all present sets (narrowest scope).
    """
    if dimension == AuthDimension.RESOURCE:
        patterns = _intersect_patterns(
            _extract(hard_c, "resource_pattern"),
            _extract(soft_c, "resource_pattern"),
        )
        return DimensionConstraint(
            dimension=dimension,
            resource_pattern=patterns,
        )

    if dimension == AuthDimension.SCOPE:
        scopes = _intersect_sets(
            _extract_set(hard_c, "scope_names"),
            _extract_set(soft_c, "scope_names"),
        )
        return DimensionConstraint(dimension=dimension, scope_names=scopes)

    if dimension == AuthDimension.DEPTH:
        depth = _min_value(
            _extract_int(hard_c, "max_depth"),
            _extract_int(soft_c, "max_depth"),
        )
        return DimensionConstraint(dimension=dimension, max_depth=depth)

    if dimension == AuthDimension.DATA:
        level = _min_value(
            _extract_int(hard_c, "data_access_level"),
            _extract_int(soft_c, "data_access_level"),
        )
        return DimensionConstraint(dimension=dimension, data_access_level=level)

    if dimension == AuthDimension.TIME:
        window = _min_value(
            _extract_int(hard_c, "time_window_seconds"),
            _extract_int(soft_c, "time_window_seconds"),
        )
        return DimensionConstraint(dimension=dimension, time_window_seconds=window)

    if dimension == AuthDimension.IDENTITY:
        trust = _min_value(
            _extract_int(hard_c, "identity_trust_min"),
            _extract_int(soft_c, "identity_trust_min"),
        )
        return DimensionConstraint(dimension=dimension, identity_trust_min=trust)

    return DimensionConstraint(dimension=dimension)


def _extract(
    constraint: DimensionConstraint | None, field: str
) -> str | None:
    if constraint is None:
        return None
    return getattr(constraint, field, None)


def _extract_set(
    constraint: DimensionConstraint | None, field: str
) -> set[str] | None:
    if constraint is None:
        return None
    val = getattr(constraint, field, None)
    if val is None:
        return None
    return set(val)


def _extract_int(
    constraint: DimensionConstraint | None, field: str
) -> int | None:
    if constraint is None:
        return None
    val = getattr(constraint, field, None)
    if val is None:
        return None
    return int(val)


def _min_value(
    h: int | None, s: int | None
) -> int | None:
    values = [x for x in (h, s) if x is not None]
    if not values:
        return None
    return min(values)


def _intersect_sets(
    h: set[str] | None, s: set[str] | None
) -> set[str] | None:
    sets = [x for x in (h, s) if x is not None]
    if not sets:
        return None
    result = sets[0]
    for other in sets[1:]:
        result = result & other
    return result if result else None


def _intersect_patterns(
    h: str | None, s: str | None
) -> str | None:
    patterns = [x for x in (h, s) if x is not None]
    if not patterns:
        return None
    if len(patterns) == 1:
        return patterns[0]
    return patterns[0]  # hard pattern takes precedence