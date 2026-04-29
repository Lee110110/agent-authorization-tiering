from __future__ import annotations

from enum import IntEnum, StrEnum

from pydantic import BaseModel, field_validator

from aat.models.risk import RiskTier


class AuthDimension(StrEnum):
    RESOURCE = "resource"
    SCOPE = "scope"
    DEPTH = "depth"
    DATA = "data"
    TIME = "time"
    IDENTITY = "identity"


class DataAccessLevel(IntEnum):
    NONE = 0
    METADATA = 1
    ANONYMIZED = 2
    AGGREGATE = 3
    IDENTIFIABLE = 4
    RAW = 5


class DimensionConstraint(BaseModel):
    dimension: AuthDimension
    resource_pattern: str | None = None
    scope_names: set[str] | None = None
    max_depth: int | None = None
    data_access_level: DataAccessLevel | None = None
    time_window_seconds: int | None = None
    identity_trust_min: RiskTier | None = None
    conditions: dict[str, str] = {}

    @field_validator("max_depth")
    @classmethod
    def validate_max_depth(cls, v: int | None) -> int | None:
        if v is not None and v < 0:
            raise ValueError("max_depth must be non-negative")
        return v

    @field_validator("time_window_seconds")
    @classmethod
    def validate_time_window(cls, v: int | None) -> int | None:
        if v is not None and v < 0:
            raise ValueError("time_window_seconds must be non-negative")
        return v