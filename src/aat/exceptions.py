from __future__ import annotations


class AATError(Exception):
    """Base exception for AAT."""


class PolicyValidationError(AATError):
    """Policy document failed schema validation."""


class AuthorizationDenied(AATError):
    """Action denied by policy evaluation."""


class ConfirmationRequired(AATError):
    """Action requires user confirmation before execution."""


class CircuitBreakerTripped(AATError):
    """Circuit breaker reached RED level."""


class DelegationDepthExceeded(AATError):
    """Delegation chain exceeds maximum depth."""


class LayerPrecedenceViolation(AATError):
    """Lower layer attempted to override higher layer constraint."""