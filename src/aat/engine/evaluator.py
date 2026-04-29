from __future__ import annotations

from datetime import datetime

from aat.config import AATConfig
from aat.exceptions import AuthorizationDenied, CircuitBreakerTripped
from aat.models.authorization import AuthorizationProfile
from aat.models.circuit_breaker import CircuitBreakerConfig, CircuitBreakerLevel, CircuitBreakerState
from aat.models.confirmation import ConfirmationLevel
from aat.models.dimension import AuthDimension
from aat.models.policy import ActionRequest, AuthorizationDecision, DimensionDecision
from aat.models.risk import DEFAULT_RISK_POLICIES, RiskPolicy, RiskTier


TOOL_RISK_MAP: dict[str, RiskTier] = {
    "Read": RiskTier.L0_INFORMATION,
    "Grep": RiskTier.L0_INFORMATION,
    "Glob": RiskTier.L0_INFORMATION,
    "WebSearch": RiskTier.L0_INFORMATION,
    "Write": RiskTier.L1_EXECUTION,
    "Edit": RiskTier.L1_EXECUTION,
    "Bash": RiskTier.L1_EXECUTION,
    "MCP": RiskTier.L2_NEGOTIATION,
    "Payment": RiskTier.L3_COMMITMENT,
    "Identity": RiskTier.L4_IDENTITY,
}


class PolicyEvaluator:
    def __init__(
        self,
        config: AATConfig | None = None,
        risk_policies: dict[RiskTier, RiskPolicy] | None = None,
    ) -> None:
        self._config = config or AATConfig()
        self._risk_policies = risk_policies or DEFAULT_RISK_POLICIES
        self._circuit_state: dict[str, CircuitBreakerState] = {}

    def evaluate(
        self,
        policy: object,
        action: ActionRequest,
    ) -> AuthorizationDecision:
        from aat.models.policy import PolicyDocument

        assert isinstance(policy, PolicyDocument)

        risk_tier = action.risk_tier or self._infer_risk_tier(action.tool_name)

        if policy.authorization.hard.max_risk_tier is not None:
            if risk_tier > policy.authorization.hard.max_risk_tier:
                return AuthorizationDecision(
                    action_id=action.action_id,
                    allowed=False,
                    confirmation_required=ConfirmationLevel.CONFIRM,
                    reason=f"Risk tier {risk_tier.name} exceeds "
                           f"max allowed {policy.authorization.hard.max_risk_tier.name}",
                    violated_layer="hard",
                    risk_tier=risk_tier,
                    timestamp=datetime.now(),
                )

        dimension_results: dict[AuthDimension, DimensionDecision] = {}
        violated_dimensions: set[AuthDimension] = set()
        violated_layer: str | None = None

        for dim in AuthDimension:
            decision = self.evaluate_dimension(
                policy.authorization, dim, action
            )
            dimension_results[dim] = decision
            if not decision.allowed:
                violated_dimensions.add(dim)
                if violated_layer is None:
                    violated_layer = decision.constraint_source

        confirmation = policy.authorization.effective_confirmation_floor(risk_tier)

        allowed = len(violated_dimensions) == 0

        if not allowed:
            confirmation = max(confirmation, ConfirmationLevel.CONFIRM)

        return AuthorizationDecision(
            action_id=action.action_id,
            allowed=allowed,
            confirmation_required=confirmation,
            reason=self._build_reason(violated_dimensions, dimension_results),
            violated_layer=violated_layer,
            violated_dimensions=violated_dimensions,
            risk_tier=risk_tier,
            timestamp=datetime.now(),
        )

    def evaluate_dimension(
        self,
        auth: AuthorizationProfile,
        dimension: AuthDimension,
        action: ActionRequest,
    ) -> DimensionDecision:
        effective = auth.effective_constraint(dimension)
        action_value = action.dimensions.get(dimension)

        if action_value is None:
            return DimensionDecision(
                allowed=True,
                constraint_source="none",
                effective_value=None,
                reason=f"No action value for dimension {dimension.value}",
            )

        if dimension == AuthDimension.DEPTH and effective.max_depth is not None:
            if isinstance(action_value, int) and action_value > effective.max_depth:
                return DimensionDecision(
                    allowed=False,
                    constraint_source="effective",
                    effective_value=effective.max_depth,
                    reason=f"Depth {action_value} exceeds max {effective.max_depth}",
                )

        if dimension == AuthDimension.SCOPE and effective.scope_names is not None:
            if isinstance(action_value, str) and action_value not in effective.scope_names:
                return DimensionDecision(
                    allowed=False,
                    constraint_source="effective",
                    effective_value=effective.scope_names,
                    reason=f"Scope '{action_value}' not in allowed {effective.scope_names}",
                )

        if dimension == AuthDimension.DATA and effective.data_access_level is not None:
            if isinstance(action_value, int) and action_value > effective.data_access_level:
                return DimensionDecision(
                    allowed=False,
                    constraint_source="effective",
                    effective_value=effective.data_access_level,
                    reason=f"Data level {action_value} exceeds max {effective.data_access_level}",
                )

        if dimension == AuthDimension.TIME and effective.time_window_seconds is not None:
            if isinstance(action_value, int) and action_value > effective.time_window_seconds:
                return DimensionDecision(
                    allowed=False,
                    constraint_source="effective",
                    effective_value=effective.time_window_seconds,
                    reason=f"Time window {action_value}s exceeds max {effective.time_window_seconds}s",
                )

        if dimension == AuthDimension.IDENTITY and effective.identity_trust_min is not None:
            if isinstance(action_value, int) and action_value < effective.identity_trust_min:
                return DimensionDecision(
                    allowed=False,
                    constraint_source="effective",
                    effective_value=effective.identity_trust_min,
                    reason=f"Trust level {action_value} below min {effective.identity_trust_min}",
                )

        return DimensionDecision(
            allowed=True,
            constraint_source="effective",
            effective_value=action_value,
            reason="Within bounds",
        )

    def check_circuit_breaker(self, agent_id: str) -> CircuitBreakerLevel:
        state = self._circuit_state.get(agent_id)
        if state is None:
            return CircuitBreakerLevel.GREEN
        return state.current_level

    def record_violation(self, agent_id: str) -> CircuitBreakerLevel:
        state = self._circuit_state.get(agent_id, CircuitBreakerState())
        state.violation_count += 1
        state.last_violation_at = datetime.now().isoformat()

        config_yellow = self._config.yellow_threshold
        config_red = self._config.red_threshold

        if state.violation_count >= config_red:
            state.current_level = CircuitBreakerLevel.RED
            state.activated_at = datetime.now().isoformat()
        elif state.violation_count >= config_yellow:
            state.current_level = CircuitBreakerLevel.YELLOW

        self._circuit_state[agent_id] = state
        return state.current_level

    def _infer_risk_tier(self, tool_name: str) -> RiskTier:
        for key, tier in TOOL_RISK_MAP.items():
            if key.lower() in tool_name.lower():
                return tier
        return RiskTier.L1_EXECUTION

    def _build_reason(
        self,
        violated: set[AuthDimension],
        results: dict[AuthDimension, DimensionDecision],
    ) -> str:
        if not violated:
            return "All dimensions within bounds"
        parts = [results[d].reason for d in violated if d in results]
        return "; ".join(parts)