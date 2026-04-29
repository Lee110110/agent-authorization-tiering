from __future__ import annotations

import pytest

from aat.config import AATConfig
from aat.engine.evaluator import PolicyEvaluator
from aat.engine.harness import HarnessStack
from aat.models.authorization import (
    AuthorizationProfile,
    HardBound,
    SoftBound,
    ValuesConstraint,
)
from aat.models.confirmation import ConfirmationGradient, ConfirmationLevel
from aat.models.dimension import AuthDimension, DataAccessLevel, DimensionConstraint
from aat.models.policy import ActionRequest, PolicyDocument
from aat.models.risk import RiskTier

from factories import _make_action_request, _make_authorization_profile, _make_policy


class TestPolicyEvaluator:
    def test_allowed_action(self) -> None:
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Read",
            risk_tier=RiskTier.L0_INFORMATION,
        )
        evaluator = PolicyEvaluator()
        decision = evaluator.evaluate(policy, action)
        assert decision.allowed

    def test_denied_exceeds_max_risk(self) -> None:
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Identity",
            risk_tier=RiskTier.L4_IDENTITY,
        )
        evaluator = PolicyEvaluator()
        decision = evaluator.evaluate(policy, action)
        assert not decision.allowed
        assert decision.violated_layer == "hard"

    def test_scope_denied(self) -> None:
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Bash",
            risk_tier=RiskTier.L1_EXECUTION,
            dimensions={AuthDimension.SCOPE: "admin"},
        )
        evaluator = PolicyEvaluator()
        decision = evaluator.evaluate(policy, action)
        assert AuthDimension.SCOPE in decision.violated_dimensions

    def test_depth_denied(self) -> None:
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Bash",
            risk_tier=RiskTier.L1_EXECUTION,
            dimensions={AuthDimension.DEPTH: 5},
        )
        evaluator = PolicyEvaluator()
        decision = evaluator.evaluate(policy, action)
        assert AuthDimension.DEPTH in decision.violated_dimensions

    def test_confirmation_floor(self) -> None:
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Bash",
            risk_tier=RiskTier.L2_NEGOTIATION,
        )
        evaluator = PolicyEvaluator()
        decision = evaluator.evaluate(policy, action)
        assert decision.confirmation_required >= ConfirmationLevel.CONFIRM


class TestRiskTierInference:
    def test_read_tools(self) -> None:
        evaluator = PolicyEvaluator()
        assert evaluator._infer_risk_tier("Read") == RiskTier.L0_INFORMATION
        assert evaluator._infer_risk_tier("Grep") == RiskTier.L0_INFORMATION

    def test_write_tools(self) -> None:
        evaluator = PolicyEvaluator()
        assert evaluator._infer_risk_tier("Bash") == RiskTier.L1_EXECUTION
        assert evaluator._infer_risk_tier("Edit") == RiskTier.L1_EXECUTION

    def test_unknown_defaults_l1(self) -> None:
        evaluator = PolicyEvaluator()
        assert evaluator._infer_risk_tier("UnknownTool") == RiskTier.L1_EXECUTION


class TestCircuitBreaker:
    def test_initial_state(self) -> None:
        evaluator = PolicyEvaluator()
        level = evaluator.check_circuit_breaker("agent_1")
        assert level == 0  # GREEN

    def test_yellow_escalation(self) -> None:
        config = AATConfig(yellow_threshold=3, red_threshold=6)
        evaluator = PolicyEvaluator(config=config)
        for _ in range(3):
            evaluator.record_violation("agent_1")
        level = evaluator.check_circuit_breaker("agent_1")
        assert level == 1  # YELLOW

    def test_red_escalation(self) -> None:
        config = AATConfig(yellow_threshold=2, red_threshold=4)
        evaluator = PolicyEvaluator(config=config)
        for _ in range(4):
            evaluator.record_violation("agent_1")
        level = evaluator.check_circuit_breaker("agent_1")
        assert level == 2  # RED


class TestHarnessStack:
    def test_full_pipeline_allowed(self) -> None:
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Read",
            risk_tier=RiskTier.L0_INFORMATION,
        )
        evaluator = PolicyEvaluator()
        harness = HarnessStack(evaluator)
        result = harness.run(action, policy)
        assert result.enforcement.allowed
        assert result.decision.allowed

    def test_full_pipeline_denied(self) -> None:
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Identity",
            risk_tier=RiskTier.L4_IDENTITY,
        )
        evaluator = PolicyEvaluator()
        harness = HarnessStack(evaluator)
        result = harness.run(action, policy)
        assert not result.enforcement.allowed
        assert not result.decision.allowed

    def test_interception_infers_risk(self) -> None:
        action = _make_action_request(tool_name="Bash", risk_tier=None)
        evaluator = PolicyEvaluator()
        harness = HarnessStack(evaluator)
        intercepted = harness.intercept(action)
        assert intercepted.risk_tier == RiskTier.L1_EXECUTION

    def test_audit_records_violation(self) -> None:
        from aat.config import AATConfig

        config = AATConfig(yellow_threshold=1, red_threshold=3)
        policy = _make_policy()
        action = _make_action_request(
            tool_name="Identity",
            risk_tier=RiskTier.L4_IDENTITY,
        )
        evaluator = PolicyEvaluator(config=config)
        harness = HarnessStack(evaluator)
        result = harness.run(action, policy)
        assert result.audit is not None
        level = evaluator.check_circuit_breaker("aat:agent:test")
        assert level >= 1  # YELLOW after 1 violation with threshold=1