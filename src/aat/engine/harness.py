from __future__ import annotations

from pydantic import BaseModel

from aat.engine.evaluator import PolicyEvaluator
from aat.models.confirmation import ConfirmationLevel
from aat.models.policy import (
    ActionRequest,
    AuditRecord,
    AuthorizationDecision,
    EnforcementResult,
    PolicyDocument,
)


class HarnessStack:
    """Five-layer interception pipeline.

    Agent Behavior -> Interception -> Policy Evaluation
    -> Enforcement Gate -> Action Execution -> Audit & Feedback
    """

    def __init__(self, evaluator: PolicyEvaluator) -> None:
        self._evaluator = evaluator

    def intercept(self, action: ActionRequest) -> ActionRequest:
        """Layer 2: Interception - normalize and enrich the action request."""
        if action.risk_tier is None:
            inferred = self._evaluator._infer_risk_tier(action.tool_name)
            action = ActionRequest(
                action_id=action.action_id,
                agent_id=action.agent_id,
                tool_name=action.tool_name,
                tool_input=action.tool_input,
                risk_tier=inferred,
                dimensions=action.dimensions,
                delegation_chain=action.delegation_chain,
            )
        return action

    def evaluate(
        self, action: ActionRequest, policy: PolicyDocument
    ) -> AuthorizationDecision:
        """Layer 3: Policy Evaluation - check all dimensions against policy."""
        return self._evaluator.evaluate(policy, action)

    def enforce(
        self, decision: AuthorizationDecision
    ) -> EnforcementResult:
        """Layer 4: Enforcement Gate - apply confirmation escalation."""
        if not decision.allowed:
            return EnforcementResult(
                allowed=False,
                confirmation_required=ConfirmationLevel.CONFIRM,
                mfa_required=False,
                reason=decision.reason,
            )

        mfa = decision.confirmation_required == ConfirmationLevel.CONFIRM_MFA

        return EnforcementResult(
            allowed=True,
            confirmation_required=decision.confirmation_required,
            mfa_required=mfa,
            reason=decision.reason,
        )

    def audit(
        self,
        action: ActionRequest,
        decision: AuthorizationDecision,
        enforcement: EnforcementResult,
        outcome: str = "",
    ) -> AuditRecord:
        """Layer 6: Audit & Feedback - record for circuit breaker tracking."""
        if not decision.allowed:
            self._evaluator.record_violation(action.agent_id)

        return AuditRecord(
            action_id=action.action_id,
            agent_id=action.agent_id,
            decision=decision,
            enforcement=enforcement,
            outcome=outcome,
        )

    def run(
        self,
        action: ActionRequest,
        policy: PolicyDocument,
    ) -> HarnessResult:
        """Execute the full harness pipeline."""
        intercepted = self.intercept(action)
        decision = self.evaluate(intercepted, policy)
        enforcement = self.enforce(decision)
        audit = self.audit(intercepted, decision, enforcement)

        return HarnessResult(
            action=intercepted,
            decision=decision,
            enforcement=enforcement,
            audit=audit,
        )


class HarnessResult(BaseModel):
    action: ActionRequest
    decision: AuthorizationDecision
    enforcement: EnforcementResult
    audit: AuditRecord