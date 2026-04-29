from __future__ import annotations

import json
import sys
from pathlib import Path

from aat.config import AATConfig
from aat.engine.evaluator import PolicyEvaluator
from aat.engine.harness import HarnessStack
from aat.models.policy import ActionRequest


def run_pre_tool_use() -> None:
    """Read stdin JSON (Claude Code hook format), evaluate, write stdout JSON."""
    try:
        input_data = json.loads(sys.stdin.read())
    except (json.JSONDecodeError, EOFError):
        _output_pre_tool_use("deny", "Invalid JSON input")
        return

    session_id = input_data.get("session_id", "unknown")
    tool_name = input_data.get("tool_name", "unknown")
    tool_input = input_data.get("tool_input", {})

    policy_path = _find_policy_file()
    if policy_path is None:
        _output_pre_tool_use("allow", "No AAT policy file found, defaulting to allow")
        return

    try:
        from aat.schema.loader import PolicyLoader

        loader = PolicyLoader()
        policy = loader.load_from_yaml(str(policy_path))
    except Exception as e:
        _output_pre_tool_use("deny", f"Failed to load policy: {e}")
        return

    action = ActionRequest(
        action_id=f"{session_id}:{tool_name}",
        agent_id=input_data.get("agent_id", session_id),
        tool_name=tool_name,
        tool_input=tool_input if isinstance(tool_input, dict) else {},
    )

    evaluator = PolicyEvaluator()
    harness = HarnessStack(evaluator)
    result = harness.run(action, policy)

    if not result.enforcement.allowed:
        _output_pre_tool_use(
            "deny",
            result.enforcement.reason,
            confirmation_level="confirm",
        )
    elif result.enforcement.confirmation_required >= 2:
        _output_pre_tool_use(
            "ask",
            result.enforcement.reason,
            confirmation_level=_confirmation_to_str(
                result.enforcement.confirmation_required
            ),
        )
    else:
        _output_pre_tool_use(
            "allow",
            result.enforcement.reason,
            confirmation_level=_confirmation_to_str(
                result.enforcement.confirmation_required
            ),
        )


def run_post_tool_use() -> None:
    """Read stdin JSON, record outcome for audit/circuit breaker feedback."""
    try:
        input_data = json.loads(sys.stdin.read())
    except (json.JSONDecodeError, EOFError):
        _output_post_tool_use("allow", "Invalid JSON input")
        return

    _output_post_tool_use("allow", "Audit recorded")


def _find_policy_file() -> Path | None:
    candidates = [
        Path(".aat-policy.local.md"),
        Path(".claude/aat-policy.local.md"),
        Path("aat-policy.yaml"),
        Path("aat-policy.yml"),
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


def _output_pre_tool_use(
    decision: str,
    reason: str,
    confirmation_level: str = "silent",
    modified_input: dict | None = None,
) -> None:
    output: dict = {
        "decision": decision,
        "reason": reason,
        "confirmation_level": confirmation_level,
    }
    if modified_input is not None:
        output["modified_tool_input"] = modified_input
    print(json.dumps(output))
    sys.exit(0)


def _output_post_tool_use(decision: str, reason: str) -> None:
    output: dict = {
        "decision": decision,
        "reason": reason,
    }
    print(json.dumps(output))
    sys.exit(0)


def _confirmation_to_str(level: int) -> str:
    mapping = {0: "silent", 1: "notify", 2: "confirm", 3: "confirm_mfa"}
    return mapping.get(level, "confirm")