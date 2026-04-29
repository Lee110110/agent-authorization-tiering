from __future__ import annotations

import argparse
import json
import sys

from aat.engine.attenuation import attenuate_policy
from aat.models.policy import ActionRequest, PolicyDocument
from aat.schema.loader import PolicyLoader


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="aat",
        description="Agent Authorization Tiering - Harness Engineering Framework",
    )
    sub = parser.add_subparsers(dest="command")

    eval_parser = sub.add_parser("evaluate", help="Evaluate an action against a policy")
    eval_parser.add_argument("--policy", required=True, help="Path to policy YAML/JSON")
    eval_parser.add_argument(
        "--action", required=True, help="Action JSON string or @file"
    )

    validate_parser = sub.add_parser("validate", help="Validate a policy document")
    validate_parser.add_argument("--policy", required=True, help="Path to policy YAML/JSON")

    attenuate_parser = sub.add_parser(
        "attenuate", help="Compute attenuated child policy"
    )
    attenuate_parser.add_argument(
        "--parent", required=True, help="Path to parent policy"
    )
    attenuate_parser.add_argument(
        "--child", required=True, help="Path to child policy"
    )

    args = parser.parse_args()

    if args.command == "evaluate":
        _cmd_evaluate(args)
    elif args.command == "validate":
        _cmd_validate(args)
    elif args.command == "attenuate":
        _cmd_attenuate(args)
    else:
        parser.print_help()
        sys.exit(1)


def _cmd_evaluate(args: argparse.Namespace) -> None:
    from aat.engine.evaluator import PolicyEvaluator
    from aat.engine.harness import HarnessStack

    loader = PolicyLoader()
    policy = _load_policy(loader, args.policy)

    action_str = args.action
    if action_str.startswith("@"):
        with open(action_str[1:], encoding="utf-8") as f:
            action_data = json.load(f)
    else:
        action_data = json.loads(action_str)

    action = ActionRequest.model_validate(action_data)

    evaluator = PolicyEvaluator()
    harness = HarnessStack(evaluator)
    result = harness.run(action, policy)

    print(json.dumps(result.decision.model_dump(mode="json"), indent=2, default=str))


def _cmd_validate(args: argparse.Namespace) -> None:
    loader = PolicyLoader()
    try:
        policy = _load_policy(loader, args.policy)
        print(f"Valid: {policy.policy_id}")
        print(f"  Risk tier: {policy.risk_tier.name}")
        print(f"  Principles: {len(policy.authorization.values.principles)}")
        print(
            f"  Hard constraints: {len(policy.authorization.hard.constraints)}"
        )
        print(
            f"  Soft constraints: {len(policy.authorization.soft.constraints)}"
        )
    except Exception as e:
        print(f"Invalid: {e}", file=sys.stderr)
        sys.exit(1)


def _cmd_attenuate(args: argparse.Namespace) -> None:
    loader = PolicyLoader()
    parent = _load_policy(loader, args.parent)
    child = _load_policy(loader, args.child)

    result = attenuate_policy(parent, child)
    print(json.dumps(result.model_dump(mode="json"), indent=2, default=str))


def _load_policy(loader: PolicyLoader, path: str) -> PolicyDocument:
    if path.endswith(".json"):
        return loader.load_from_json(path)
    return loader.load_from_yaml(path)


if __name__ == "__main__":
    main()