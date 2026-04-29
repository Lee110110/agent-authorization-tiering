# Agent Authorization Tiering (AAT)

Harness Engineering-based authorization tiering framework for AI agents.

## Core Concept

**Scaffold trusts the Agent; Harness verifies the Agent.**

Every agent action must pass through a five-layer harness stack before execution:

```
Agent Behavior → Interception → Policy Evaluation → Enforcement Gate → Execution → Audit
```

## Three-Layer Authorization

| Layer | Nature | Override Rule |
|---|---|---|
| **Values** | Immutable principles | Cannot be overridden by any lower layer |
| **Hard Bounds** | Formal numeric/pattern limits | Overrides soft bounds, cannot override values |
| **Soft Bounds** | Semantic constraints with escalation | Can only strengthen, never weaken |

Precedence: **Values > Hard > Soft**

## Six Authorization Dimensions

| Dimension | Controls | Example |
|---|---|---|
| Resource | What resources can be consumed | `resource_pattern: "src/*"` |
| Scope | What domains can be accessed | `scope_names: ["read", "execute"]` |
| Depth | How deep decisions can go | `max_depth: 3` |
| Data | What data sensitivity is allowed | `data_access_level: AGGREGATE` |
| Time | How long actions can span | `time_window_seconds: 3600` |
| Identity | What identity scope is permitted | `identity_trust_min: L1` |

## Risk Tiers

| Tier | Level | Default Confirmation |
|---|---|---|
| L0 | Information (read-only) | Silent |
| L1 | Execution (reversible) | Notify |
| L2 | Negotiation (judgment needed) | Confirm |
| L3 | Commitment (irreversible) | Confirm |
| L4 | Identity (legal consequence) | Confirm + MFA |

## Quick Start

```bash
pip install -e ".[dev]"

# Validate a policy
python -m aat.cli.main validate --policy examples/minimal-policy.yaml

# Evaluate an action
python -m aat.cli.main evaluate \
  --policy examples/minimal-policy.yaml \
  --action '{"action_id":"a1","agent_id":"test","tool_name":"Read","tool_input":{}}'

# Compute delegated policy
python -m aat.cli.main attenuate \
  --parent examples/example-policy.yaml \
  --child examples/minimal-policy.yaml
```

## Claude Code Integration

See [integrations/claude-code/README.md](integrations/claude-code/README.md) for setup instructions.

## Architecture

```
src/aat/
├── models/          # Pydantic v2 data models
│   ├── risk.py      # RiskTier IntEnum + RiskPolicy
│   ├── confirmation.py  # ConfirmationLevel + Gradient
│   ├── dimension.py # AuthDimension + DimensionConstraint
│   ├── circuit_breaker.py
│   ├── authorization.py  # Three-layer expression (Values/Hard/Soft)
│   └── policy.py    # PolicyDocument + ActionRequest + Decision
├── engine/
│   ├── evaluator.py # PolicyEvaluator - core evaluation
│   ├── harness.py   # HarnessStack - five-layer pipeline
│   └── attenuation.py  # Delegation attenuation
├── schema/
│   ├── loader.py    # YAML/JSON loading + validation
│   └── json_schema.py
└── cli/
    ├── hook.py      # stdin/stdout for Claude Code hooks
    └── main.py      # CLI entry point
```

## License

MIT