# AAT Claude Code Integration

## Quick Setup

1. Install AAT as a development dependency:
```bash
cd agent-authorization-tiering
pip install -e ".[dev]"
```

2. Create a policy file at `.claude/aat-policy.local.md`:
```markdown
---
aat_policy: true
enabled: true
---

\`\`\`yaml
policy_id: "my_policy"
agent_id: "aat:agent:local"
authorization:
  values:
    principles:
      - no_unauthenticated_deletion
    inviolable_floors:
      l0_floor: silent
      l1_floor: notify
      l2_floor: confirm
\`\`\`
```

3. Add hooks to `.claude/settings.json`:
```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash|Edit|Write|MultiEdit",
      "hooks": [{
        "type": "command",
        "command": "python /path/to/agent-authorization-tiering/integrations/claude-code/hooks/pre_tool_use.py"
      }]
    }],
    "PostToolUse": [{
      "matcher": "*",
      "hooks": [{
        "type": "command",
        "command": "python /path/to/agent-authorization-tiering/integrations/claude-code/hooks/post_tool_use.py"
      }]
    }]
  }
}
```

## Agent Definitions

Three agent types are provided:

| Agent | Risk Tier | Tools | Use Case |
|---|---|---|---|
| restricted-researcher | L0 | Read, Grep, Glob, Web* | Read-only exploration |
| deployment-agent | L3 | Bash, Edit, Read, Grep, Glob | Production operations |
| orchestrator-agent | L2 | All + Agent | Multi-agent coordination |

## How It Works

The PreToolUse hook intercepts every tool call, loads the applicable AAT policy, and evaluates the action across six dimensions. If the action violates any dimension's constraint, the hook outputs `deny` or `ask` to Claude Code, which then blocks the action or prompts the user for confirmation.

The three-layer precedence (Values > Hard > Soft) is enforced structurally: the merge algorithm always takes the most restrictive value, making it impossible for a lower layer to override a higher layer's constraint.