#!/usr/bin/env python3
"""Load AAT policy from .local.md files (hookify pattern).

Reads .claude/aat-policy.local.md and extracts a YAML policy block
embedded in the markdown body.

Expected format:
---
aat_policy: true
enabled: true
---

```yaml
policy_id: "my_policy"
agent_id: "aat:agent:xxx"
authorization:
  values:
    principles:
      - no_unauthenticated_deletion
    inviolable_floors:
      l0_floor: silent
      l1_floor: notify
```
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml


def load_policy_from_local_md(path: str) -> dict | None:
    text = Path(path).read_text(encoding="utf-8")

    parts = text.split("---")
    if len(parts) < 3:
        return None

    try:
        frontmatter = yaml.safe_load(parts[1])
    except yaml.YAMLError:
        return None

    if not isinstance(frontmatter, dict):
        return None
    if not frontmatter.get("aat_policy"):
        return None
    if not frontmatter.get("enabled", True):
        return None

    yaml_match = re.search(r"```ya?ml\s*\n(.*?)```", text, re.DOTALL)
    if yaml_match is None:
        return None

    try:
        policy_data = yaml.safe_load(yaml_match.group(1))
    except yaml.YAMLError:
        return None

    return policy_data if isinstance(policy_data, dict) else None


def find_policy_file() -> Path | None:
    candidates = [
        Path(".claude/aat-policy.local.md"),
        Path("aat-policy.local.md"),
        Path("aat-policy.yaml"),
    ]
    for p in candidates:
        if p.exists():
            return p
    return None


if __name__ == "__main__":
    p = find_policy_file()
    if p:
        data = load_policy_from_local_md(str(p))
        if data:
            import json
            print(json.dumps(data, indent=2))
        else:
            print("No valid policy found in file", file=__import__("sys").stderr)
    else:
        print("No AAT policy file found", file=__import__("sys").stderr)