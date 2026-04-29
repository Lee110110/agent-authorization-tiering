#!/usr/bin/env python3
"""Claude Code PreToolUse hook for AAT authorization.

Reads stdin JSON from Claude Code, evaluates the action against
the applicable AAT policy, and outputs a permission decision.

Usage in .claude/settings.json:
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "Bash|Edit|Write|MultiEdit",
      "hooks": [{
        "type": "command",
        "command": "python integrations/claude-code/hooks/pre_tool_use.py"
      }]
    }]
  }
}
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from aat.cli.hook import run_pre_tool_use

if __name__ == "__main__":
    run_pre_tool_use()