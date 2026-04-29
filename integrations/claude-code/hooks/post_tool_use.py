#!/usr/bin/env python3
"""Claude Code PostToolUse hook for AAT audit.

Records action outcomes for circuit breaker feedback.

Usage in .claude/settings.json:
{
  "hooks": {
    "PostToolUse": [{
      "matcher": "*",
      "hooks": [{
        "type": "command",
        "command": "python integrations/claude-code/hooks/post_tool_use.py"
      }]
    }]
  }
}
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from aat.cli.hook import run_post_tool_use

if __name__ == "__main__":
    run_post_tool_use()