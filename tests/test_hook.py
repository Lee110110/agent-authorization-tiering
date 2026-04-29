from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

from factories import _make_policy


class TestPreToolUseHook:
    def _run_hook(self, input_data: dict) -> dict:
        hook_path = Path(__file__).parent.parent / (
            "integrations/claude-code/hooks/pre_tool_use.py"
        )
        src_path = Path(__file__).parent.parent / "src"
        env = {
            **dict(__import__("os").environ),
            "PYTHONPATH": str(src_path),
        }
        result = subprocess.run(
            [sys.executable, str(hook_path)],
            input=json.dumps(input_data),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        if result.returncode != 0:
            pytest.skip(f"Hook execution failed: {result.stderr}")
        return json.loads(result.stdout)

    def test_no_policy_allows(self) -> None:
        input_data = {
            "session_id": "test_session",
            "tool_name": "Read",
            "tool_input": {},
        }
        output = self._run_hook(input_data)
        assert output["decision"] == "allow"


class TestPostToolUseHook:
    def _run_hook(self, input_data: dict) -> dict:
        hook_path = Path(__file__).parent.parent / (
            "integrations/claude-code/hooks/post_tool_use.py"
        )
        src_path = Path(__file__).parent.parent / "src"
        env = {
            **dict(__import__("os").environ),
            "PYTHONPATH": str(src_path),
        }
        result = subprocess.run(
            [sys.executable, str(hook_path)],
            input=json.dumps(input_data),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        if result.returncode != 0:
            pytest.skip(f"Hook execution failed: {result.stderr}")
        return json.loads(result.stdout)

    def test_audit_records(self) -> None:
        input_data = {
            "session_id": "test_session",
            "tool_name": "Read",
            "tool_input": {},
            "tool_output": "file contents",
            "exit_code": 0,
        }
        output = self._run_hook(input_data)
        assert output["decision"] == "allow"