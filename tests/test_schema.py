from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
import yaml

from aat.exceptions import PolicyValidationError
from aat.schema.loader import PolicyLoader
from aat.models.risk import RiskTier

from factories import _make_policy


class TestPolicyLoader:
    def test_load_from_yaml(self) -> None:
        policy = _make_policy()
        data = policy.model_dump(mode="json")
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", delete=False, encoding="utf-8"
        ) as f:
            yaml.dump(data, f)
            f.flush()
            loader = PolicyLoader()
            loaded = loader.load_from_yaml(f.name)
            assert loaded.policy_id == "test_policy_001"

    def test_load_from_json(self) -> None:
        policy = _make_policy()
        data = policy.model_dump(mode="json")
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(data, f)
            f.flush()
            loader = PolicyLoader()
            loaded = loader.load_from_json(f.name)
            assert loaded.policy_id == "test_policy_001"

    def test_load_from_dict(self) -> None:
        policy = _make_policy()
        data = policy.model_dump(mode="json")
        loader = PolicyLoader()
        loaded = loader.load_from_dict(data)
        assert loaded.policy_id == "test_policy_001"

    def test_missing_required_field(self) -> None:
        loader = PolicyLoader()
        errors = loader.validate_schema({})
        assert len(errors) > 0
        assert any("policy_id" in e for e in errors)

    def test_missing_values_principles(self) -> None:
        data = {
            "policy_id": "test",
            "agent_id": "test",
            "authorization": {
                "values": {
                    "inviolable_floors": {},
                }
            },
        }
        loader = PolicyLoader()
        errors = loader.validate_schema(data)
        assert any("principles" in e for e in errors)

    def test_invalid_risk_tier(self) -> None:
        data = {
            "policy_id": "test",
            "agent_id": "test",
            "authorization": {
                "values": {
                    "principles": ["test"],
                    "inviolable_floors": {},
                }
            },
            "risk_tier": "INVALID",
        }
        loader = PolicyLoader()
        errors = loader.validate_schema(data)
        assert any("risk_tier" in e for e in errors)

    def test_empty_principles_rejected(self) -> None:
        data = {
            "policy_id": "test",
            "agent_id": "test",
            "authorization": {
                "values": {
                    "principles": [],
                    "inviolable_floors": {},
                }
            },
        }
        loader = PolicyLoader()
        errors = loader.validate_schema(data)
        assert any("principles" in e for e in errors)

    def test_valid_policy_no_errors(self) -> None:
        policy = _make_policy()
        data = policy.model_dump(mode="json")
        loader = PolicyLoader()
        errors = loader.validate_schema(data)
        assert len(errors) == 0