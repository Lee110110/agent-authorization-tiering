from __future__ import annotations

import json
from pathlib import Path

import yaml
from pydantic import ValidationError

from aat.exceptions import PolicyValidationError
from aat.models.policy import PolicyDocument
from aat.schema.json_schema import POLICY_SCHEMA


class PolicyLoader:
    def load_from_yaml(self, path: str) -> PolicyDocument:
        data = self._read_yaml(path)
        errors = self.validate_schema(data)
        if errors:
            raise PolicyValidationError(
                f"Schema validation failed: {'; '.join(errors)}"
            )
        return self._construct_policy(data)

    def load_from_json(self, path: str) -> PolicyDocument:
        data = self._read_json(path)
        errors = self.validate_schema(data)
        if errors:
            raise PolicyValidationError(
                f"Schema validation failed: {'; '.join(errors)}"
            )
        return self._construct_policy(data)

    def load_from_dict(self, data: dict) -> PolicyDocument:
        errors = self.validate_schema(data)
        if errors:
            raise PolicyValidationError(
                f"Schema validation failed: {'; '.join(errors)}"
            )
        return self._construct_policy(data)

    def validate_schema(self, data: dict) -> list[str]:
        errors: list[str] = []
        required = ["policy_id", "agent_id", "authorization"]
        for field in required:
            if field not in data:
                errors.append(f"missing required field: {field}")

        auth = data.get("authorization", {})
        if "values" not in auth:
            errors.append("authorization.values is required")

        values = auth.get("values", {})
        if "principles" not in values:
            errors.append("authorization.values.principles is required")
        elif not isinstance(values["principles"], list) or len(values["principles"]) == 0:
            errors.append("authorization.values.principles must be non-empty")

        if "inviolable_floors" not in values:
            errors.append("authorization.values.inviolable_floors is required")

        risk_tier = data.get("risk_tier")
        valid_tier_strings = {
            "L0_INFORMATION", "L1_EXECUTION", "L2_NEGOTIATION",
            "L3_COMMITMENT", "L4_IDENTITY",
        }
        valid_tier_ints = {0, 1, 2, 3, 4}
        if risk_tier is not None and risk_tier not in valid_tier_strings and risk_tier not in valid_tier_ints:
            errors.append(f"invalid risk_tier: {risk_tier}")

        return errors

    def _read_yaml(self, path: str) -> dict:
        try:
            text = Path(path).read_text(encoding="utf-8")
            data = yaml.safe_load(text)
            if not isinstance(data, dict):
                raise PolicyValidationError("YAML root must be a mapping")
            return data
        except yaml.YAMLError as e:
            raise PolicyValidationError(f"YAML parse error: {e}") from e

    def _read_json(self, path: str) -> dict:
        try:
            text = Path(path).read_text(encoding="utf-8")
            data = json.loads(text)
            if not isinstance(data, dict):
                raise PolicyValidationError("JSON root must be an object")
            return data
        except json.JSONDecodeError as e:
            raise PolicyValidationError(f"JSON parse error: {e}") from e

    def _construct_policy(self, data: dict) -> PolicyDocument:
        try:
            return PolicyDocument.model_validate(data)
        except ValidationError as e:
            raise PolicyValidationError(
                f"Policy construction failed: {e}"
            ) from e