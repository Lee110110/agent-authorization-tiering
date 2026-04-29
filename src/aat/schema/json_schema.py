from __future__ import annotations

POLICY_SCHEMA: dict = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://aat.dev/schemas/policy-schema.json",
    "title": "AAT Policy Document",
    "type": "object",
    "required": ["policy_id", "agent_id", "authorization"],
    "properties": {
        "policy_id": {"type": "string"},
        "version": {"type": "integer", "minimum": 1, "default": 1},
        "agent_id": {"type": "string"},
        "namespace": {"type": "string", "default": "default"},
        "risk_tier": {
            "type": "string",
            "enum": [
                "L0_INFORMATION", "L1_EXECUTION", "L2_NEGOTIATION",
                "L3_COMMITMENT", "L4_IDENTITY",
            ],
        },
        "delegation_depth": {"type": "integer", "minimum": 0, "default": 0},
        "max_delegation_depth": {"type": "integer", "minimum": 0, "default": 0},
        "authorization": {
            "type": "object",
            "required": ["values"],
            "properties": {
                "values": {
                    "type": "object",
                    "required": ["principles", "inviolable_floors"],
                    "properties": {
                        "principles": {
                            "type": "array",
                            "items": {"type": "string"},
                            "minItems": 1,
                            "uniqueItems": True,
                        },
                        "inviolable_floors": {"type": "object"},
                    },
                },
                "hard": {"type": "object"},
                "soft": {"type": "object"},
            },
        },
        "circuit_breaker": {"type": "object"},
        "issued_at": {"type": "string"},
        "expires_at": {"type": ["string", "null"]},
        "signature": {"type": "string", "default": ""},
    },
}