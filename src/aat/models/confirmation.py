from __future__ import annotations

from enum import IntEnum

from pydantic import BaseModel


class ConfirmationLevel(IntEnum):
    SILENT = 0
    NOTIFY = 1
    CONFIRM = 2
    CONFIRM_MFA = 3


class ConfirmationGradient(BaseModel):
    l0_floor: ConfirmationLevel = ConfirmationLevel.SILENT
    l1_floor: ConfirmationLevel = ConfirmationLevel.NOTIFY
    l2_floor: ConfirmationLevel = ConfirmationLevel.CONFIRM
    l3_floor: ConfirmationLevel = ConfirmationLevel.CONFIRM
    l4_floor: ConfirmationLevel = ConfirmationLevel.CONFIRM_MFA

    def floor_for(self, risk_tier_value: int) -> ConfirmationLevel:
        floors = {
            0: self.l0_floor,
            1: self.l1_floor,
            2: self.l2_floor,
            3: self.l3_floor,
            4: self.l4_floor,
        }
        return floors.get(risk_tier_value, ConfirmationLevel.CONFIRM_MFA)


class ConfirmationResult(BaseModel):
    required_level: ConfirmationLevel
    current_floor: ConfirmationLevel
    escalation_needed: bool
    mfa_required: bool