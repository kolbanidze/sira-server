from pydantic import BaseModel, Field, ConfigDict
from typing import List, Optional
from datetime import datetime, timezone

class PolicySchema(BaseModel):
    # Запрещаем передавать незадокументированные поля
    model_config = ConfigDict(extra='forbid') 

    pcrs: List[int] = Field(default=[0, 2, 4, 7, 10, 14], description="List of TPM PCRs to validate")
    validate_pcrs: bool = True
    validate_bootchain: bool = True
    ima: bool = True
    ima_policy: str = Field(default="secuxlinux", pattern="^[a-zA-Z0-9_]+$")

class ProvisionRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    hostname: str = Field(..., min_length=2, max_length=255, pattern="^[a-zA-Z0-9.-]+$")
    policy: PolicySchema
    attest_ek_on_enroll: bool = True

class ProvisionResponse(BaseModel):
    provision_id: str
    enrollment_secret: str
    expires_at: datetime