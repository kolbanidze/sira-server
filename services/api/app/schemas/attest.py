from pydantic import BaseModel, Field
from typing import List

class AttestInitRequest(BaseModel):
    hardware_id: str = Field(..., description="Unique hardware ID (SHA256 of EK)")

class AttestRequirements(BaseModel):
    pcrs: List[int]
    send_eventlog: bool
    send_ima_log: bool

class AttestInitResponse(BaseModel):
    attestation_session_id: str
    nonce: str
    requirements: AttestRequirements