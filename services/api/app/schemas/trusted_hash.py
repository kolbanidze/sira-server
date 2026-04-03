from typing import List
from pydantic import BaseModel, field_validator
import re

class UploadHashesRequest(BaseModel):
    hashes: List[str]

    @field_validator("hashes", mode="before")
    @classmethod
    def validate_hex_hashes(cls, v: List[str]) -> List[str]:
        hex_pattern = re.compile(r'^[0-9a-fA-F]{64}$')
        for h in v:
            if not hex_pattern.match(h):
                raise ValueError(f"Invalid SHA256 hex hash: {h}")
        return [h.lower() for h in v]

