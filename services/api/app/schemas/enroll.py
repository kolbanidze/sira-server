from pydantic import BaseModel, Field

class EnrollInitRequest(BaseModel):
    # TPM2B_PUBLIC структуры в формате Base64
    ak_pub: str = Field(..., description="Base64 encoded TPM2B_PUBLIC of the AK")
    ek_pub: str = Field(..., description="Base64 encoded TPM2B_PUBLIC of the EK")

class EnrollInitResponse(BaseModel):
    status: str
    credential_blob: str = Field(..., description="Base64 encoded MakeCredential ID object")
    secret_blob: str = Field(..., description="Base64 encoded MakeCredential encrypted secret")

class EnrollConfirmRequest(BaseModel):
    solution: str = Field(..., description="Base64 of the decrypted challenge")

class EnrollConfirmResponse(BaseModel):
    status: str
    message: str
    hardware_id: str