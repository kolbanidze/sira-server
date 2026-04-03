from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Form
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Optional

from app.core.database import get_db
from app.core.redis import get_redis
from app.core.security import verify_enrollment_secret
from app.schemas.enroll import EnrollInitRequest, EnrollInitResponse, EnrollConfirmRequest, EnrollConfirmResponse
from app.schemas.attest import AttestInitRequest, AttestInitResponse
from app.logic.enroll import generate_tpm_challenge, confirm_node_enrollment
from app.logic.attest import init_attestation_session, process_attestation_submit, process_artifacts_submit

router = APIRouter()

@router.post("/enroll/init", response_model=EnrollInitResponse)
async def enroll_init(
    request: EnrollInitRequest,
    provision_data: dict = Depends(verify_enrollment_secret),
    redis = Depends(get_redis)):
    """Инициализация регистрации. Сервер выдает TPM Challenge (MakeCredential)"""

    cred, secret = await generate_tpm_challenge(request.ek_pub, request.ak_pub, provision_data, redis)
    return {"status": "success", "credential_blob": cred, "secret_blob": secret}

@router.post("/enroll/confirm", response_model=EnrollConfirmResponse)
async def enroll_confirm(
    request: EnrollConfirmRequest,
    provision_data: dict = Depends(verify_enrollment_secret),
    redis = Depends(get_redis),
    db: AsyncSession = Depends(get_db)):
    """Подтверждение регистрации. Если узел смог расшифровать Challenge, он добавляется в базу данных"""

    hw_id = await confirm_node_enrollment(request.solution, provision_data["_secret_hash"], redis, db)
    return {"status": "success", "message": "Enrollment successful", "hardware_id": hw_id}

@router.post("/attest/init", response_model=AttestInitResponse)
async def attest_init(
    request: AttestInitRequest,
    redis = Depends(get_redis),
    db: AsyncSession = Depends(get_db)
):
    """Инициализация сессии аттестации. Сервер отдает Nonce и требования по логам"""
    return await init_attestation_session(request.hardware_id, db, redis)

@router.post("/attest/submit")
async def attest_submit(
    session_id: str = Form(...),
    hardware_id: str = Form(...),
    quote: UploadFile = File(...),
    sig: UploadFile = File(...),
    pcr_values: UploadFile = File(...),
    ima_log: Optional[UploadFile] = File(None),
    tcg_log: Optional[UploadFile] = File(None),
    redis = Depends(get_redis),
    db: AsyncSession = Depends(get_db)):
    """Отправка Quote, подписей и логов для проверки"""
    quote_bytes = await quote.read()
    sig_bytes = await sig.read()
    pcr_values_bytes = await pcr_values.read()
    ima_log_bytes = await ima_log.read() if ima_log else b""
    tcg_log_bytes = await tcg_log.read() if tcg_log else b""

    result = await process_attestation_submit(session_id, hardware_id, quote_bytes, sig_bytes,
                                              pcr_values_bytes, ima_log_bytes, tcg_log_bytes, db, redis)
    
    return JSONResponse(content=result, status_code=result.get("http_code", 200))

@router.post("/attest/artifacts")
async def attest_artifacts(
    attestation_session_id: str = Form(...),
    efi_file: UploadFile = File(...),
    redis = Depends(get_redis),
    db: AsyncSession = Depends(get_db)
):
    """Загрузка артефактов (UEFI PE) для обновления Golden PCRs при изменении конфигурации"""
    efi_bytes = await efi_file.read()
    result = await process_artifacts_submit(attestation_session_id, efi_bytes, db, redis)
    return JSONResponse(content=result, status_code=result.get("http_code", 200))