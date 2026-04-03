import secrets
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from app.core.config import settings
import hashlib
import json
from app.core.redis import get_redis


# HTTPBearer автоматически ищет заголовок Authorization и проверяет формат "Bearer <token>"
security_scheme = HTTPBearer()

async def verify_sync_token(credentials: HTTPAuthorizationCredentials = Depends(security_scheme)) -> str:
    """Проверка ключа для скриптов синхронизации (Trusted Hash API)"""
    provided_key = credentials.credentials
    actual_key = settings.TRUSTED_HASH_API_KEY
    
    if not secrets.compare_digest(provided_key, actual_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Trusted Hash API Key"
        )
    return provided_key

async def verify_enrollment_secret(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    redis = Depends(get_redis)
) -> dict:
    """Проверяет OTP токен узла и возвращает данные заявки из Redis"""
    raw_secret = credentials.credentials
    secret_hash = hashlib.sha256(raw_secret.encode('utf-8')).hexdigest()
    
    redis_key = f"sira:provision:{secret_hash}"
    payload_str = await redis.get(redis_key)
    
    if not payload_str:
        # Если ключа нет или TTL истек - блокируем
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired enrollment secret"
        )
    
    provision_data = json.loads(payload_str)
    provision_data["_secret_hash"] = secret_hash
    return provision_data

async def verify_admin_token(credentials: HTTPAuthorizationCredentials = Depends(security_scheme)) -> str:
    """
    Проверяет валидность Bearer токена.
    Использует константное время для защиты от Timing-атак.
    """
    provided_key = credentials.credentials
    actual_key = settings.ADMIN_API_KEY
    
    if not secrets.compare_digest(provided_key, actual_key):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Admin API Key"
        )
        
    return provided_key