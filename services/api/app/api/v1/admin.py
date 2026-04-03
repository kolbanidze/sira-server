from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, delete
from redis.asyncio import Redis
from app.schemas.provision import ProvisionRequest, ProvisionResponse, PolicySchema
from app.logic.provision import create_provision_ticket
from app.core.redis import get_redis
from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models.host import Host, HostStatus
from redis.asyncio import Redis
from app.models.log import AttestationLog
from app.models.trusted_hash import TrustedHash
from app.core.config import settings


router = APIRouter()

@router.delete("/hosts/{hardware_id}", dependencies=[Depends(verify_admin_token)])
async def delete_host(hardware_id: str, db: AsyncSession = Depends(get_db)):
    """
    Полное удаление узла из БД. 
    Позволяет заново выполнить Enroll с новой материнской платой/TPM (новым AK/EK).
    """
    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    await db.delete(host)
    await db.commit()
    
    return {"status": "success", "message": f"Host {hardware_id} completely removed. Ready for new enrollment."}

@router.get("/trusted-hashes", dependencies=[Depends(verify_admin_token)])
async def get_trusted_hashes(limit: int = 100, offset: int = 0, db: AsyncSession = Depends(get_db)):
    """
    Просмотр доверенных хэшей кусками (их могут быть тысячи).
    """
    stmt = select(TrustedHash).order_by(TrustedHash.added_at.desc()).offset(offset).limit(limit)
    result = await db.execute(stmt)
    hashes = result.scalars().all()
    
    return [
        {
            "sha256": h.sha256.hex(), 
            "added_at": h.added_at
        } for h in hashes
    ]


@router.delete("/trusted-hashes/{hash_hex}", dependencies=[Depends(verify_admin_token)])
async def delete_trusted_hash(hash_hex: str, db: AsyncSession = Depends(get_db)):
    """
    Удаление хэша из доверенных. Например, если обнаружилась уязвимость (CVE) 
    в конкретной версии пакета, и мы хотим перестать ему доверять.
    """
    if len(hash_hex) != 64:
        raise HTTPException(status_code=400, detail="Invalid SHA256 hex format")
        
    try:
        hash_bytes = bytes.fromhex(hash_hex)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid hex string")

    result = await db.execute(select(TrustedHash).where(TrustedHash.sha256 == hash_bytes))
    th = result.scalar_one_or_none()
    
    if not th:
        raise HTTPException(status_code=404, detail="Hash not found in trusted list")
        
    await db.delete(th)
    await db.commit()
    
    return {"status": "success", "message": f"Hash {hash_hex} removed from trusted baseline"}

@router.get("/logs/failed", dependencies=[Depends(verify_admin_token)])
async def get_failed_attestations(limit: int = 10, db: AsyncSession = Depends(get_db)):
    """
    Получить последние неудачные аттестации (компрометация или ожидание загрузки UKI)
    по всем узлам кластера.
    """
    stmt = (
        select(AttestationLog, Host.hardware_id, Host.hostname)
        .join(Host, AttestationLog.host_id == Host.id)
        .where(AttestationLog.result.in_(["compromised", "pending"]))
        .order_by(AttestationLog.created_at.desc())
        .limit(limit)
    )
    
    result = await db.execute(stmt)
    
    return [
        {
            "log_id": log.id,
            "hardware_id": hw_id,
            "hostname": hostname,
            "result": log.result,
            # details содержит JSON с причиной (reason) и массивами неизвестных хэшей
            "details": log.details, 
            "created_at": log.created_at
        }
        for log, hw_id, hostname in result.all()
    ]


@router.get("/hosts/{hardware_id}/logs", dependencies=[Depends(verify_admin_token)])
async def get_host_logs(hardware_id: str, limit: int = 10, db: AsyncSession = Depends(get_db)):
    """
    Получить историю всех попыток аттестации (успешных и нет) для конкретного узла.
    """
    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    stmt = (
        select(AttestationLog)
        .where(AttestationLog.host_id == host.id)
        .order_by(AttestationLog.created_at.desc())
        .limit(limit)
    )
    
    logs_result = await db.execute(stmt)
    
    return[
        {
            "id": log.id,
            "result": log.result,
            "details": log.details,
            "created_at": log.created_at
        }
        for log in logs_result.scalars().all()
    ]


@router.get("/trusted-hashes/{hash_hex}", dependencies=[Depends(verify_admin_token)])
async def check_trusted_hash(hash_hex: str, db: AsyncSession = Depends(get_db)):
    """
    Проверка, является ли конкретный SHA256 хэш доверенным.
    Удобно для дебага, когда в логах появился unknown_hash.
    """
    if len(hash_hex) != 64:
        raise HTTPException(status_code=400, detail="Invalid SHA256 hex format")
        
    try:
        hash_bytes = bytes.fromhex(hash_hex)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid hex string")

    result = await db.execute(select(TrustedHash).where(TrustedHash.sha256 == hash_bytes))
    th = result.scalar_one_or_none()
    
    if not th:
        raise HTTPException(status_code=404, detail="Hash is NOT trusted (not found)")
        
    return {"status": "trusted", "sha256": hash_hex, "added_at": th.added_at}


@router.delete("/trusted-hashes", dependencies=[Depends(verify_admin_token)])
async def clear_all_trusted_hashes(db: AsyncSession = Depends(get_db)):
    """
    Полная очистка всех доверенных хэшей.
    Используется при глобальной смене baseline ОС.
    """
    # Выполняем массовое удаление всех записей в таблице
    result = await db.execute(delete(TrustedHash))
    await db.commit()
    
    return {"status": "success", "message": f"All trusted hashes cleared. Deleted {result.rowcount} records."}

@router.post("/hosts/{hardware_id}/revoke", dependencies=[Depends(verify_admin_token)])
async def revoke_host(
    hardware_id: str, 
    db: AsyncSession = Depends(get_db), 
    redis: Redis = Depends(get_redis)):
    """Блокировка узла и отзыв его текущих активных JWT токенов"""
    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    host.status = HostStatus.REVOKED
    await db.commit()
    
    # Отзыв JWT: кладем hardware_id в Blacklist на оставшееся время жизни токена
    blacklist_key = f"sira:revoked_jwt:{hardware_id}"
    ttl_seconds = settings.JWT_EXPIRATION_MINUTES * 60
    await redis.setex(blacklist_key, ttl_seconds, "revoked")
    
    return {"status": "success", "message": f"Host {hardware_id} revoked and its JWT blacklisted"}


@router.delete("/hosts/{hardware_id}", dependencies=[Depends(verify_admin_token)])
async def delete_host(
    hardware_id: str, 
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis)):
    """
    Полное удаление узла из БД со всеми его логами (Cascade) 
    и отзывом всех его активных сессий/JWT токенов.
    """
    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    # Удаляем из PostgreSQL
    await db.delete(host)
    await db.commit()
    
    # Отзываем JWT в Redis (Blacklist)
    blacklist_key = f"sira:revoked_jwt:{hardware_id}"
    ttl_seconds = settings.JWT_EXPIRATION_MINUTES * 60
    await redis.setex(blacklist_key, ttl_seconds, "deleted")
    
    # Очищаем все возможные активные сессии аттестации/enrollment этого хоста
    async for key in redis.scan_iter(match=f"sira:*_session:*"):
        session_data = await redis.get(key)
        if session_data and f'"{hardware_id}"' in session_data:
            await redis.delete(key)
    
    return {"status": "success", "message": f"Host {hardware_id} completely removed and tokens revoked."}


@router.post("/hosts/{hardware_id}/reset-baseline", dependencies=[Depends(verify_admin_token)])
async def reset_host_baseline(hardware_id: str, db: AsyncSession = Depends(get_db)):
    """Удаляет Golden PCRs. Следующая аттестация узла станет новым эталоном."""
    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    host.golden_pcrs = None # Обнуляем слепок
    host.status = HostStatus.PENDING # Переводим в ожидание
    await db.commit()
    return {"status": "success", "message": "Baseline reset. Next attestation will lock new PCRs."}

@router.patch("/hosts/{hardware_id}/policy", dependencies=[Depends(verify_admin_token)])
async def update_host_policy(hardware_id: str, policy: PolicySchema, db: AsyncSession = Depends(get_db)):
    """Изменение политики безопасности узла в реальном времени"""
    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    host.expected_policy = policy.model_dump()
    await db.commit()
    return {"status": "success", "message": "Policy updated"}


@router.post("/provision", response_model=ProvisionResponse, status_code=201, dependencies=[Depends(verify_admin_token)])
async def provision_node(request: ProvisionRequest, redis: Redis = Depends(get_redis)):
    return ProvisionResponse(**await create_provision_ticket(request.model_dump(), redis))

@router.get("/hosts", dependencies=[Depends(verify_admin_token)])
async def get_hosts(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Host))
    hosts = result.scalars().all()
    return[{"id": h.id, "hostname": h.hostname, "hardware_id": h.hardware_id, "status": h.status} for h in hosts]

@router.post("/hosts/{hardware_id}/revoke", dependencies=[Depends(verify_admin_token)])
async def revoke_host(hardware_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Host).where(Host.hardware_id == hardware_id))
    host = result.scalar_one_or_none()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    host.status = HostStatus.REVOKED
    await db.commit()
    return {"status": "success", "message": f"Host {hardware_id} revoked"}