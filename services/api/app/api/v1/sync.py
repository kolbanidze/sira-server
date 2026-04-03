from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.dialects.postgresql import insert
from app.core.database import get_db
from app.core.security import verify_sync_token
from app.models.trusted_hash import TrustedHash
from app.schemas.trusted_hash import UploadHashesRequest

router = APIRouter()

@router.post("/trusted-hashes/upload", dependencies=[Depends(verify_sync_token)])
async def upload_trusted_hashes(
    request: UploadHashesRequest,
    db: AsyncSession = Depends(get_db)
):
    if not request.hashes:
        return {"status": "skipped", "message": "No hashes provided"}

    records = [{"sha256": bytes.fromhex(h)} for h in request.hashes]
    
    stmt = insert(TrustedHash).values(records)
    stmt = stmt.on_conflict_do_nothing(index_elements=["sha256"])
    
    await db.execute(stmt)
    await db.commit()

    return {"status": "success", "count": len(request.hashes)}