import secrets
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from redis.asyncio import Redis

PROVISION_TTL_SECONDS = 3600

async def create_provision_ticket(request_data: dict, redis_client: Redis) -> dict:
    provision_id = f"prov-{uuid.uuid4().hex}"
    raw_secret = secrets.token_urlsafe(32)
    secret_hash = hashlib.sha256(raw_secret.encode('utf-8')).hexdigest()
    
    now_utc = datetime.now(timezone.utc)
    expires_at = now_utc + timedelta(seconds=PROVISION_TTL_SECONDS)
    
    redis_payload = {
        "hostname": request_data["hostname"],
        "secret_hash": secret_hash,
        "policy": request_data["policy"],
        "attest_ek_on_enroll": request_data["attest_ek_on_enroll"]
    }
    
    redis_key = f"sira:provision:{secret_hash}"
    await redis_client.setex(
        name=redis_key,
        time=PROVISION_TTL_SECONDS,
        value=json.dumps(redis_payload)
    )
    
    return {
        "provision_id": provision_id,
        "enrollment_secret": raw_secret,
        "expires_at": expires_at
    }