from fastapi import FastAPI
from contextlib import asynccontextmanager
from app.core.redis import init_redis, close_redis
from app.api.v1 import admin, hosts, sync

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_redis()
    yield
    await close_redis()

app = FastAPI(
    title="SIRA Attestation API",
    description="Backend for Secux node provisioning and hardware attestation",
    version="1.0.0",
    lifespan=lifespan
)

@app.get("/health")
async def health_check():
    return {"status": "System is operational"}

app.include_router(admin.router, prefix="/api/v1/admin", tags=["Admin"])
app.include_router(hosts.router, prefix="/api/v1/hosts", tags=["Hosts"])
app.include_router(sync.router, prefix="/api/v1/sync", tags=["Admin"])