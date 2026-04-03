import redis.asyncio as redis
from typing import AsyncGenerator
from app.core.config import settings

redis_client: redis.Redis | None = None

async def init_redis() -> None:
    """Инициализация пула соединений с Redis через безопасную передачу параметров."""
    global redis_client
    
    redis_client = redis.Redis(
        host=settings.REDIS_HOST,
        port=int(settings.REDIS_PORT), 
        password=settings.REDIS_PASSWORD,
        decode_responses=True
    )
    
    # Проверка работы + пароля
    await redis_client.ping()

async def close_redis() -> None:
    """Корректное закрытие пула соединений."""
    global redis_client
    if redis_client:
        await redis_client.close()

async def get_redis() -> AsyncGenerator[redis.Redis, None]:
    if redis_client is None:
        raise RuntimeError("Redis is not initialized")
    yield redis_client