from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import cached_property
from pathlib import Path

class Settings(BaseSettings):
    PROJECT_NAME: str = "SIRA Attestation API"

    ADMIN_API_KEY: str
    TRUSTED_HASH_API_KEY: str

    JWT_PRIVATE_KEY_PATH: str = "secrets/sira_jwt_private.pem"
    JWT_PUBLIC_KEY_PATH: str = "secrets/sira_jwt_public.pem"
    JWT_ALGORITHM: str = "ES256"
    JWT_EXPIRATION_MINUTES: int = 10

    @cached_property
    def jwt_private_key(self) -> str:
        """Читаем приватный ключ один раз при первом обращении."""
        return Path(self.JWT_PRIVATE_KEY_PATH).read_text()

    @cached_property
    def jwt_public_key(self) -> str:
        """Читаем публичный ключ один раз при первом обращении."""
        return Path(self.JWT_PUBLIC_KEY_PATH).read_text()

    POSTGRES_USER: str
    POSTGRES_PASSWORD: str
    POSTGRES_HOST: str = "sira_db"
    POSTGRES_PORT: str = "5432"
    POSTGRES_DB: str = "sira_db"

    REDIS_HOST: str = "sira_redis"
    REDIS_PORT: str = "6379"
    REDIS_PASSWORD: str = ""

    @property
    def async_database_url(self) -> str:
        return (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )


settings = Settings()