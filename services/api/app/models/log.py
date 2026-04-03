import uuid
from datetime import datetime
from sqlalchemy import String, ForeignKey, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

class AttestationLog(Base):
    __tablename__ = "attestation_logs"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    
    host_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"))
    
    # Статус конкретной проверки ("success", "pcr_mismatch", "ima_compromised")
    result: Mapped[str] = mapped_column(String, nullable=False)
    
    # Сюда мы можем положить огромный распарсенный JSON логов IMA
    details: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(server_default=text("TIMEZONE('utc', now())"))

    host: Mapped["Host"] = relationship(back_populates="logs")
