import uuid
import enum
from datetime import datetime
from typing import List, Optional

from sqlalchemy import String, text, ForeignKey
from sqlalchemy.dialects.postgresql import JSONB, UUID, ENUM
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

class HostStatus(str, enum.Enum):
    PENDING = "pending"
    TRUSTED = "trusted"
    REVOKED = "revoked"
    COMPROMISED = "compromised"

class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, nullable=True)
    hardware_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    ak_pub: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    status: Mapped[HostStatus] = mapped_column(default=HostStatus.PENDING, nullable=False)
    
    expected_policy: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    
    # Формат: {"0": "sha256...", "4": "sha256...", "10": "sha256..."}
    golden_pcrs: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)

    created_at: Mapped[datetime] = mapped_column(server_default=text("TIMEZONE('utc', now())"))
    updated_at: Mapped[datetime] = mapped_column(
        server_default=text("TIMEZONE('utc', now())"),
        onupdate=text("TIMEZONE('utc', now())")
    )

    logs: Mapped[List["AttestationLog"]] = relationship(
        back_populates="host", lazy="selectin", cascade="all, delete-orphan"
    )