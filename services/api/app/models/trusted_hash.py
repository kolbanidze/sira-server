from sqlalchemy import String, text, Index
from sqlalchemy.orm import Mapped, mapped_column
from datetime import datetime
from app.core.database import Base
from sqlalchemy.dialects.postgresql import BYTEA

class TrustedHash(Base):
    __tablename__ = "trusted_hashes"

    sha256: Mapped[bytes] = mapped_column(BYTEA, primary_key=True)
    added_at: Mapped[datetime] = mapped_column(server_default=text("TIMEZONE('utc', now())"))
