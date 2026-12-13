from datetime import datetime, timezone
from enum import StrEnum
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    MetaData,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


POSTGRES_INDEXES_NAMING_CONVENTION = {
    "ix": "%(column_0_label)s_idx",
    "uq": "%(table_name)s_%(column_0_name)s_key",
    "ck": "%(table_name)s_%(constraint_name)s_check",
    "fk": "%(table_name)s_%(column_0_name)s_fkey",
    "pk": "%(table_name)s_pkey",
}


class Base(DeclarativeBase):
    """Base declarative class with standardized constraint naming."""

    metadata = MetaData(naming_convention=POSTGRES_INDEXES_NAMING_CONVENTION)


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class UserRole(StrEnum):
    ADMIN = "ADMIN"
    ANALYST = "ANALYST"
    MEMBER = "MEMBER"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"


class AttackType(StrEnum):
    TOKEN_REUSE_THEFT = "TOKEN_REUSE_THEFT"
    BOLA_IDOR_ENUMERATION = "BOLA_IDOR_ENUMERATION"
    CREDENTIAL_STUFFING = "CREDENTIAL_STUFFING"
    IMPOSSIBLE_TRAVEL = "IMPOSSIBLE_TRAVEL"
    RBAC_DENIED = "RBAC_DENIED"


class ActionTaken(StrEnum):
    BLOCKED = "BLOCKED"
    FAMILY_REVOKED = "FAMILY_REVOKED"
    RATE_LIMITED = "RATE_LIMITED"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"


class GatewayUser(Base):
    """Zero-Trust identity principal persisted in PostgreSQL."""

    __tablename__ = "gateway_users"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    email: Mapped[str] = mapped_column(
        String(255), unique=True, index=True, nullable=False
    )
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(
        String(32), default=UserRole.MEMBER.value, nullable=False
    )
    is_locked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )

    token_families: Mapped[list["TokenFamily"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class TokenFamily(Base):
    """Cryptographic refresh-token family bound to device & geo context."""

    __tablename__ = "token_families"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("gateway_users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    current_jti: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    device_fingerprint: Mapped[str] = mapped_column(String(255), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    geo_region: Mapped[str] = mapped_column(
        String(64), default="US-EAST", nullable=False
    )
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    user: Mapped["GatewayUser"] = relationship(back_populates="token_families")


class SecurityIncident(Base):
    """Immutable audit log of Zero-Trust policy violations and behavioral anomalies."""

    __tablename__ = "security_incidents"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, index=True, nullable=False
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), index=True, nullable=True
    )
    client_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    endpoint: Mapped[str] = mapped_column(String(255), nullable=False)
    attack_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    action_taken: Mapped[str] = mapped_column(String(64), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, nullable=False)
