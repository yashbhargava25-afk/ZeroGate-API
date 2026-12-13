from datetime import datetime
from uuid import UUID

from pydantic import EmailStr, Field

from app.core.schemas import CustomModel


class LoginRequest(CustomModel):
    """Credentials payload for Zero-Trust session issuance."""

    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class RefreshRequest(CustomModel):
    """Rotating refresh token exchange payload."""

    refresh_token: str = Field(min_length=10)


class TokenPairResponse(CustomModel):
    """Issued Access + Refresh JWT pair with session family metadata."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    refresh_expires_in: int
    family_id: UUID
    jti: str
    role: str
    geo_region: str


class LogoutResponse(CustomModel):
    """Response confirming explicit token-family revocation."""

    revoked: bool
    family_id: UUID
    reason: str


class UserProfileResponse(CustomModel):
    """Authenticated principal profile."""

    id: UUID
    email: EmailStr
    role: str
    is_locked: bool
    created_at: datetime
