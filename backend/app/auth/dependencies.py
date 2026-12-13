from dataclasses import dataclass
from typing import Annotated, Any
import uuid

from fastapi import Depends, Header, Request

from app.auth import token_manager
from app.auth.constants import TOKEN_TYPE_ACCESS
from app.core.exceptions import ForbiddenError, UnauthorizedError
from app.core.redis import RedisDep
from app.db.models import GatewayUser, TokenFamily
from app.db.session import AsyncSessionDep


@dataclass(slots=True)
class AuthenticatedContext:
    """Validated Zero-Trust principal and active TokenFamily context."""

    user: GatewayUser
    family: TokenFamily
    claims: dict[str, Any]


def extract_client_ip(request: Request) -> str:
    """Extract client IP honoring X-Forwarded-For when behind a proxy."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def extract_bearer_token(authorization: str | None) -> str:
    """Parse Bearer token from Authorization header."""
    if not authorization:
        raise UnauthorizedError("missing_authorization_header")
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise UnauthorizedError("invalid_authorization_header")
    return parts[1].strip()


async def get_current_auth_context(
    session: AsyncSessionDep,
    redis: RedisDep,
    authorization: Annotated[str | None, Header()] = None,
) -> AuthenticatedContext:
    """Validate Access JWT, check Redis denylist, and load DB principal + family."""
    token = extract_bearer_token(authorization)
    claims = token_manager.decode_token(token, expected_type=TOKEN_TYPE_ACCESS)

    jti = str(claims["jti"])
    family_id_str = str(claims["family_id"])
    user_id_str = str(claims["sub"])

    if await token_manager.is_token_denylisted(redis, jti, family_id_str):
        raise UnauthorizedError("token_revoked")

    try:
        family_uuid = uuid.UUID(family_id_str)
        user_uuid = uuid.UUID(user_id_str)
    except ValueError as exc:
        raise UnauthorizedError("malformed_token_claims") from exc

    family = await session.get(TokenFamily, family_uuid)
    if family is None or family.is_revoked:
        if family is not None:
            await token_manager.push_revoked_family(redis, family.id, jti=jti)
        raise UnauthorizedError("token_family_revoked")

    user = await session.get(GatewayUser, user_uuid)
    if user is None:
        raise UnauthorizedError("user_not_found")
    if user.is_locked:
        raise ForbiddenError("account_locked")

    return AuthenticatedContext(user=user, family=family, claims=claims)


AuthContextDep = Annotated[AuthenticatedContext, Depends(get_current_auth_context)]
