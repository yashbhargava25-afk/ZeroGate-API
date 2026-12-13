from fastapi import HTTPException, status


class GatewayHTTPException(HTTPException):
    """Base HTTP exception supporting structured Zero-Trust error metadata."""

    def __init__(
        self,
        status_code: int,
        detail: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail=detail, headers=headers)


class UnauthorizedError(GatewayHTTPException):
    """Raised when credentials or tokens are invalid, missing, or compromised."""

    def __init__(self, detail: str = "invalid_credentials") -> None:
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"},
        )


class ForbiddenError(GatewayHTTPException):
    """Raised when Zero-Trust RBAC or behavioral policies block access."""

    def __init__(self, detail: str = "access_denied") -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail,
        )


class RateLimitedError(GatewayHTTPException):
    """Raised when client IP or identity exceeds behavioral rate thresholds."""

    def __init__(
        self,
        detail: str = "rate_limit_exceeded",
        retry_after: int = 60,
    ) -> None:
        super().__init__(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=detail,
            headers={"Retry-After": str(retry_after)},
        )


class NotFoundError(GatewayHTTPException):
    """Raised when a requested security resource cannot be located."""

    def __init__(self, detail: str = "resource_not_found") -> None:
        super().__init__(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=detail,
        )
