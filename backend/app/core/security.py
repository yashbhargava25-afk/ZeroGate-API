import hashlib
from passlib.context import CryptContext

_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    return _pwd_context.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    return _pwd_context.verify(plain_password, hashed_password)


def hash_fingerprint(device_fingerprint: str) -> str:
    """Generate a deterministic SHA-256 hash of a device fingerprint."""
    return hashlib.sha256(device_fingerprint.encode("utf-8")).hexdigest()
