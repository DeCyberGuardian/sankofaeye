"""
Executive exposure check — encryption at rest for stored addresses and names.

Fernet (AES-128-CBC + HMAC-SHA256) with the key from env EXEC_DATA_KEY, which
never goes in the database or config.yaml. Generate one with:
    python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
Losing or changing the key makes stored addresses unreadable.
"""

import os

from cryptography.fernet import Fernet, InvalidToken


class DataKeyMissing(RuntimeError):
    """EXEC_DATA_KEY is not set or is not a valid Fernet key."""


def _fernet() -> Fernet:
    key = (os.environ.get("EXEC_DATA_KEY") or "").strip()
    if not key:
        raise DataKeyMissing("EXEC_DATA_KEY is not set")
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError):
        raise DataKeyMissing("EXEC_DATA_KEY is not a valid Fernet key") from None


def data_key_configured() -> bool:
    try:
        _fernet()
        return True
    except DataKeyMissing:
        return False


def encrypt(value: str) -> str:
    return _fernet().encrypt(str(value).encode()).decode()


def decrypt(token: str) -> str:
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        raise DataKeyMissing("stored value cannot be decrypted with EXEC_DATA_KEY") from None
