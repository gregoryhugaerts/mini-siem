"""Password hashing and API key checks.

Passwords are hashed with scrypt from the standard library, so no extra
dependency is needed. Stored hashes look like:

    scrypt$<n>$<r>$<p>$<salt hex>$<hash hex>

which keeps the cost parameters next to each hash, so they can be raised
later without breaking existing passwords.
"""

import hashlib
import hmac
import os
import secrets

from fastapi import HTTPException, Security
from fastapi.security import APIKeyHeader

# scrypt cost parameters (N=2^15, r=8, p=1 uses ~32 MiB and ~50-100 ms).
_N, _R, _P = 2**15, 8, 1
_MAXMEM = 64 * 1024 * 1024
_SALT_BYTES = 16
_KEY_BYTES = 32


def hash_password(password: str) -> str:
    """Returns a salted scrypt hash of the password, for storing."""
    salt = secrets.token_bytes(_SALT_BYTES)
    key = hashlib.scrypt(
        password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=_MAXMEM, dklen=_KEY_BYTES
    )
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${key.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Checks a password against a hash from hash_password, in constant time."""
    try:
        scheme, n, r, p, salt_hex, key_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = bytes.fromhex(key_hex)
        key = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            maxmem=_MAXMEM,
            dklen=len(expected),
        )
    except ValueError:
        return False
    return hmac.compare_digest(key, expected)


# A real hash of a random password: checking a login for a user that doesn't
# exist runs a full hash against this, so the response time doesn't reveal
# which usernames exist.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_api_key(api_key: str | None = Security(_api_key_header)) -> None:
    """FastAPI dependency: rejects requests without the configured API key.

    The key is read from MINI_SIEM_API_KEY on every request. If it isn't set,
    every request is refused (fail closed) rather than the API being open.
    """
    configured = os.environ.get("MINI_SIEM_API_KEY")
    if not configured:
        raise HTTPException(
            status_code=503,
            detail="The server has no API key configured; set MINI_SIEM_API_KEY.",
        )
    if api_key is None or not hmac.compare_digest(api_key.encode(), configured.encode()):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key.",
            headers={"WWW-Authenticate": "APIKey"},
        )
