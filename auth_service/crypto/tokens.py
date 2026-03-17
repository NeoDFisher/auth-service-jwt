"""
auth_service/crypto/tokens.py
-------------------------------
Cryptographic operations for the auth service.

Password hashing:
  bcrypt with work factor 12 (OWASP 2023 recommendation).
  Each password gets a unique random salt embedded in the hash.

JWT:
  HS256 (HMAC-SHA256) signed with a secret key from config.
  Access tokens contain: sub (user_id), email, iat, exp, jti (unique ID).
  jti allows individual token revocation if needed in future.

Refresh tokens:
  Cryptographically secure random bytes (32 bytes = 256 bits).
  Stored as SHA-256 hash — raw token is shown to client once only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime, timedelta, timezone


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    """
    Hash a password using bcrypt with work factor 12.

    Args:
        password: Plain text password.

    Returns:
        bcrypt hash string (includes salt and work factor).
    """
    import bcrypt
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=12),
    ).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """
    Verify a password against its bcrypt hash.

    Uses constant-time comparison — safe against timing attacks.

    Args:
        password: Plain text password to verify.
        hashed:   Stored bcrypt hash.

    Returns:
        True if the password matches, False otherwise.
    """
    import bcrypt
    try:
        return bcrypt.checkpw(
            password.encode("utf-8"),
            hashed.encode("utf-8"),
        )
    except Exception:
        return False


# ---------------------------------------------------------------------------
# JWT (HS256 — no external library)
# ---------------------------------------------------------------------------

def _b64_encode(data: bytes) -> str:
    """URL-safe base64 without padding."""
    return urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64_decode(data: str) -> bytes:
    """URL-safe base64 decode, restoring padding."""
    padding = 4 - len(data) % 4
    if padding != 4:
        data += "=" * padding
    return urlsafe_b64decode(data)


def create_access_token(
    user_id:    str,
    email:      str,
    secret_key: str,
    expires_in: int = 900,  # 15 minutes
) -> str:
    """
    Create a signed JWT access token.

    Args:
        user_id:    User's UUID.
        email:      User's email address.
        secret_key: HMAC signing secret (from config, never hardcoded).
        expires_in: Token lifetime in seconds.

    Returns:
        Signed JWT string: header.payload.signature
    """
    now = int(time.time())
    header  = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub":   user_id,
        "email": email,
        "iat":   now,
        "exp":   now + expires_in,
        "jti":   secrets.token_hex(16),  # unique token ID
    }

    header_b64  = _b64_encode(json.dumps(header,  separators=(",", ":")).encode())
    payload_b64 = _b64_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()

    signature = hmac.new(
        secret_key.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).digest()

    return f"{header_b64}.{payload_b64}.{_b64_encode(signature)}"


def verify_access_token(token: str, secret_key: str) -> dict | None:
    """
    Verify and decode a JWT access token.

    Checks:
      1. Signature validity (HMAC-SHA256)
      2. Token expiry (exp claim)

    Args:
        token:      JWT string.
        secret_key: HMAC signing secret.

    Returns:
        Decoded payload dict if valid, None if invalid or expired.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None

        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode()

        expected_sig = hmac.new(
            secret_key.encode("utf-8"),
            signing_input,
            hashlib.sha256,
        ).digest()

        # Constant-time comparison to prevent timing attacks
        if not hmac.compare_digest(expected_sig, _b64_decode(sig_b64)):
            return None

        payload = json.loads(_b64_decode(payload_b64))

        if payload.get("exp", 0) < int(time.time()):
            return None

        return payload

    except Exception:
        return None


# ---------------------------------------------------------------------------
# Refresh tokens
# ---------------------------------------------------------------------------

def generate_refresh_token() -> str:
    """
    Generate a cryptographically secure refresh token.

    Returns 32 random bytes as a 64-character hex string.
    This is the raw token shown to the client — NEVER stored.
    """
    return secrets.token_hex(32)


def hash_refresh_token(token: str) -> str:
    """
    SHA-256 hash of a refresh token for safe storage.

    The hash is stored in the database. Even if the token store is
    compromised, attackers cannot replay tokens without the originals.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_family_id() -> str:
    """Generate a unique family ID for a new login session."""
    return secrets.token_hex(16)
