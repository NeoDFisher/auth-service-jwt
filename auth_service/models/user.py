"""
auth_service/models/user.py
----------------------------
Domain models for users, tokens, and auth sessions.

Security design principles embedded in the models:
  - Passwords are NEVER stored — only bcrypt hashes.
  - Refresh tokens are stored as SHA-256 hashes, not in plain text.
    If the token store is compromised, raw tokens cannot be replayed.
  - Access tokens are stateless JWTs — not stored at all.
  - Each refresh token has a unique family_id to detect token theft
    via refresh token rotation.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


@dataclass
class User:
    """
    A registered user.

    password_hash: bcrypt hash of the user's password.
                   The raw password is never stored anywhere.
    is_active:     Soft-disable accounts without deleting history.
    """
    id:            str
    email:         str
    password_hash: str
    is_active:     bool
    created_at:    datetime
    updated_at:    datetime

    @classmethod
    def create(cls, email: str, password_hash: str) -> "User":
        now = datetime.now(timezone.utc)
        return cls(
            id=str(uuid.uuid4()),
            email=email.strip().lower(),
            password_hash=password_hash,
            is_active=True,
            created_at=now,
            updated_at=now,
        )

    def to_dict(self) -> dict:
        return {
            "id":         self.id,
            "email":      self.email,
            "is_active":  self.is_active,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class RefreshToken:
    """
    A stored refresh token record.

    token_hash:  SHA-256 of the actual token string. The raw token is
                 returned to the client once and never stored.
    family_id:   Groups all tokens issued in one login session.
                 If we detect a reuse of a revoked token from a family,
                 ALL tokens in that family are revoked (theft detection).
    revoked:     True if this token has been consumed or explicitly revoked.
    expires_at:  Absolute expiry — tokens are invalid after this time
                 regardless of revocation status.
    """
    id:          str
    user_id:     str
    token_hash:  str
    family_id:   str
    revoked:     bool
    created_at:  datetime
    expires_at:  datetime
    revoked_at:  Optional[datetime]

    @classmethod
    def create(
        cls,
        user_id:    str,
        token_hash: str,
        family_id:  str,
        expires_at: datetime,
    ) -> "RefreshToken":
        return cls(
            id=str(uuid.uuid4()),
            user_id=user_id,
            token_hash=token_hash,
            family_id=family_id,
            revoked=False,
            created_at=datetime.now(timezone.utc),
            expires_at=expires_at,
            revoked_at=None,
        )

    @property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) > self.expires_at

    @property
    def is_valid(self) -> bool:
        return not self.revoked and not self.is_expired


@dataclass
class TokenPair:
    """
    The access + refresh token pair returned to clients on login/refresh.

    access_token:  Short-lived JWT. Clients include this in the
                   Authorization header: "Bearer <token>"
    refresh_token: Long-lived opaque token. Used only to get new
                   access tokens from the /auth/refresh endpoint.
    token_type:    Always "bearer".
    expires_in:    Seconds until the access token expires.
    """
    access_token:  str
    refresh_token: str
    token_type:    str = "bearer"
    expires_in:    int = 900   # 15 minutes default
