"""
auth_service/storage/database.py
----------------------------------
PostgreSQL-backed user and refresh token store.

Security design:
  - All queries parameterised — no string interpolation.
  - Refresh tokens stored as SHA-256 hashes, not plain text.
  - Token family revocation: revoking one token revokes the entire family.
  - Expired tokens are cleaned up via TTL index.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from datetime import datetime
from typing import Generator, Optional

import psycopg2
import psycopg2.extras
from psycopg2.extensions import connection as PgConnection

from auth_service.models.user import RefreshToken, User

logger = logging.getLogger("auth_service.storage")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            TEXT        PRIMARY KEY,
    email         TEXT        NOT NULL,
    password_hash TEXT        NOT NULL,
    is_active     BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_users_email         UNIQUE (email),
    CONSTRAINT chk_users_email_format CHECK (email ~* '^[^@]+@[^@]+\\.[^@]+$')
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id          TEXT        PRIMARY KEY,
    user_id     TEXT        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT        NOT NULL,
    family_id   TEXT        NOT NULL,
    revoked     BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,

    CONSTRAINT uq_token_hash UNIQUE (token_hash)
);

CREATE INDEX IF NOT EXISTS idx_users_email          ON users(email);
CREATE INDEX IF NOT EXISTS idx_tokens_user_id       ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_tokens_family_id     ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_tokens_hash          ON refresh_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_tokens_expires       ON refresh_tokens(expires_at)
    WHERE revoked = FALSE;
"""


class AuthStore:
    """PostgreSQL-backed store for users and refresh tokens."""

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn
        self._ensure_schema()

    @contextmanager
    def _connect(self) -> Generator[PgConnection, None, None]:
        conn = psycopg2.connect(self._dsn)
        conn.autocommit = False
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(_SCHEMA)
        logger.info("Schema verified")

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    def create_user(self, user: User) -> User:
        """
        Persist a new user.

        Raises psycopg2.IntegrityError if email already exists.
        The caller should catch this and return a 409 Conflict response
        rather than leaking which emails are registered (timing attack mitigation).
        """
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (id, email, password_hash, is_active, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (user.id, user.email, user.password_hash,
                     user.is_active, user.created_at, user.updated_at),
                )
        return user

    def get_user_by_email(self, email: str) -> Optional[User]:
        """
        Find a user by email address (case-insensitive).

        Returns None if not found. The caller should always call
        verify_password even when None is returned to prevent
        user enumeration via timing differences.
        """
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "SELECT * FROM users WHERE email = %s",
                    (email.strip().lower(),),
                )
                row = cur.fetchone()
        return self._hydrate_user(dict(row)) if row else None

    def get_user_by_id(self, user_id: str) -> Optional[User]:
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
                row = cur.fetchone()
        return self._hydrate_user(dict(row)) if row else None

    def deactivate_user(self, user_id: str) -> bool:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE users SET is_active = FALSE, updated_at = NOW() WHERE id = %s",
                    (user_id,),
                )
                return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Refresh tokens
    # ------------------------------------------------------------------

    def store_refresh_token(self, token: RefreshToken) -> RefreshToken:
        """Store a new refresh token record."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO refresh_tokens
                        (id, user_id, token_hash, family_id, revoked,
                         created_at, expires_at, revoked_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (token.id, token.user_id, token.token_hash,
                     token.family_id, token.revoked, token.created_at,
                     token.expires_at, token.revoked_at),
                )
        return token

    def get_refresh_token_by_hash(self, token_hash: str) -> Optional[RefreshToken]:
        with self._connect() as conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "SELECT * FROM refresh_tokens WHERE token_hash = %s",
                    (token_hash,),
                )
                row = cur.fetchone()
        return self._hydrate_token(dict(row)) if row else None

    def revoke_token(self, token_id: str) -> bool:
        """Revoke a single token by ID."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE refresh_tokens
                    SET revoked = TRUE, revoked_at = NOW()
                    WHERE id = %s AND revoked = FALSE
                    """,
                    (token_id,),
                )
                return cur.rowcount > 0

    def revoke_token_family(self, family_id: str) -> int:
        """
        Revoke ALL tokens in a family.

        Called when a reused (already-revoked) refresh token is detected.
        This is the core of the token theft detection mechanism:
        if someone tries to use an old refresh token, their entire session
        is terminated, forcing re-login.

        Returns the number of tokens revoked.
        """
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE refresh_tokens
                    SET revoked = TRUE, revoked_at = NOW()
                    WHERE family_id = %s AND revoked = FALSE
                    """,
                    (family_id,),
                )
                return cur.rowcount

    def revoke_all_user_tokens(self, user_id: str) -> int:
        """Revoke all refresh tokens for a user (logout all sessions)."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE refresh_tokens
                    SET revoked = TRUE, revoked_at = NOW()
                    WHERE user_id = %s AND revoked = FALSE
                    """,
                    (user_id,),
                )
                return cur.rowcount

    def cleanup_expired_tokens(self) -> int:
        """Delete expired tokens to keep the table lean."""
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM refresh_tokens WHERE expires_at < NOW()",
                )
                return cur.rowcount

    # ------------------------------------------------------------------
    # Hydration
    # ------------------------------------------------------------------

    @staticmethod
    def _hydrate_user(row: dict) -> User:
        return User(
            id=row["id"],
            email=row["email"],
            password_hash=row["password_hash"],
            is_active=row["is_active"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _hydrate_token(row: dict) -> RefreshToken:
        return RefreshToken(
            id=row["id"],
            user_id=row["user_id"],
            token_hash=row["token_hash"],
            family_id=row["family_id"],
            revoked=row["revoked"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            revoked_at=row.get("revoked_at"),
        )
