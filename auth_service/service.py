"""
auth_service/service.py
------------------------
Core authentication service — all auth use cases in one place.

The service layer sits between the API and storage. It owns:
  - User registration with email validation
  - Login with timing-safe password verification
  - Token issuance (access + refresh pair)
  - Refresh token rotation with theft detection
  - Logout (single session or all sessions)

Security properties enforced here:
  - Constant-time login response regardless of whether email exists
    (prevents user enumeration via timing).
  - Refresh token rotation: each use issues a new token and revokes the old.
  - Family-based theft detection: reusing a revoked token revokes
    the entire family, forcing the legitimate user to re-login.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone

from auth_service.config import Settings
from auth_service.crypto.tokens import (
    create_access_token,
    generate_family_id,
    generate_refresh_token,
    hash_refresh_token,
    hash_password,
    verify_password,
)
from auth_service.models.user import RefreshToken, TokenPair, User
from auth_service.storage.database import AuthStore

logger = logging.getLogger("auth_service.service")

_EMAIL_RE = re.compile(r'^[^@]+@[^@]+\.[^@]+$')

# Sentinel hash used when email is not found — prevents timing attacks
# by always running bcrypt verify even for nonexistent users.
_DUMMY_HASH = "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdBGIGvyGBM0TLe"


class AuthError(Exception):
    """Raised for auth failures. HTTP layer converts to 401/409."""
    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


class AuthService:
    """
    Implements all authentication use cases.

    Args:
        store:    The auth store for persisting users and tokens.
        settings: Application configuration.
    """

    def __init__(self, store: AuthStore, settings: Settings) -> None:
        self._store    = store
        self._settings = settings

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(self, email: str, password: str) -> User:
        """
        Register a new user.

        Args:
            email:    User's email address.
            password: Plain text password (min 8 characters).

        Returns:
            The newly created User.

        Raises:
            AuthError: If email is invalid, password too short,
                       or email already registered.
        """
        email = email.strip().lower()

        if not _EMAIL_RE.match(email):
            raise AuthError("Invalid email address.", status_code=422)

        if len(password) < 8:
            raise AuthError("Password must be at least 8 characters.", status_code=422)

        password_hash = hash_password(password)
        user          = User.create(email, password_hash)

        try:
            self._store.create_user(user)
        except Exception as exc:
            if "uq_users_email" in str(exc) or "unique" in str(exc).lower():
                raise AuthError("Email already registered.", status_code=409)
            raise

        logger.info("User registered", extra={"user_id": user.id})
        return user

    # ------------------------------------------------------------------
    # Login
    # ------------------------------------------------------------------

    def login(self, email: str, password: str) -> TokenPair:
        """
        Authenticate a user and issue a token pair.

        Timing-safe: always runs bcrypt verify regardless of whether
        the email exists, preventing user enumeration attacks.

        Args:
            email:    User's email address.
            password: Plain text password.

        Returns:
            TokenPair with access and refresh tokens.

        Raises:
            AuthError: If credentials are invalid or account is inactive.
        """
        user = self._store.get_user_by_email(email)

        # Always verify — use dummy hash if user not found
        hash_to_check = user.password_hash if user else _DUMMY_HASH
        password_valid = verify_password(password, hash_to_check)

        if not user or not password_valid:
            raise AuthError("Invalid email or password.")

        if not user.is_active:
            raise AuthError("Account is deactivated.")

        token_pair = self._issue_tokens(user, family_id=generate_family_id())
        logger.info("User logged in", extra={"user_id": user.id})
        return token_pair

    # ------------------------------------------------------------------
    # Token refresh
    # ------------------------------------------------------------------

    def refresh(self, raw_refresh_token: str) -> TokenPair:
        """
        Exchange a refresh token for a new token pair.

        Implements refresh token rotation with theft detection:
          1. Look up the token by hash.
          2. If NOT found → invalid token.
          3. If found but REVOKED → token theft detected!
             Revoke the entire family and raise error.
          4. If found and VALID → revoke the old token, issue new pair
             in the same family.

        Args:
            raw_refresh_token: The raw refresh token from the client.

        Returns:
            New TokenPair.

        Raises:
            AuthError: If the token is invalid, expired, or theft detected.
        """
        token_hash = hash_refresh_token(raw_refresh_token)
        stored     = self._store.get_refresh_token_by_hash(token_hash)

        if stored is None:
            raise AuthError("Invalid refresh token.")

        if stored.revoked:
            # Token reuse detected — revoke entire family (theft detection)
            revoked_count = self._store.revoke_token_family(stored.family_id)
            logger.warning(
                "Refresh token reuse detected — possible theft",
                extra={
                    "family_id":     stored.family_id,
                    "user_id":       stored.user_id,
                    "tokens_revoked": revoked_count,
                },
            )
            raise AuthError(
                "Refresh token reuse detected. All sessions have been revoked. "
                "Please log in again."
            )

        if stored.is_expired:
            raise AuthError("Refresh token has expired. Please log in again.")

        user = self._store.get_user_by_id(stored.user_id)
        if not user or not user.is_active:
            raise AuthError("Account not found or deactivated.")

        # Revoke the used token before issuing new one (rotation)
        self._store.revoke_token(stored.id)

        # Issue new pair in the same family
        token_pair = self._issue_tokens(user, family_id=stored.family_id)
        logger.info("Token refreshed", extra={"user_id": user.id})
        return token_pair

    # ------------------------------------------------------------------
    # Logout
    # ------------------------------------------------------------------

    def logout(self, raw_refresh_token: str) -> None:
        """
        Revoke a single refresh token (logout current session).

        Args:
            raw_refresh_token: The raw refresh token to revoke.
        """
        token_hash = hash_refresh_token(raw_refresh_token)
        stored     = self._store.get_refresh_token_by_hash(token_hash)
        if stored:
            self._store.revoke_token(stored.id)
            logger.info("Token revoked", extra={"user_id": stored.user_id})

    def logout_all(self, user_id: str) -> int:
        """
        Revoke all refresh tokens for a user (logout all sessions).

        Args:
            user_id: The user's UUID.

        Returns:
            Number of sessions terminated.
        """
        count = self._store.revoke_all_user_tokens(user_id)
        logger.info(
            "All sessions revoked",
            extra={"user_id": user_id, "sessions": count},
        )
        return count

    # ------------------------------------------------------------------
    # Token verification (for protected endpoints)
    # ------------------------------------------------------------------

    def verify_token(self, token: str) -> dict:
        """
        Verify a JWT access token.

        Args:
            token: Raw JWT string (without "Bearer " prefix).

        Returns:
            Decoded token payload.

        Raises:
            AuthError: If the token is invalid or expired.
        """
        from auth_service.crypto.tokens import verify_access_token
        payload = verify_access_token(token, self._settings.jwt_secret_key)
        if payload is None:
            raise AuthError("Invalid or expired access token.")
        return payload

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _issue_tokens(self, user: User, family_id: str) -> TokenPair:
        """Create and store a new token pair for a user."""
        access_token = create_access_token(
            user_id=user.id,
            email=user.email,
            secret_key=self._settings.jwt_secret_key,
            expires_in=self._settings.access_token_expire,
        )

        raw_refresh    = generate_refresh_token()
        refresh_hash   = hash_refresh_token(raw_refresh)
        expires_at     = datetime.now(timezone.utc) + timedelta(
            seconds=self._settings.refresh_token_expire
        )

        refresh_record = RefreshToken.create(
            user_id=user.id,
            token_hash=refresh_hash,
            family_id=family_id,
            expires_at=expires_at,
        )
        self._store.store_refresh_token(refresh_record)

        return TokenPair(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_in=self._settings.access_token_expire,
        )
