"""
tests/test_auth_service.py
---------------------------
Tests for crypto, service layer, and API endpoints.
Uses an in-memory fake store — no PostgreSQL or real bcrypt needed.
"""

from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from auth_service.config import Settings
from auth_service.crypto.tokens import (
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
    verify_access_token,
)
from auth_service.models.user import RefreshToken, TokenPair, User
from auth_service.service import AuthError, AuthService


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

TEST_SECRET = "test-secret-key-minimum-32-characters-long"

def make_settings(**kwargs) -> Settings:
    defaults = dict(
        db_host="localhost", db_port=5432,
        db_name="test", db_user="test", db_password="",
        jwt_secret_key=TEST_SECRET,
        access_token_expire=900,
        refresh_token_expire=2592000,
        app_env="test",
    )
    defaults.update(kwargs)
    return Settings(**defaults)


class InMemoryAuthStore:
    """Fake store for testing — no database needed."""

    def __init__(self):
        self._users:  dict[str, User]         = {}
        self._tokens: dict[str, RefreshToken] = {}

    def create_user(self, user: User) -> User:
        if any(u.email == user.email for u in self._users.values()):
            raise Exception("uq_users_email")
        self._users[user.id] = user
        return user

    def get_user_by_email(self, email: str) -> User | None:
        return next((u for u in self._users.values() if u.email == email), None)

    def get_user_by_id(self, user_id: str) -> User | None:
        return self._users.get(user_id)

    def deactivate_user(self, user_id: str) -> bool:
        user = self._users.get(user_id)
        if user:
            self._users[user_id] = User(
                id=user.id, email=user.email, password_hash=user.password_hash,
                is_active=False, created_at=user.created_at, updated_at=user.updated_at
            )
            return True
        return False

    def store_refresh_token(self, token: RefreshToken) -> RefreshToken:
        self._tokens[token.id] = token
        return token

    def get_refresh_token_by_hash(self, token_hash: str) -> RefreshToken | None:
        return next((t for t in self._tokens.values() if t.token_hash == token_hash), None)

    def revoke_token(self, token_id: str) -> bool:
        t = self._tokens.get(token_id)
        if t:
            self._tokens[token_id] = RefreshToken(
                id=t.id, user_id=t.user_id, token_hash=t.token_hash,
                family_id=t.family_id, revoked=True,
                created_at=t.created_at, expires_at=t.expires_at,
                revoked_at=datetime.now(timezone.utc),
            )
            return True
        return False

    def revoke_token_family(self, family_id: str) -> int:
        count = 0
        for tid, t in list(self._tokens.items()):
            if t.family_id == family_id and not t.revoked:
                self.revoke_token(tid)
                count += 1
        return count

    def revoke_all_user_tokens(self, user_id: str) -> int:
        count = 0
        for tid, t in list(self._tokens.items()):
            if t.user_id == user_id and not t.revoked:
                self.revoke_token(tid)
                count += 1
        return count

    def cleanup_expired_tokens(self) -> int:
        return 0


@pytest.fixture
def store():
    return InMemoryAuthStore()


@pytest.fixture
def settings():
    return make_settings()


@pytest.fixture
def service(store, settings):
    return AuthService(store, settings)


# ---------------------------------------------------------------------------
# Crypto tests
# ---------------------------------------------------------------------------

class TestJWT:
    def test_create_and_verify_token(self):
        token   = create_access_token("user-1", "alice@example.com", TEST_SECRET)
        payload = verify_access_token(token, TEST_SECRET)
        assert payload is not None
        assert payload["sub"]   == "user-1"
        assert payload["email"] == "alice@example.com"

    def test_wrong_secret_returns_none(self):
        token = create_access_token("user-1", "alice@example.com", TEST_SECRET)
        assert verify_access_token(token, "wrong-secret-key-min-32-chars!!") is None

    def test_expired_token_returns_none(self):
        token = create_access_token("u", "e@e.com", TEST_SECRET, expires_in=-1)
        assert verify_access_token(token, TEST_SECRET) is None

    def test_tampered_token_returns_none(self):
        token  = create_access_token("u", "e@e.com", TEST_SECRET)
        parts  = token.split(".")
        parts[1] = parts[1][:-2] + "XX"
        assert verify_access_token(".".join(parts), TEST_SECRET) is None

    def test_malformed_token_returns_none(self):
        assert verify_access_token("not.a.valid.jwt.token", TEST_SECRET) is None

    def test_token_contains_jti(self):
        t1 = create_access_token("u", "e@e.com", TEST_SECRET)
        t2 = create_access_token("u", "e@e.com", TEST_SECRET)
        p1 = verify_access_token(t1, TEST_SECRET)
        p2 = verify_access_token(t2, TEST_SECRET)
        assert p1["jti"] != p2["jti"]


class TestRefreshTokenCrypto:
    def test_generate_returns_64_char_hex(self):
        token = generate_refresh_token()
        assert len(token) == 64
        assert all(c in "0123456789abcdef" for c in token)

    def test_tokens_are_unique(self):
        tokens = {generate_refresh_token() for _ in range(20)}
        assert len(tokens) == 20

    def test_hash_is_deterministic(self):
        token = generate_refresh_token()
        assert hash_refresh_token(token) == hash_refresh_token(token)

    def test_different_tokens_have_different_hashes(self):
        t1, t2 = generate_refresh_token(), generate_refresh_token()
        assert hash_refresh_token(t1) != hash_refresh_token(t2)


# ---------------------------------------------------------------------------
# Auth service tests (mocked bcrypt for speed)
# ---------------------------------------------------------------------------

class TestRegister:
    def test_register_creates_user(self, service):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            user = service.register("alice@example.com", "password123")
        assert user.email    == "alice@example.com"
        assert user.is_active is True

    def test_register_rejects_invalid_email(self, service):
        with pytest.raises(AuthError, match="Invalid email"):
            service.register("not-an-email", "password123")

    def test_register_rejects_short_password(self, service):
        with pytest.raises(AuthError, match="8 characters"):
            service.register("alice@example.com", "short")

    def test_register_rejects_duplicate_email(self, service):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            service.register("alice@example.com", "password123")
        with patch("auth_service.service.hash_password", return_value="hashed"):
            with pytest.raises(AuthError) as exc:
                service.register("alice@example.com", "password456")
        assert exc.value.status_code == 409

    def test_register_normalises_email_to_lowercase(self, service):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            user = service.register("Alice@Example.COM", "password123")
        assert user.email == "alice@example.com"


class TestLogin:
    def _register(self, service, email="alice@example.com", password="password123"):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            with patch("auth_service.service.verify_password", return_value=True):
                return service.register(email, password)

    def test_login_returns_token_pair(self, service):
        self._register(service)
        with patch("auth_service.service.verify_password", return_value=True):
            pair = service.login("alice@example.com", "password123")
        assert pair.access_token  != ""
        assert pair.refresh_token != ""
        assert pair.token_type    == "bearer"

    def test_login_rejects_wrong_password(self, service):
        self._register(service)
        with patch("auth_service.service.verify_password", return_value=False):
            with pytest.raises(AuthError, match="Invalid"):
                service.login("alice@example.com", "wrongpassword")

    def test_login_rejects_unknown_email(self, service):
        with patch("auth_service.service.verify_password", return_value=False):
            with pytest.raises(AuthError, match="Invalid"):
                service.login("nobody@example.com", "password123")

    def test_login_issues_valid_access_token(self, service, settings):
        self._register(service)
        with patch("auth_service.service.verify_password", return_value=True):
            pair = service.login("alice@example.com", "password123")
        payload = verify_access_token(pair.access_token, settings.jwt_secret_key)
        assert payload is not None
        assert payload["email"] == "alice@example.com"


class TestRefreshRotation:
    def _login(self, service):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            with patch("auth_service.service.verify_password", return_value=True):
                service.register("alice@example.com", "password123")
        with patch("auth_service.service.verify_password", return_value=True):
            return service.login("alice@example.com", "password123")

    def test_refresh_returns_new_token_pair(self, service):
        pair1 = self._login(service)
        pair2 = service.refresh(pair1.refresh_token)
        assert pair2.access_token  != pair1.access_token
        assert pair2.refresh_token != pair1.refresh_token

    def test_old_refresh_token_is_revoked_after_use(self, service):
        pair1 = self._login(service)
        service.refresh(pair1.refresh_token)
        with pytest.raises(AuthError, match="reuse detected"):
            service.refresh(pair1.refresh_token)

    def test_token_reuse_revokes_entire_family(self, service, store):
        pair1 = self._login(service)
        pair2 = service.refresh(pair1.refresh_token)
        # Use pair1 again (reuse of revoked token)
        with pytest.raises(AuthError, match="reuse detected"):
            service.refresh(pair1.refresh_token)
        # pair2 should also be revoked now (same family)
        with pytest.raises(AuthError):
            service.refresh(pair2.refresh_token)

    def test_refresh_with_invalid_token_raises(self, service):
        with pytest.raises(AuthError, match="Invalid"):
            service.refresh("totally-fake-token")


class TestLogout:
    def _login(self, service):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            with patch("auth_service.service.verify_password", return_value=True):
                service.register("alice@example.com", "password123")
        with patch("auth_service.service.verify_password", return_value=True):
            return service.login("alice@example.com", "password123")

    def test_logout_revokes_refresh_token(self, service):
        pair = self._login(service)
        service.logout(pair.refresh_token)
        with pytest.raises(AuthError):
            service.refresh(pair.refresh_token)

    def test_logout_all_revokes_multiple_sessions(self, service):
        pair1 = self._login(service)
        with patch("auth_service.service.verify_password", return_value=True):
            pair2 = service.login("alice@example.com", "password123")

        user = service._store.get_user_by_email("alice@example.com")
        count = service.logout_all(user.id)
        assert count == 2

        with pytest.raises(AuthError):
            service.refresh(pair1.refresh_token)
        with pytest.raises(AuthError):
            service.refresh(pair2.refresh_token)


# ---------------------------------------------------------------------------
# API tests
# ---------------------------------------------------------------------------

class TestAPI:
    @pytest.fixture
    def client(self, service):
        from fastapi.testclient import TestClient
        from auth_service.api.app import app, init_app
        init_app(service)
        return TestClient(app)

    def test_health(self, client):
        assert client.get("/health").status_code == 200

    def test_register_returns_201(self, client):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            r = client.post("/auth/register", json={
                "email": "bob@example.com", "password": "password123"
            })
        assert r.status_code == 201
        assert r.json()["email"] == "bob@example.com"
        assert "password" not in r.json()

    def test_register_duplicate_returns_409(self, client):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            client.post("/auth/register", json={"email": "bob@example.com", "password": "pw123456"})
        with patch("auth_service.service.hash_password", return_value="hashed"):
            r = client.post("/auth/register", json={"email": "bob@example.com", "password": "pw123456"})
        assert r.status_code == 409

    def test_login_returns_tokens(self, client):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            client.post("/auth/register", json={"email": "bob@example.com", "password": "password123"})
        with patch("auth_service.service.verify_password", return_value=True):
            r = client.post("/auth/login", json={"email": "bob@example.com", "password": "password123"})
        assert r.status_code == 200
        data = r.json()
        assert "access_token"  in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"

    def test_me_requires_auth(self, client):
        r = client.get("/auth/me")
        assert r.status_code == 401

    def test_me_returns_user_with_valid_token(self, client, settings):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            reg = client.post("/auth/register", json={"email": "bob@example.com", "password": "password123"})
        user_id = reg.json()["id"]
        token = create_access_token(user_id, "bob@example.com", settings.jwt_secret_key)
        r = client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200
        assert r.json()["email"] == "bob@example.com"

    def test_refresh_endpoint(self, client):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            client.post("/auth/register", json={"email": "bob@example.com", "password": "password123"})
        with patch("auth_service.service.verify_password", return_value=True):
            login_r = client.post("/auth/login", json={"email": "bob@example.com", "password": "password123"})
        refresh_token = login_r.json()["refresh_token"]
        r = client.post("/auth/refresh", json={"refresh_token": refresh_token})
        assert r.status_code == 200
        assert "access_token" in r.json()

    def test_logout_endpoint(self, client):
        with patch("auth_service.service.hash_password", return_value="hashed"):
            client.post("/auth/register", json={"email": "bob@example.com", "password": "password123"})
        with patch("auth_service.service.verify_password", return_value=True):
            login_r = client.post("/auth/login", json={"email": "bob@example.com", "password": "password123"})
        refresh_token = login_r.json()["refresh_token"]
        r = client.post("/auth/logout", json={"refresh_token": refresh_token})
        assert r.status_code == 200

    def test_invalid_token_returns_401(self, client):
        r = client.get("/auth/me", headers={"Authorization": "Bearer invalid.token.here"})
        assert r.status_code == 401
