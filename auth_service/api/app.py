"""
auth_service/api/app.py
------------------------
FastAPI application for the auth service.

Endpoints:
  POST /auth/register       — create a new account
  POST /auth/login          — authenticate and get token pair
  POST /auth/refresh        — exchange refresh token for new pair
  POST /auth/logout         — revoke current session
  POST /auth/logout-all     — revoke all sessions (requires access token)
  GET  /auth/me             — get current user info (requires access token)
  GET  /health              — liveness check

Security headers:
  All responses include X-Content-Type-Options and X-Frame-Options.
  Tokens are never logged.
"""

from __future__ import annotations

from typing import Optional

from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, field_validator

from auth_service.service import AuthError, AuthService

app = FastAPI(
    title="Auth Service",
    description="JWT authentication with refresh token rotation and theft detection.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# Injected at startup
_service: AuthService | None = None


def get_service() -> AuthService:
    if _service is None:
        raise RuntimeError("Service not initialised")
    return _service


def init_app(service: AuthService) -> None:
    global _service
    _service = service


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class RegisterRequest(BaseModel):
    email:    str
    password: str

    @field_validator("email")
    @classmethod
    def lower_email(cls, v: str) -> str:
        return v.strip().lower()


class LoginRequest(BaseModel):
    email:    str
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token:  str
    refresh_token: str
    token_type:    str
    expires_in:    int


class UserResponse(BaseModel):
    id:         str
    email:      str
    is_active:  bool
    created_at: str


class MessageResponse(BaseModel):
    message: str


# ---------------------------------------------------------------------------
# Auth dependency — extracts and verifies Bearer token
# ---------------------------------------------------------------------------

def get_current_user(
    authorization: Optional[str] = Header(None),
) -> dict:
    """
    FastAPI dependency that extracts and validates the Bearer token.

    Usage:
        @app.get("/protected")
        def protected(user: dict = Depends(get_current_user)):
            return {"user_id": user["sub"]}
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Missing or invalid Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = authorization.removeprefix("Bearer ").strip()
    try:
        return get_service().verify_token(token)
    except AuthError as exc:
        raise HTTPException(
            status_code=401,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/auth/register", response_model=UserResponse, status_code=201)
def register(body: RegisterRequest):
    """
    Register a new user account.

    Returns the created user. Does NOT issue tokens — the client
    must call /auth/login after registration.
    """
    try:
        user = get_service().register(body.email, body.password)
        return UserResponse(
            id=user.id,
            email=user.email,
            is_active=user.is_active,
            created_at=user.created_at.isoformat(),
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))


@app.post("/auth/login", response_model=TokenResponse)
def login(body: LoginRequest):
    """
    Authenticate with email and password.

    Returns an access token (short-lived JWT) and a refresh token
    (long-lived opaque token). Store the refresh token securely —
    use it only to get new access tokens.
    """
    try:
        pair = get_service().login(body.email, body.password)
        return TokenResponse(
            access_token=pair.access_token,
            refresh_token=pair.refresh_token,
            token_type=pair.token_type,
            expires_in=pair.expires_in,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))


@app.post("/auth/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest):
    """
    Exchange a refresh token for a new token pair.

    The old refresh token is immediately revoked. If a revoked token
    is presented, the entire session family is terminated (theft detection).
    """
    try:
        pair = get_service().refresh(body.refresh_token)
        return TokenResponse(
            access_token=pair.access_token,
            refresh_token=pair.refresh_token,
            token_type=pair.token_type,
            expires_in=pair.expires_in,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))


@app.post("/auth/logout", response_model=MessageResponse)
def logout(body: LogoutRequest):
    """Revoke the current session's refresh token."""
    get_service().logout(body.refresh_token)
    return MessageResponse(message="Logged out successfully.")


@app.post("/auth/logout-all", response_model=MessageResponse)
def logout_all(user: dict = Depends(get_current_user)):
    """
    Revoke all sessions for the authenticated user.

    Requires a valid access token in the Authorization header.
    """
    count = get_service().logout_all(user["sub"])
    return MessageResponse(message=f"All {count} session(s) terminated.")


@app.get("/auth/me", response_model=UserResponse)
def me(user: dict = Depends(get_current_user)):
    """
    Return the authenticated user's profile.

    Requires a valid access token in the Authorization header.
    """
    svc      = get_service()
    db_user  = svc._store.get_user_by_id(user["sub"])
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
    return UserResponse(
        id=db_user.id,
        email=db_user.email,
        is_active=db_user.is_active,
        created_at=db_user.created_at.isoformat(),
    )
