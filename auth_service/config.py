"""
auth_service/config.py
-----------------------
Application configuration loaded from environment variables.

Security note: JWT_SECRET_KEY must be at least 32 characters.
In production, generate it with: python -c "import secrets; print(secrets.token_hex(32))"
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    # Database
    db_host:     str
    db_port:     int
    db_name:     str
    db_user:     str
    db_password: str

    # JWT
    jwt_secret_key:       str
    access_token_expire:  int   # seconds — default 15 minutes
    refresh_token_expire: int   # seconds — default 30 days

    # App
    app_env: str

    @property
    def db_dsn(self) -> str:
        return (
            f"host={self.db_host} port={self.db_port} "
            f"dbname={self.db_name} user={self.db_user} "
            f"password={self.db_password}"
        )

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    def validate(self) -> None:
        """Raise if any critical security settings are misconfigured."""
        if len(self.jwt_secret_key) < 32:
            raise ValueError(
                "JWT_SECRET_KEY must be at least 32 characters. "
                "Generate one: python -c \"import secrets; print(secrets.token_hex(32))\""
            )


def load_settings(env_file: str | None = None) -> Settings:
    """Load settings from environment, optionally reading a .env file first."""
    if env_file:
        _load_env_file(env_file)

    settings = Settings(
        db_host=os.getenv("DB_HOST", "localhost"),
        db_port=int(os.getenv("DB_PORT", "5432")),
        db_name=os.getenv("DB_NAME", "auth_db"),
        db_user=os.getenv("DB_USER", "postgres"),
        db_password=os.getenv("DB_PASSWORD", ""),
        jwt_secret_key=os.getenv("JWT_SECRET_KEY", "change-me-in-production-min-32-chars"),
        access_token_expire=int(os.getenv("ACCESS_TOKEN_EXPIRE", "900")),
        refresh_token_expire=int(os.getenv("REFRESH_TOKEN_EXPIRE", str(30 * 24 * 3600))),
        app_env=os.getenv("APP_ENV", "development"),
    )
    return settings


def _load_env_file(path: str) -> None:
    """Parse a .env file and populate os.environ."""
    import pathlib
    p = pathlib.Path(path)
    if not p.exists():
        return
    for line in p.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key   = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value
