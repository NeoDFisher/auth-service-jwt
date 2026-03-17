Auth Service

A JWT authentication service built with FastAPI and PostgreSQL. 
Implements refresh token rotation with theft detection, token family revocation, timing-safe login, and bcrypt password hashing.
Does use zero external JWT libraries.



Request flow::
`POST /auth/login` → `AuthService.login()` → `hash_password` verify → `_issue_tokens()` → store refresh hash → return `TokenPair`


Installing::
```bash
pip install -e .
```

Environment variables::
```bash
export DB_HOST=localhost
export DB_NAME=auth_db
export DB_USER=postgres
export DB_PASSWORD=secret
export JWT_SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
export ACCESS_TOKEN_EXPIRE=900      # 15 minutes
export REFRESH_TOKEN_EXPIRE=2592000 # 30 days
```

Starting Server::
```bash
auth-service serve --port 8000
# Interactive docs: http://localhost:8000/docs
```

API Endpoints::
| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/auth/register` | — | Create account |
| `POST` | `/auth/login` | — | Get token pair |
| `POST` | `/auth/refresh` | — | Rotate refresh token |
| `POST` | `/auth/logout` | — | Revoke current session |
| `POST` | `/auth/logout-all` | Bearer | Revoke all sessions |
| `GET` | `/auth/me` | Bearer | Get current user |
| `GET` | `/health` | — | Liveness check |

Register::
```bash
curl -X POST http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "password": "secure-password"}'
```

Login::
```bash
curl -X POST http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@example.com", "password": "secure-password"}'
# Returns: {"access_token": "...", "refresh_token": "...", "expires_in": 900}
```

Use access token::
```bash
curl http://localhost:8000/auth/me \
  -H "Authorization: Bearer <access_token>"
```

Refresh tokens::
```bash
curl -X POST http://localhost:8000/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token": "<refresh_token>"}'
```




Tests::

```bash
pytest
```
