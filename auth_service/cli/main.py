"""
auth_service/cli/main.py
-------------------------
CLI entry point.
"""

from __future__ import annotations

import argparse
import sys


def cmd_serve(args) -> int:
    import uvicorn
    from auth_service.api.app import app, init_app
    from auth_service.config import load_settings
    from auth_service.service import AuthService
    from auth_service.storage.database import AuthStore

    settings = load_settings(args.env_file)
    settings.validate()

    store   = AuthStore(settings.db_dsn)
    service = AuthService(store, settings)
    init_app(service)

    print(f"\n  Auth Service — http://{args.host}:{args.port}")
    print(f"  Docs: http://{args.host}:{args.port}/docs\n")

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auth-service",
        description="JWT authentication service.",
    )
    sub = parser.add_subparsers(dest="command", metavar="command")
    sub.required = True

    p = sub.add_parser("serve", help="Start the API server")
    p.add_argument("--host",     default="0.0.0.0")
    p.add_argument("--port",     type=int, default=8000)
    p.add_argument("--env-file", default=".env", help="Path to .env file")

    return parser


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()
    sys.exit({"serve": cmd_serve}[args.command](args))


if __name__ == "__main__":
    main()
