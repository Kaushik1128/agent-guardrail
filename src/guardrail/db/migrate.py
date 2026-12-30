"""Applies numbered SQL files, each once. Run with the owner's credentials, not the gateway's."""

import re
from importlib import resources

import asyncpg

_LOCK_ID = 7_402_026
_LOGIN = re.compile(r"[a-z_][a-z0-9_]{0,62}")


async def migrate(admin_url: str) -> list[str]:
    """Apply pending migrations and return their names."""
    files = sorted(
        (f for f in resources.files("guardrail.db.migrations").iterdir() if f.name[-4:] == ".sql"),
        key=lambda f: f.name,
    )
    connection = await asyncpg.connect(admin_url)
    try:
        async with connection.transaction():
            await connection.execute("SELECT pg_advisory_xact_lock($1)", _LOCK_ID)
            await connection.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations"
                " (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
            )
            rows = await connection.fetch("SELECT name FROM schema_migrations")
            done = {row["name"] for row in rows}
            pending = [f for f in files if f.name not in done]
            for file in pending:
                await connection.execute(file.read_text(encoding="utf-8"))
                await connection.execute(
                    "INSERT INTO schema_migrations (name) VALUES ($1)", file.name
                )
            return [f.name for f in pending]
    finally:
        await connection.close()


async def ensure_login(admin_url: str, login: str, password: str) -> None:
    """Create or update the gateway's login as a plain member of `guardrail_app`."""
    if not _LOGIN.fullmatch(login):
        raise ValueError("invalid login name")
    connection = await asyncpg.connect(admin_url)
    try:
        exists = await connection.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", login)
        verb = "ALTER" if exists else "CREATE"
        # Role statements take no parameters, so the server quotes the values.
        statement = await connection.fetchval(
            "SELECT format('%s ROLE %I LOGIN PASSWORD %L', $1::text, $2::text, $3::text)",
            verb,
            login,
            password,
        )
        await connection.execute(statement)
        await connection.execute(f"GRANT guardrail_app TO {login}")
    finally:
        await connection.close()
