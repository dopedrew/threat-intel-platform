"""Database connection parameters from the environment.

The private version of these scripts read a JSON file in a secrets directory on
one machine. Public runs get them from the environment instead, so the same
scripts work under docker compose with no files to place.
"""
import os


def db_params() -> dict:
    missing = [k for k in ("DB_NAME", "DB_USER", "DB_PASSWORD") if not os.environ.get(k)]
    if missing:
        raise SystemExit(f"missing environment variables: {', '.join(missing)} "
                         "(copy .env.example to .env and fill it in)")
    return dict(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
    )
