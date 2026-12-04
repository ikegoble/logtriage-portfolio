"""Open a database connection only for commands that need storage."""

import os
from contextlib import contextmanager


class StorageError(ValueError):
    """A database setting, incident, or storage operation could not be used."""


@contextmanager
def connect():
    url = os.getenv("DATABASE_URL", "").strip()
    if not url:
        raise StorageError("Set DATABASE_URL in your shell to use PostgreSQL.")

    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError:
        raise StorageError("Install the database driver with python -m pip install -r requirements.txt.") from None

    try:
        with psycopg.connect(url, connect_timeout=5, row_factory=dict_row) as connection:
            yield connection
    except (psycopg.errors.UndefinedTable, psycopg.errors.InvalidSchemaName):
        raise StorageError("Initialize the database with python -m src.main incidents init.") from None
    except psycopg.OperationalError:
        raise StorageError("Could not reach PostgreSQL. Check DATABASE_URL and the database server.") from None
    except psycopg.Error as exc:
        code = exc.sqlstate or "unavailable"
        raise StorageError(f"PostgreSQL rejected the operation (SQLSTATE {code}).") from None
