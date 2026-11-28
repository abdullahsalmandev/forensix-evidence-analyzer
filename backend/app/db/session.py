from collections.abc import Iterator

from fastapi import Request
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session

from app.core.config import DatabaseSettings
from app.db.names import SEARCH_PATH


def build_engine(settings: DatabaseSettings, *, statement_timeout: int = 5000) -> Engine:
    return create_engine(
        settings.database_url,
        pool_pre_ping=True,
        pool_timeout=3,
        hide_parameters=True,
        connect_args={
            "connect_timeout": 3,
            "require_auth": "scram-sha-256",
            "options": (
                f"-c timezone=UTC -c search_path={SEARCH_PATH} "
                f"-c statement_timeout={statement_timeout}"
            ),
        },
    )


def get_session(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as session:
        yield session


def check_connection(engine: Engine) -> None:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
