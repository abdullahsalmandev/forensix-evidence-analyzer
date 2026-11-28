from alembic import context
from sqlalchemy import text

from app import models  # noqa: F401 - register mapped tables for autogeneration.
from app.core.config import MigrationSettings
from app.db.base import Base
from app.db.names import APP_SCHEMA
from app.db.session import build_engine


def include_name(name, type_, parent_names):
    if type_ == "schema":
        return name == APP_SCHEMA
    if type_ == "table":
        return parent_names["schema_name"] == APP_SCHEMA
    return True


options = {
    "target_metadata": Base.metadata,
    "version_table_schema": APP_SCHEMA,
    "include_schemas": True,
    "include_name": include_name,
}

if context.is_offline_mode():
    context.configure(dialect_name="postgresql", literal_binds=True, **options)
    with context.begin_transaction():
        context.run_migrations()
else:
    engine = build_engine(MigrationSettings(), statement_timeout=0)
    try:
        with engine.begin() as connection:
            connection.execute(text("SELECT pg_advisory_xact_lock(189472031, 3)"))
            context.configure(connection=connection, **options)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()
