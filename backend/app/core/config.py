from pathlib import Path
from typing import ClassVar
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL

from app.db.names import API_ROLE, MIGRATOR_ROLE, WORKER_ROLE

VERSION = "0.1.0"
APPLICATION = "ForensiX"
ROOT_ENV_FILE = Path(__file__).resolve().parents[3] / ".env"


class DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_ENV_FILE, extra="ignore", hide_input_in_errors=True
    )

    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "forensix"
    database_role: ClassVar[str]
    database_password: SecretStr

    @field_validator("database_password")
    @classmethod
    def require_password(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("Database password must be set for this identity")
        return value

    @property
    def database_url(self) -> URL:
        return URL.create(
            "postgresql+psycopg",
            username=self.database_role,
            password=self.database_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )


class Settings(DatabaseSettings):
    forensix_derived_root: Path = Path("/storage/derived")
    database_role = API_ROLE
    database_password: SecretStr = Field(validation_alias="FORENSIX_API_PASSWORD")
    forensix_cors_origins: list[str] = []
    forensix_preserved_root: Path = Path("/storage/preserved")
    forensix_custody_key: Path = Path("/custody/signing.key")

    @field_validator("forensix_cors_origins")
    @classmethod
    def require_explicit_origins(cls, origins: list[str]) -> list[str]:
        for origin in origins:
            parsed = urlsplit(origin)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
                or "*" in origin
                or origin != f"{parsed.scheme}://{parsed.netloc}"
            ):
                raise ValueError("CORS origins must be explicit HTTP(S) origins")
            # Accessing port validates its format and range.
            _ = parsed.port
        return origins


class WorkerSettings(DatabaseSettings):
    forensix_derived_root: Path = Path("/storage/derived")
    forensix_preserved_root: Path = Path("/storage/preserved")
    database_role = WORKER_ROLE
    database_password: SecretStr = Field(validation_alias="FORENSIX_WORKER_PASSWORD")


class MigrationSettings(DatabaseSettings):
    database_role = MIGRATOR_ROLE
    database_password: SecretStr = Field(validation_alias="FORENSIX_MIGRATOR_PASSWORD")
