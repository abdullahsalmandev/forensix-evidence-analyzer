from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.config import ROOT_ENV_FILE


class AuthSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=ROOT_ENV_FILE,
        env_prefix="FORENSIX_AUTH_",
        extra="ignore",
        hide_input_in_errors=True,
    )

    signing_secret: SecretStr
    origin: str = "http://127.0.0.1:3000"
    issuer: str = Field(default="forensix", min_length=1)
    audience: str = Field(default="forensix-workbench", min_length=1)
    access_seconds: int = Field(default=900, ge=30, le=900)
    refresh_seconds: int = Field(default=604800, ge=60, le=604800)
    csrf_seconds: int = Field(default=7200, ge=60, le=86400)
    throttle_seconds: int = Field(default=300, ge=30, le=900)
    account_limit: int = Field(default=8, ge=1, le=100)
    network_limit: int = Field(default=40, ge=1, le=300)
    global_limit: int = Field(default=60, ge=1, le=600)

    @field_validator("signing_secret")
    @classmethod
    def valid_secret(cls, secret: SecretStr) -> SecretStr:
        value = secret.get_secret_value()
        if len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
            raise ValueError("Signing secret must contain 32 random bytes encoded as lowercase hex")
        return secret

    @field_validator("origin")
    @classmethod
    def valid_origin(cls, value: str) -> str:
        parsed = urlsplit(value)
        _ = parsed.port
        local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            not parsed.hostname
            or parsed.username is not None
            or value != f"{parsed.scheme}://{parsed.netloc}"
            or (parsed.scheme != "https" and not (parsed.scheme == "http" and local))
        ):
            raise ValueError("Set an exact HTTPS origin or a loopback HTTP development origin")
        return value

    @property
    def secure(self) -> bool:
        return self.origin.startswith("https://")

    @property
    def key(self) -> bytes:
        return bytes.fromhex(self.signing_secret.get_secret_value())
