from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.main import create_app
from app.security.config import AuthSettings


@pytest.fixture
def client():
    app = create_app(
        Settings(
            FORENSIX_API_PASSWORD="example-sensitive-value",
            postgres_host="private-database",
            forensix_cors_origins=["http://localhost:3000"],
        ),
        AuthSettings(signing_secret="11" * 32),
    )

    @app.get("/api/v1/test-failure")
    def fail():
        raise RuntimeError("example-sensitive-value")

    with TestClient(app) as test_client:
        yield test_client


def test_health(client):
    response = client.get("/api/v1/health", headers={"X-Request-ID": "client-controlled"})
    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "service": "forensix-api",
        "version": "1.0.0",
    }
    assert UUID(response.headers["X-Request-ID"]).version == 4
    assert response.headers["Cache-Control"] == "no-store"


def test_system_info(client):
    response = client.get("/api/v1/system/info")
    assert response.json() == {"name": "ForensiX", "version": "1.0.0"}
    assert response.status_code == 200


def test_settings_from_environment(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("FORENSIX_API_PASSWORD=local-test\nPOSTGRES_DB=from_file\n")
    monkeypatch.delenv("POSTGRES_PORT", raising=False)
    monkeypatch.setenv("POSTGRES_HOST", "localhost")
    monkeypatch.setenv("POSTGRES_DB", "from_env")
    monkeypatch.setenv("FORENSIX_API_PASSWORD", "a:%@password")
    monkeypatch.setenv("FORENSIX_CORS_ORIGINS", '["http://localhost:3000"]')
    settings = Settings(_env_file=env_file)
    assert settings.database_url.host == "localhost"
    assert settings.database_url.port == 5432
    assert settings.database_url.database == "from_env"
    assert settings.database_url.password == "a:%@password"
    assert settings.forensix_cors_origins == ["http://localhost:3000"]


@pytest.mark.parametrize("origin", ["*", "null", "http://localhost/path", "http://user@localhost"])
def test_cors_requires_explicit_origin(origin):
    with pytest.raises(ValidationError):
        Settings(FORENSIX_API_PASSWORD="test", forensix_cors_origins=[origin])


def test_cors_allowlist(client):
    allowed = client.get("/api/v1/health", headers={"Origin": "http://localhost:3000"})
    blocked = client.get("/api/v1/health", headers={"Origin": "https://untrusted.example"})
    assert allowed.headers["Access-Control-Allow-Origin"] == "http://localhost:3000"
    assert "X-Request-ID" in allowed.headers["Access-Control-Expose-Headers"]
    assert "Access-Control-Allow-Origin" not in blocked.headers


def test_readiness_when_connected(client, monkeypatch):
    calls = []
    monkeypatch.setattr("app.api.v1.routes.check_connection", calls.append)
    response = client.get("/api/v1/health/ready")
    assert calls == [client.app.state.engine]
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_readiness_when_disconnected(client, monkeypatch):
    def fail(_engine):
        raise OperationalError(None, None, Exception("example-sensitive-value private-database"))

    monkeypatch.setattr("app.api.v1.routes.check_connection", fail)
    response = client.get("/api/v1/health/ready")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "service_unavailable"
    assert response.json()["error"]["request_id"] == response.headers["X-Request-ID"]
    assert client.get("/api/v1/health").status_code == 200
    assert "example-sensitive-value" not in response.text
    assert "private-database" not in response.text


@pytest.mark.parametrize(
    ("method", "path", "status", "code"),
    [
        ("GET", "/api/v1/missing", 404, "not_found"),
        ("POST", "/api/v1/health", 405, "method_not_allowed"),
        ("GET", "/api/v1/test-failure", 500, "internal_server_error"),
    ],
)
def test_error_envelope(client, method, path, status, code):
    response = client.request(method, path)
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert response.json()["error"]["request_id"] == response.headers["X-Request-ID"]
    assert "example-sensitive-value" not in response.text


def test_openapi_and_public_responses_exclude_sensitive_settings(client):
    for path in ("/openapi.json", "/docs", "/api/v1/health", "/api/v1/system/info"):
        response = client.get(path)
        assert response.status_code == 200
        for sensitive in ("example-sensitive-value", "private-database", "postgresql+psycopg"):
            assert sensitive not in response.text
