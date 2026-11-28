import re
import stat

import pytest
from pydantic import ValidationError

from app.core.config import MigrationSettings, Settings, WorkerSettings
from scripts.init_db_credentials import PASSWORD_KEYS, initialize


@pytest.mark.parametrize(
    ("model", "variable", "role"),
    [
        (Settings, "FORENSIX_API_PASSWORD", "forensix_api"),
        (WorkerSettings, "FORENSIX_WORKER_PASSWORD", "forensix_worker"),
        (MigrationSettings, "FORENSIX_MIGRATOR_PASSWORD", "forensix_migrator"),
    ],
)
def test_runtime_configuration_never_uses_bootstrap_credential(monkeypatch, model, variable, role):
    monkeypatch.setenv("POSTGRES_USER", "bootstrap")
    monkeypatch.setenv("POSTGRES_PASSWORD", "bootstrap-secret")
    monkeypatch.delenv(variable, raising=False)
    with pytest.raises(ValidationError):
        model(_env_file=None)
    monkeypatch.setenv(variable, "special:@/%$?#")
    settings = model(_env_file=None)
    assert settings.database_url.username == role
    assert settings.database_url.password == "special:@/%$?#"
    assert "special" not in repr(settings)


def test_credentials_preserve_existing_bootstrap_and_are_idempotent(tmp_path):
    path = tmp_path / ".env"
    original = "POSTGRES_USER=legacy_admin\nPOSTGRES_PASSWORD='legacy :@%$# password'\n"
    path.write_text(original + "FORENSIX_API_PASSWORD='' # unset\n")
    initialize(path, existing=True)
    first = path.read_text()
    assert first.startswith(original)
    passwords = [
        re.search(rf"^{key}=([0-9a-f]{{64}})$", first, re.M).group(1) for key in PASSWORD_KEYS[1:]
    ]
    assert len(set(passwords)) == len(PASSWORD_KEYS) - 1
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    initialize(path, existing=True)
    assert path.read_text() == first


def test_existing_setup_refuses_missing_bootstrap_secret(tmp_path):
    path = tmp_path / ".env"
    path.write_text("POSTGRES_PASSWORD=\n")
    with pytest.raises(ValueError, match="original POSTGRES_PASSWORD"):
        initialize(path, existing=True)
    assert path.read_text() == "POSTGRES_PASSWORD=\n"
