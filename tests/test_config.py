import dataclasses

from app.config import Settings, _env, production_problems, settings

HARDENED = dataclasses.replace(
    settings, auth_mode="jwt", require_https=True, metrics_token="t",
    jwt_issuer="https://idp.example.com/realms/zt", database_url="postgresql://zt:s3cret@db:5432/zt",
)


def test_hardened_settings_pass():
    assert production_problems(HARDENED) == []


def test_each_dev_shortcut_is_reported():
    weak = dataclasses.replace(HARDENED, auth_mode="api_key", require_https=False, metrics_token="",
                               jwt_issuer="http://localhost:8080/realms/zt",
                               database_url="postgresql://zt:change-me@db:5432/zt")
    assert len(production_problems(weak)) == 5


def test_secret_can_come_from_a_mounted_file(tmp_path, monkeypatch):
    secret = tmp_path / "db_url"
    secret.write_text("postgresql://zt:from-file@db/zt\n")
    monkeypatch.setenv("DATABASE_URL", "postgresql://zt:from-env@db/zt")
    assert _env("DATABASE_URL") == "postgresql://zt:from-env@db/zt"
    monkeypatch.setenv("DATABASE_URL_FILE", str(secret))
    assert _env("DATABASE_URL") == "postgresql://zt:from-file@db/zt"


def test_defaults_are_safe_for_local_use():
    assert Settings().auth_mode == "jwt"
    assert Settings().environment == "development"
