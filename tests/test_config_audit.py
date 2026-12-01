import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from app.config import SettingsManager
from app.credential_session import CredentialSet, credential_set_from_config
from app.models import AppConfig, AppSettings

TEST_PRIVATE_JWK = json.loads(
    RSAAlgorithm.to_jwk(
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
    )
)


def make_config() -> AppConfig:
    return AppConfig.model_validate(
        {
            "forgerock": {
                "base_url": "https://forgerock.example",
                "service_account_id": "service-account-id",
                "private_jwk": TEST_PRIVATE_JWK,
            },
            "cmd": {
                "base_url": "https://cmd.example",
                "lookup_path": "/searchparty",
                "delete_url": "http://cmd.example/MdmCustomService",
                "lookup_username": "cmd-lookup-user",
                "lookup_password": "cmd-lookup-password",
                "delete_username": "cmd-delete-user",
                "delete_password": "cmd-delete-password",
            },
            "cdl": {
                "base_url": "https://cdl.example",
                "token_url": "https://cdl-auth.example/oauth2/token",
                "client_id": "cdl-client",
                "client_secret": "cdl-secret",
                "tenant_id": "tenant",
            },
            "verify_delay_seconds": 0,
        }
    )


def make_settings() -> AppSettings:
    return AppSettings.from_config(make_config())


def make_credentials() -> CredentialSet:
    return credential_set_from_config(make_config())


def test_settings_round_trip_is_atomic_and_secret_free(tmp_path: Path) -> None:
    path = tmp_path / ".l2_suite" / "settings.json"
    manager = SettingsManager(path)
    settings = make_settings()

    manager.save(settings)

    assert manager.load() == settings
    text = path.read_text(encoding="utf-8")
    for secret in (
        "service-account-id",
        "cmd-lookup-user",
        "cmd-lookup-password",
        "cmd-delete-user",
        "cmd-delete-password",
        "cdl-client",
        "cdl-secret",
        TEST_PRIVATE_JWK["d"],
    ):
        assert secret not in text
    assert not list(path.parent.glob(".config-*.json"))


def test_legacy_holdings_settings_do_not_prevent_loading(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    settings = make_settings()
    legacy = settings.model_dump(mode="json")
    legacy["holdings"] = {"url": "https://holdings.example/holdings"}
    path.write_text(json.dumps(legacy), encoding="utf-8")
    manager = SettingsManager(path)

    loaded = manager.load()
    assert loaded == settings
    assert loaded is not None
    manager.save(loaded)
    assert "holdings" not in json.loads(path.read_text(encoding="utf-8"))
