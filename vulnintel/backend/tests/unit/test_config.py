from app.core.config import Settings


def test_settings_defaults_without_secrets() -> None:
    settings = Settings()
    assert settings.app_name == "VulnIntel"
    assert settings.environment in {"development", "test", "production"}
