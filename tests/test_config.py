from soc_llm_prototype.config import load_settings


def test_load_settings_uses_default_google_location(monkeypatch):
    monkeypatch.delenv("GOOGLE_CLOUD_LOCATION", raising=False)

    settings = load_settings()

    assert settings.google_cloud_location == "us-central1"
