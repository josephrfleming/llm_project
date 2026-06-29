from dataclasses import dataclass
from os import getenv

try:
    from dotenv import load_dotenv
except ModuleNotFoundError:
    def load_dotenv() -> bool:
        return False


@dataclass(frozen=True)
class Settings:
    openai_api_key: str | None
    anthropic_api_key: str | None
    google_cloud_project: str | None
    google_cloud_location: str


def load_settings() -> Settings:
    load_dotenv()
    return Settings(
        openai_api_key=getenv("OPENAI_API_KEY"),
        anthropic_api_key=getenv("ANTHROPIC_API_KEY"),
        google_cloud_project=getenv("GOOGLE_CLOUD_PROJECT"),
        google_cloud_location=getenv("GOOGLE_CLOUD_LOCATION", "us-central1"),
    )
