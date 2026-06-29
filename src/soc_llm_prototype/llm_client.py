from typing import Protocol

from soc_llm_prototype.config import Settings


class LlmClient(Protocol):
    def complete(self, prompt: str) -> str:
        ...


class DryRunClient:
    def complete(self, prompt: str) -> str:
        return prompt


def build_default_client(settings: Settings) -> LlmClient:
    # Keep provider selection explicit while the prototype evolves.
    if settings.openai_api_key or settings.anthropic_api_key or settings.google_cloud_project:
        return DryRunClient()
    return DryRunClient()
