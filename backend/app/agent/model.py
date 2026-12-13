from langchain_openai import ChatOpenAI

from app.core.config import Settings


class AgentConfigurationError(Exception):
    """Raised when model-backed agent configuration is incomplete."""


def create_chat_model(settings: Settings) -> ChatOpenAI:
    if not settings.llm_api_key or not settings.llm_model:
        raise AgentConfigurationError
    return ChatOpenAI(
        model=settings.llm_model,
        api_key=settings.llm_api_key.get_secret_value(),
        base_url=settings.llm_base_url or None,
        timeout=settings.llm_timeout_seconds,
        # Retries are centralized in app.agent.provider to avoid nested retry layers.
        max_retries=0,
        temperature=0,
        max_completion_tokens=settings.llm_max_output_tokens,
    )
