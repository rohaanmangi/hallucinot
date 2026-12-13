from pydantic import SecretStr

from app.agent.model import create_chat_model
from app.core.config import Settings


def test_chat_model_disables_sdk_retry_for_centralized_provider_policy():
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://user:synthetic@localhost/hallucinot"),
        llm_api_key=SecretStr("synthetic-test-key"),
        llm_model="synthetic-tool-model",
        llm_timeout_seconds=19,
    )

    model = create_chat_model(settings)

    assert model.max_retries == 0
    assert model.request_timeout == 19
