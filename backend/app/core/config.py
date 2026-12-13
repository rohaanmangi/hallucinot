from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / ".env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,
    )

    app_name: str = "HalluciNot API"
    app_env: str = "development"
    log_level: str = "INFO"
    database_url: SecretStr
    cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    project_storage_root: Path = PROJECT_ROOT / "var" / "projects"
    zip_max_bytes: int = Field(default=50 * 1024 * 1024, ge=1_048_576, le=100 * 1024 * 1024)
    archive_max_unpacked_bytes: int = Field(
        default=200 * 1024 * 1024, ge=10 * 1024 * 1024, le=1024 * 1024 * 1024
    )
    archive_max_entries: int = Field(default=5000, ge=1, le=20_000)
    archive_max_file_bytes: int = Field(default=5 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    github_timeout_seconds: int = Field(default=20, ge=3, le=60)
    max_scan_python_files: int = Field(default=2000, ge=1, le=10_000)
    max_scan_source_bytes: int = Field(
        default=50 * 1024 * 1024, ge=1 * 1024 * 1024, le=500 * 1024 * 1024
    )
    scan_timeout_seconds: int = Field(default=240, ge=30, le=900)
    analyzer_timeout_seconds: int = Field(default=45, ge=5, le=180)
    analyzer_output_max_bytes: int = Field(
        default=4 * 1024 * 1024, ge=64 * 1024, le=16 * 1024 * 1024
    )
    max_queued_scans: int = Field(default=20, ge=1, le=100)
    llm_base_url: str | None = None
    llm_model: str | None = None
    llm_api_key: SecretStr | None = None
    llm_timeout_seconds: int = Field(default=30, ge=5, le=120)
    llm_max_output_tokens: int = Field(default=1200, ge=128, le=4096)
    agent_finding_context_max_bytes: int = Field(default=8 * 1024, ge=1024, le=32 * 1024)

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
