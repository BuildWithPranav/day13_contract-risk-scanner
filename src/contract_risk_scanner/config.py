from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = Field(default="development", alias="APP_ENV")
    host: str = Field(default="0.0.0.0", alias="HOST")
    port: int = Field(default=8000, alias="PORT")
    public_base_url: str = Field(default="http://localhost:8000", alias="PUBLIC_BASE_URL")
    storage_dir: Path = Field(default=Path("storage"), alias="STORAGE_DIR")
    max_upload_mb: int = Field(default=30, alias="MAX_UPLOAD_MB")

    openai_api_key: SecretStr | None = Field(default=None, alias="OPENAI_API_KEY")
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")
    openai_timeout_seconds: int = Field(default=60, alias="OPENAI_TIMEOUT_SECONDS")

    slack_signing_secret: SecretStr | None = Field(default=None, alias="SLACK_SIGNING_SECRET")
    slack_bot_token: SecretStr | None = Field(default=None, alias="SLACK_BOT_TOKEN")
    slack_default_channel: str | None = Field(default=None, alias="SLACK_DEFAULT_CHANNEL")

    google_service_account_json: Path | None = Field(default=None, alias="GOOGLE_SERVICE_ACCOUNT_JSON")
    google_drive_folder_id: str | None = Field(default=None, alias="GOOGLE_DRIVE_FOLDER_ID")
    drive_poll_enabled: bool = Field(default=False, alias="DRIVE_POLL_ENABLED")
    drive_poll_seconds: int = Field(default=60, alias="DRIVE_POLL_SECONDS")

    api_token: SecretStr = Field(default=SecretStr("change-me-local-token"), alias="API_TOKEN")
    report_url_ttl_seconds: int = Field(default=86_400, alias="REPORT_URL_TTL_SECONDS")

    @property
    def upload_dir(self) -> Path:
        """Directory used for raw uploaded PDFs."""
        return self.storage_dir / "uploads"

    @property
    def report_dir(self) -> Path:
        """Directory used for generated reports."""
        return self.storage_dir / "reports"

    @property
    def has_openai(self) -> bool:
        """Whether LLM enrichment should be enabled."""
        return bool(self.openai_api_key and self.openai_api_key.get_secret_value().strip())

    @property
    def has_slack(self) -> bool:
        """Whether Slack integration should be enabled."""
        return bool(self.slack_bot_token and self.slack_bot_token.get_secret_value().strip())


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    settings = Settings()
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    settings.report_dir.mkdir(parents=True, exist_ok=True)
    return settings
