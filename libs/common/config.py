"""Configuração central, lida de variáveis de ambiente / arquivo .env."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "XDR Platform"
    environment: str = "dev"

    database_url: str = "sqlite:///./xdr.db"
    redis_url: str = "redis://localhost:6379/0"

    # "kafka" em produção/compose, "memory" para testes e desenvolvimento local.
    event_bus: str = "memory"
    kafka_bootstrap: str = "localhost:9092"

    opensearch_url: str | None = None
    opensearch_index: str = "xdr-alerts"

    # Sem valor padrão de propósito: a aplicação não sobe sem um segredo definido.
    jwt_secret: str = Field(min_length=32)
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60

    # Usuário admin criado na primeira subida, se definido.
    admin_username: str | None = None
    admin_password: str | None = None

    yara_rules_dir: str = "rules/yara"
    sigma_rules_dir: str = "rules/sigma"

    otel_console: bool = False


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
