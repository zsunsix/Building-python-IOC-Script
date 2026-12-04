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
    # "redis" no compose; "memory" em testes e desenvolvimento local.
    cache_backend: str = "memory"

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

    # Threat intelligence (Fase 2). Cada feed só é ativado se a configuração existir.
    intel_sync_interval: int = 3600
    intel_first_sync_days: int = 30
    misp_url: str | None = None
    misp_api_key: str | None = None
    misp_verify_tls: bool = True
    misp_confidence: int = 70
    otx_api_key: str | None = None
    otx_confidence: int = 60
    taxii_collection_url: str | None = None
    taxii_username: str | None = None
    taxii_password: str | None = None
    taxii_confidence: int = 60
    virustotal_api_key: str | None = None
    sslbl_ja3_enabled: bool = False
    sslbl_confidence: int = 75

    # Detecção avançada (Fase 3).
    dga_threshold: float = 0.8
    dga_allowlist: str = ""  # sufixos separados por vírgula, ex.: "crwdcntrl.net,empresa.com.br"
    ml_enabled: bool = True
    ml_min_host_events: int = 500

    # SOAR (Fase 4)
    playbooks_dir: str = "rules/playbooks"
    soar_webhook_url: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
