"""Centralized environment-driven configuration for OBO Lakehouse Guard."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for IdP, Postgres RLS, Delta Lake ABAC, Gateway, and SIEM."""

    model_config = SettingsConfigDict(
        env_prefix="OBO_GUARD_",
        env_file=".env",
        extra="ignore",
    )

    # Assigned non-colliding ports
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5434
    postgres_db: str = "obo_guard"
    postgres_admin_user: str = "postgres"
    postgres_admin_password: str = "obo_admin_local"
    postgres_app_user: str = "app_user"
    postgres_app_password: str = "obo_app_local"

    idp_host: str = "127.0.0.1"
    idp_port: int = 8082
    idp_issuer: str = "http://127.0.0.1:8082/realms/obo-guard"
    idp_jwks_url: str = (
        "http://127.0.0.1:8082/realms/obo-guard/protocol/openid-connect/certs"
    )
    gateway_audience: str = "mcp-policy-gateway"

    gateway_host: str = "127.0.0.1"
    gateway_port: int = 8102
    streamlit_port: int = 8502

    # Local data paths for Delta Lake tables
    data_dir: Path = Path("data")
    orders_delta_path: Path = Path("data/delta/orders_gold")
    siem_delta_path: Path = Path("data/delta/siem_audit_log")

    # Security policy defaults
    default_rate_limit_per_minute: int = 60
    max_steps_per_session: int = 20
    allow_service_principal_fallback: bool = False  # Always fail-closed
    tool_registry_signing_secret: str = "local-dev-mcp-namespace-signing-key-v1"

    @property
    def postgres_app_dsn(self) -> str:
        return (
            f"postgresql://{self.postgres_app_user}:{self.postgres_app_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def postgres_admin_dsn(self) -> str:
        return (
            f"postgresql://{self.postgres_admin_user}:{self.postgres_admin_password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.postgres_db}"
        )

    @property
    def idp_base_url(self) -> str:
        return f"http://{self.idp_host}:{self.idp_port}"

    @property
    def gateway_base_url(self) -> str:
        return f"http://{self.gateway_host}:{self.gateway_port}"


def load_settings() -> Settings:
    """Return a fresh Settings instance populated from environment variables."""
    return Settings()
