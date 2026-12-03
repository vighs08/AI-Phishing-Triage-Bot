"""Typed configuration (config.yaml) and secrets (.env)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from inboxverdict.errors import ConfigError

CONFIG_ENV_VAR = "INBOXVERDICT_CONFIG"


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReportConfig(_Section):
    analyst: str = "SOC Analyst"
    tlp: Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"] = "TLP:AMBER"
    browser_path: str = ""


class OrganisationConfig(_Section):
    internal_domains: list[str] = []
    trusted_authserv_ids: list[str] = []
    vip_names: list[str] = []


class ScoringConfig(_Section):
    malicious_threshold: int = Field(default=70, ge=1, le=100)
    suspicious_threshold: int = Field(default=35, ge=1, le=100)
    intel_malicious_points: int = 40
    intel_suspicious_points: int = 15
    rule_weights: dict[str, int] = {}


class Brand(_Section):
    name: str
    domains: list[str]


class HeuristicsConfig(_Section):
    lookalike_max_distance: int = 2
    brands: list[Brand] = []
    url_shorteners: list[str] = []
    risky_extensions: list[str] = []
    urgency_phrases: list[str] = []
    credential_phrases: list[str] = []
    payment_phrases: list[str] = []


class EnrichmentConfig(_Section):
    timeout_seconds: float = 10
    cache_ttl_hours: float = 24
    cache_path: Path = Path("data/cache.db")
    max_rate_limit_wait_seconds: float = 5
    virustotal_per_minute: int = Field(default=4, ge=1)
    abuseipdb_per_minute: int = Field(default=30, ge=1)
    urlhaus_per_minute: int = Field(default=30, ge=1)


class ModelPrice(_Section):
    """USD per million tokens."""

    input: float
    output: float


class AIConfig(_Section):
    enabled: bool = True
    provider: Literal["anthropic", "openai_compatible"] = "anthropic"
    model: str = "claude-haiku-5-5"
    effort: Literal["low", "medium", "high"] = "medium"
    max_tokens: int = 8000
    timeout_seconds: float = 60
    base_url: str = "https://api.openai.com/v1"
    min_confidence_to_clear: int = Field(default=80, ge=0, le=100)
    pricing: dict[str, ModelPrice] = {}


class MailboxConfig(_Section):
    host: str = "imap.gmail.com"
    port: int = 993
    folder: str = "INBOX"
    trusted_authserv_ids: list[str] = ["mx.google.com"]
    timeout_seconds: float = 30


class StorageConfig(_Section):
    history_path: Path = Path("data/history.db")


class LoggingConfig(_Section):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "WARNING"
    json_format: bool = True


class Secrets(BaseModel):
    """API keys and the mailbox login. SecretStr keeps them out of logs and tracebacks."""

    anthropic: SecretStr | None = None
    openai: SecretStr | None = None
    virustotal: SecretStr | None = None
    abuseipdb: SecretStr | None = None
    urlhaus: SecretStr | None = None
    mailbox_address: SecretStr | None = None
    mailbox_password: SecretStr | None = None


class AppConfig(_Section):
    report: ReportConfig = ReportConfig()
    organisation: OrganisationConfig = OrganisationConfig()
    scoring: ScoringConfig = ScoringConfig()
    heuristics: HeuristicsConfig = HeuristicsConfig()
    enrichment: EnrichmentConfig = EnrichmentConfig()
    ai: AIConfig = AIConfig()
    mailbox: MailboxConfig = MailboxConfig()
    storage: StorageConfig = StorageConfig()
    logging: LoggingConfig = LoggingConfig()
    secrets: Secrets = Field(default_factory=Secrets, exclude=True)


_SECRET_VARS = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "virustotal": "VIRUSTOTAL_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "urlhaus": "URLHAUS_AUTH_KEY",
    "mailbox_address": "MAILBOX_ADDRESS",
    "mailbox_password": "MAILBOX_APP_PASSWORD",
}


def load_secrets(env_file: Path) -> Secrets:
    """Read keys from the environment, falling back to the .env file."""
    file_values = dotenv_values(env_file) if env_file.is_file() else {}
    found: dict[str, SecretStr] = {}
    for field, variable in _SECRET_VARS.items():
        value = (os.environ.get(variable) or file_values.get(variable) or "").strip()
        if value:
            found[field] = SecretStr(value)
    return Secrets(**found)


def load_config(path: Path | None = None) -> AppConfig:
    """Load configuration. Relative data paths resolve next to the config file."""
    config_path = path or Path(os.environ.get(CONFIG_ENV_VAR, "config.yaml"))
    if not config_path.is_file():
        raise ConfigError(
            f"Configuration file not found: {config_path}. "
            f"Run from the project folder, pass --config, or set {CONFIG_ENV_VAR}."
        )
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        config = AppConfig.model_validate(raw)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{config_path} is not valid YAML: {exc}") from exc
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first["loc"])
        raise ConfigError(f"Invalid setting '{location}' in {config_path}: {first['msg']}") from exc

    root = config_path.resolve().parent
    config.enrichment.cache_path = root / config.enrichment.cache_path
    config.storage.history_path = root / config.storage.history_path
    config.secrets = load_secrets(root / ".env")
    return config
