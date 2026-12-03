from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from inboxverdict.config import AppConfig, Secrets, load_config
from inboxverdict.models import ParsedEmail
from inboxverdict.parser import parse_eml_file

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"

PHISH = ["01_credential_phish", "02_malicious_attachment", "03_ceo_fraud"]
CLEAN = ["04_clean_newsletter", "05_clean_internal"]


@pytest.fixture
def config(tmp_path: Path) -> AppConfig:
    """The shipped config, with no secrets and throwaway databases."""
    loaded = load_config(ROOT / "config.yaml")
    loaded.secrets = Secrets()
    loaded.enrichment.cache_path = tmp_path / "cache.db"
    loaded.storage.history_path = tmp_path / "history.db"
    return loaded


@pytest.fixture
def sample(config: AppConfig) -> Callable[[str], ParsedEmail]:
    def load(name: str) -> ParsedEmail:
        return parse_eml_file(SAMPLES / f"{name}.eml", config.organisation.trusted_authserv_ids)

    return load
