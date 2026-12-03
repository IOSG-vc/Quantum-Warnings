"""Config loading: config.yaml for settings, environment variables for secrets."""

from __future__ import annotations

import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path) -> None:
    """Load KEY=VALUE lines from .env without overriding the real environment."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def load_yaml(path: str | Path) -> dict:
    p = Path(path)
    if not p.is_absolute():
        p = ROOT / p
    with open(p) as f:
        return yaml.safe_load(f) or {}


def load_config(path: str | Path = "config.yaml") -> dict:
    load_dotenv(ROOT / ".env")
    cfg = load_yaml(path)
    cfg["_secrets"] = {
        "slack_webhook": os.environ.get("SLACK_WEBHOOK_URL", "").strip(),
        "sorsa_key": os.environ.get("SORSA_API_KEY", "").strip(),
        "github_token": os.environ.get("GITHUB_TOKEN", "").strip(),
    }
    if os.environ.get("ETH_RPC_URL"):
        cfg.setdefault("eth", {})["rpc_url"] = os.environ["ETH_RPC_URL"].strip()
    state = cfg.get("state_path", "data/qwatch.db")
    cfg["state_path"] = str(ROOT / state) if not Path(state).is_absolute() else state
    return cfg
