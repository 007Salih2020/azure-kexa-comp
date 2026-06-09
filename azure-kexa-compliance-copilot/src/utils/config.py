from __future__ import annotations

import importlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.utils.paths import CONFIGS_DIR, ROOT_DIR


def _optional_yaml_loader():
    try:
        return importlib.import_module("yaml")
    except ModuleNotFoundError:
        return None


def load_structured_file(path: Path | str) -> Any:
    target = Path(path)
    content = target.read_text(encoding="utf-8")
    try:
        return json.loads(content)
    except json.JSONDecodeError:
        yaml = _optional_yaml_loader()
        if yaml is None:
            raise ValueError(
                f"{target} is not JSON-compatible YAML and PyYAML is not installed."
            ) from None
        return yaml.safe_load(content)


def load_env_file(path: Path | None = None) -> None:
    env_path = path or (ROOT_DIR / ".env")
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if value.startswith(("'", '"')) and value.endswith(("'", '"')) and len(value) >= 2:
            value = value[1:-1]
        os.environ.setdefault(key, value)

    if "AZURE_OPENAI_DEPLOYMENT" not in os.environ and "DEPLOYMENT_NAME_CHAT" in os.environ:
        os.environ["AZURE_OPENAI_DEPLOYMENT"] = os.environ["DEPLOYMENT_NAME_CHAT"]


def resolve_relative_path(value: str | Path, base: Path = ROOT_DIR) -> Path:
    candidate = Path(value)
    return candidate if candidate.is_absolute() else (base / candidate).resolve()


def _default_kexa_workdir() -> str:
    sibling = (ROOT_DIR.parent / "Kexa").resolve()
    return str(sibling) if sibling.exists() else ""


@dataclass(frozen=True)
class AppConfig:
    azure_tenant_id: str = ""
    azure_client_id: str = ""
    azure_client_secret: str = ""
    azure_subscription_id: str = ""
    azure_openai_endpoint: str = ""
    azure_openai_api_key: str = ""
    azure_openai_deployment: str = ""
    azure_openai_api_version: str = "2024-10-21"
    teams_webhook_url: str = ""
    kexa_image: str = "kexa/kexa:latest"
    kexa_workdir: str = field(default_factory=_default_kexa_workdir)
    kexa_default_timeout_seconds: int = 900

    @classmethod
    def from_env(cls) -> "AppConfig":
        load_env_file()
        timeout_raw = os.getenv("KEXA_DEFAULT_TIMEOUT_SECONDS", "900").strip() or "900"
        return cls(
            azure_tenant_id=os.getenv("AZURE_TENANT_ID", ""),
            azure_client_id=os.getenv("AZURE_CLIENT_ID", ""),
            azure_client_secret=os.getenv("AZURE_CLIENT_SECRET", ""),
            azure_subscription_id=os.getenv("AZURE_SUBSCRIPTION_ID", ""),
            azure_openai_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT", ""),
            azure_openai_api_key=os.getenv("AZURE_OPENAI_API_KEY", ""),
            azure_openai_deployment=os.getenv("AZURE_OPENAI_DEPLOYMENT", ""),
            azure_openai_api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2024-10-21"),
            teams_webhook_url=os.getenv("TEAMS_WEBHOOK_URL", ""),
            kexa_image=os.getenv("KEXA_IMAGE", "kexa/kexa:latest"),
            kexa_workdir=os.getenv("KEXA_WORKDIR", _default_kexa_workdir()),
            kexa_default_timeout_seconds=int(timeout_raw),
        )

    def azure_environment_for_kexa(self) -> dict[str, str]:
        return {
            "KEXAIO_AZURETENANTID": self.azure_tenant_id,
            "KEXAIO_AZURECLIENTID": self.azure_client_id,
            "KEXAIO_AZURECLIENTSECRET": self.azure_client_secret,
            "KEXAIO_SUBSCRIPTIONID": self.azure_subscription_id,
        }

    def openai_is_configured(self) -> bool:
        return all(
            [
                self.azure_openai_endpoint,
                self.azure_openai_api_key,
                self.azure_openai_deployment,
                self.azure_openai_api_version,
            ]
        )

    def azure_scan_is_configured(self) -> bool:
        return all(
            [
                self.azure_tenant_id,
                self.azure_client_id,
                self.azure_client_secret,
                self.azure_subscription_id,
            ]
        )


@dataclass(frozen=True)
class ProfileConfig:
    profile: str
    description: str
    rules_directory: str
    special_config: dict[str, Any]
    rule_files: list[str] = field(default_factory=list)
    extra_args: list[str] = field(default_factory=list)

    @property
    def rules_path(self) -> Path:
        return resolve_relative_path(self.rules_directory)


def load_app_config() -> AppConfig:
    return AppConfig.from_env()


def load_profile_config(profile: str) -> ProfileConfig:
    config_path = CONFIGS_DIR / "kexa" / profile / "config.yaml"
    payload = load_structured_file(config_path)
    return ProfileConfig(
        profile=payload["profile"],
        description=payload["description"],
        rules_directory=payload["rules_directory"],
        special_config=payload["special_config"],
        rule_files=list(payload.get("rule_files", [])),
        extra_args=list(payload.get("extra_args", [])),
    )


def mapping_catalog_paths() -> list[Path]:
    mapping_dir = CONFIGS_DIR / "mappings"
    return sorted(mapping_dir.glob("*.yaml"))
