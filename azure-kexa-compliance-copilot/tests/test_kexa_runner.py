from pathlib import Path

import pytest

from src.runner.kexa_runner import KexaRunError, _prepare_rules_directory, _rule_file_has_entries
from src.utils.config import AppConfig, ProfileConfig


VALID_RULE_FILE = """- version: 1.0.0
  rules:
    - name: "sample-rule"
      description: "Sample rule"
"""


INVALID_RULE_FILE = """- version: 1.0.0
  rules:
"""


def _write_rule_file(directory: Path, filename: str, content: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / filename
    target.write_text(content, encoding="utf-8")
    return target


def test_rule_file_has_entries_detects_empty_rules(tmp_path: Path) -> None:
    invalid_rule = _write_rule_file(tmp_path, "azureOrphanResources.yaml", INVALID_RULE_FILE)

    assert _rule_file_has_entries(invalid_rule) is False


def test_prepare_rules_directory_falls_back_to_kexa_workdir(tmp_path: Path) -> None:
    sample_rules_dir = tmp_path / "sample-rules"
    kexa_workdir = tmp_path / "Kexa"
    fallback_rules_dir = kexa_workdir / "rules"
    rule_name = "azureOrphanResources.yaml"

    _write_rule_file(sample_rules_dir, rule_name, INVALID_RULE_FILE)
    fallback_rule = _write_rule_file(fallback_rules_dir, rule_name, VALID_RULE_FILE)

    profile_config = ProfileConfig(
        profile="orphaned",
        description="Test orphaned profile",
        rules_directory=str(sample_rules_dir),
        special_config={},
        rule_files=[rule_name],
    )
    app_config = AppConfig(kexa_workdir=str(kexa_workdir))

    staged_rules_dir = _prepare_rules_directory(app_config, profile_config, tmp_path / "run")

    staged_rule = staged_rules_dir / rule_name
    assert staged_rule.exists()
    assert staged_rule.read_text(encoding="utf-8") == fallback_rule.read_text(encoding="utf-8")


def test_prepare_rules_directory_raises_when_no_valid_rule_exists(tmp_path: Path) -> None:
    sample_rules_dir = tmp_path / "sample-rules"
    rule_name = "azureOrphanResources.yaml"
    _write_rule_file(sample_rules_dir, rule_name, INVALID_RULE_FILE)

    profile_config = ProfileConfig(
        profile="orphaned",
        description="Test orphaned profile",
        rules_directory=str(sample_rules_dir),
        special_config={},
        rule_files=[rule_name],
    )
    app_config = AppConfig(kexa_workdir=str(tmp_path / "missing-kexa"))

    with pytest.raises(KexaRunError, match="Unable to resolve a valid Kexa rule file"):
        _prepare_rules_directory(app_config, profile_config, tmp_path / "run")
