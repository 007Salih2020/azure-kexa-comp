from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScanProfile:
    name: str
    description: str


PROFILE_REGISTRY = {
    "basic": ScanProfile("basic", "Azure baseline posture review"),
    "cis": ScanProfile("cis", "Azure CIS-oriented review"),
    "orphaned": ScanProfile("orphaned", "Azure orphaned-resource review"),
}


def get_profile(name: str) -> ScanProfile:
    try:
        return PROFILE_REGISTRY[name]
    except KeyError as exc:
        supported = ", ".join(sorted(PROFILE_REGISTRY))
        raise ValueError(f"Unsupported profile {name!r}. Expected one of: {supported}.") from exc


def profile_names() -> list[str]:
    return sorted(PROFILE_REGISTRY)
