from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from src.utils.config import AppConfig


@dataclass(frozen=True)
class AzureOpenAIClient:
    endpoint: str
    api_key: str
    deployment: str
    api_version: str
    timeout_seconds: int = 30
    max_retries: int = 2

    @classmethod
    def from_app_config(cls, config: AppConfig) -> "AzureOpenAIClient | None":
        if not config.openai_is_configured():
            return None
        return cls(
            endpoint=config.azure_openai_endpoint,
            api_key=config.azure_openai_api_key,
            deployment=config.azure_openai_deployment,
            api_version=config.azure_openai_api_version,
        )

    def _url(self) -> str:
        base = self.endpoint.rstrip("/")
        if "/openai/" in base:
            return f"{base}/chat/completions?api-version={self.api_version}"
        return (
            f"{base}/openai/deployments/{self.deployment}/chat/completions"
            f"?api-version={self.api_version}"
        )

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        temperature: float = 0.1,
        max_tokens: int = 1400,
    ) -> dict[str, Any]:
        payload = {
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self._url(),
            data=data,
            headers={
                "Content-Type": "application/json",
                "api-key": self.api_key,
            },
            method="POST",
        )

        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                    body = response.read().decode("utf-8")
                parsed = json.loads(body)
                content = parsed["choices"][0]["message"]["content"]
                return json.loads(content)
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError) as exc:
                last_error = exc
                if attempt >= self.max_retries:
                    break
                time.sleep(1 + attempt)

        raise RuntimeError(f"Azure OpenAI request failed: {last_error}") from last_error
