"""Model-independent LLM adapter interface for pact (outputs are always treated as Tainted)."""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Protocol


class ModelAdapter(Protocol):
    def reason(self, prompt: str, context: Any = None) -> str: ...


class DeterministicMockModelAdapter:
    """Offline deterministic model stub for tests and simulator runs."""

    def __init__(self, canned: dict[str, str] | None = None) -> None:
        self.canned = canned or {}

    def reason(self, prompt: str, context: Any = None) -> str:
        if prompt in self.canned:
            return self.canned[prompt]
        return json.dumps({"prompt": prompt, "context": context, "decision": "simulated_model_output"})


class OpenAICompatibleAdapter:
    """Zero-dependency OpenAI-compatible HTTP adapter (configured via env vars)."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout: int = 15,
    ) -> None:
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.model = model or os.environ.get("PACT_MODEL", "gpt-4o-mini")
        self.timeout = timeout

    def reason(self, prompt: str, context: Any = None) -> str:
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY is not set for OpenAICompatibleAdapter")
        payload = json.dumps(
            {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": "Return concise structured output only."},
                    {"role": "user", "content": f"{prompt}\nContext: {json.dumps(context)}"},
                ],
                "temperature": 0,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return str(data["choices"][0]["message"]["content"])
