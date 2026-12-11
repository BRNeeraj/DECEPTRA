"""
Local Ollama chat client for DECEPTRA.

Only loopback HTTP endpoints are accepted by LLMConfig. This client sends
prompt text to the local Ollama service; it never executes generated commands.
"""
from __future__ import annotations

import logging
import time
from typing import Optional

import httpx

from app.llm.client import LLMErrorKind, LLMResponse
from app.llm.config import LLMConfig

logger = logging.getLogger(__name__)


class OllamaClient:
    """Bounded synchronous client for Ollama's /api/chat endpoint."""

    def __init__(self, config: Optional[LLMConfig] = None) -> None:
        self.config = config if config is not None else LLMConfig.from_env()

    @property
    def is_configured(self) -> bool:
        # Ollama is local; actual availability is determined by the request.
        return self.config.provider == "ollama"

    def generate(self, prompt: str, system_instruction: str) -> LLMResponse:
        start = time.perf_counter()
        model = self.config.ollama_model
        if not isinstance(prompt, str) or not prompt.strip():
            return LLMResponse(
                ok=False, error_kind=LLMErrorKind.INVALID_RESPONSE,
                error_message="Empty prompt", model=model, attempts=0,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_instruction},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {
                "temperature": self.config.temperature,
                "num_predict": self.config.max_output_tokens,
            },
        }
        max_attempts = 1 + self.config.max_retries
        last_kind = LLMErrorKind.UNEXPECTED_ERROR
        last_message = "Ollama request failed"
        last_status = None

        for attempt in range(1, max_attempts + 1):
            try:
                response = httpx.post(
                    f"{self.config.ollama_base_url}/api/chat",
                    json=payload,
                    timeout=self.config.timeout_seconds,
                    headers={"Content-Type": "application/json"},
                    trust_env=False,
                )
                last_status = response.status_code
                if response.status_code == 429:
                    last_kind, last_message = LLMErrorKind.RATE_LIMITED, "Local Ollama service rate-limited the request"
                    retryable = True
                elif response.status_code >= 500:
                    last_kind, last_message = LLMErrorKind.SERVICE_UNAVAILABLE, "Local Ollama service is unavailable"
                    retryable = response.status_code in (500, 502, 503, 504)
                elif response.status_code != 200:
                    last_kind, last_message = LLMErrorKind.API_ERROR, f"Ollama returned HTTP {response.status_code}"
                    retryable = False
                else:
                    try:
                        data = response.json()
                        message = data.get("message", {}) if isinstance(data, dict) else {}
                        text = message.get("content") if isinstance(message, dict) else None
                    except (ValueError, TypeError):
                        text = None
                    if isinstance(text, str) and text.strip():
                        return LLMResponse(
                            ok=True, text=text.strip(), model=model, attempts=attempt,
                            status_code=response.status_code,
                            latency_ms=(time.perf_counter() - start) * 1000.0,
                        )
                    last_kind, last_message, retryable = (
                        LLMErrorKind.INVALID_RESPONSE,
                        "Ollama returned an empty or malformed chat response",
                        False,
                    )
            except httpx.TimeoutException:
                last_kind, last_message, last_status, retryable = (
                    LLMErrorKind.TIMEOUT, "Local Ollama request timed out", None, True
                )
            except httpx.TransportError:
                last_kind, last_message, last_status, retryable = (
                    LLMErrorKind.SERVICE_UNAVAILABLE,
                    "Cannot connect to local Ollama service; check that Ollama is running",
                    None, True,
                )
            except Exception as exc:
                # Do not include exception text: it may contain request details.
                logger.warning("Unexpected local Ollama client error: %s", type(exc).__name__)
                last_kind, last_message, last_status, retryable = (
                    LLMErrorKind.UNEXPECTED_ERROR, "Unexpected local Ollama client error", None, False
                )

            if not retryable or attempt >= max_attempts:
                break
            time.sleep(min(0.25 * attempt, 0.5))

        return LLMResponse(
            ok=False, error_kind=last_kind, error_message=last_message,
            model=model, attempts=attempt, status_code=last_status,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )
