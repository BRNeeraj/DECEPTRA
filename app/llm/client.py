"""
Bounded Gemini Interactions API client for DECEPTRA.

Uses the current `google-genai` SDK (`from google import genai` and
`client.interactions.create(...)`) with bounded request timeouts, at most
two retries on transient errors (HTTP 429, HTTP 503, timeouts), and strict
credential-redacted error reporting.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import logging
import time
from typing import Any, Callable, Optional, Tuple

import httpx
from google import genai
from google.genai import errors as genai_errors
from google.genai import _interactions as genai_interactions

from app.llm.config import LLMConfig

logger = logging.getLogger(__name__)


class LLMErrorKind(str, Enum):
    """Categorized non-fatal failure modes for adaptive LLM calls."""

    MISSING_API_KEY = "missing_api_key"
    RATE_LIMITED = "rate_limited"
    SERVICE_UNAVAILABLE = "service_unavailable"
    TIMEOUT = "timeout"
    INVALID_RESPONSE = "invalid_response"
    API_ERROR = "api_error"
    UNEXPECTED_ERROR = "unexpected_error"


@dataclass(frozen=True)
class LLMResponse:
    """Structured outcome of a single adaptive LLM generation request."""

    ok: bool
    text: str = ""
    error_kind: Optional[LLMErrorKind] = None
    error_message: str = ""
    model: str = ""
    attempts: int = 0
    status_code: Optional[int] = None
    latency_ms: float = 0.0


def _extract_status_code(exc: Exception) -> Optional[int]:
    """Extract an HTTP status code from google-genai, GAOS, httpx, or mocked errors."""
    for attr in ("status_code", "code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int) and not isinstance(val, bool):
            return val

    raw_response = getattr(exc, "raw_response", None) or getattr(exc, "response", None)
    if raw_response is not None:
        resp_code = getattr(raw_response, "status_code", None)
        if isinstance(resp_code, int) and not isinstance(resp_code, bool):
            return resp_code

    return None


def _classify_exception(exc: Exception) -> Tuple[LLMErrorKind, bool, Optional[int]]:
    """
    Classify an exception into (LLMErrorKind, is_retryable, http_status_code).

    Transient errors eligible for bounded retry:
    - Timeouts (TimeoutError, httpx.TimeoutException, APITimeoutError, HTTP 408/504)
    - Rate limit (HTTP 429 / RateLimitError)
    - Service unavailable / transient 5xx (HTTP 503 / 502 / 500 / APIConnectionError)
    """
    status_code = _extract_status_code(exc)

    if isinstance(
        exc,
        (
            TimeoutError,
            httpx.TimeoutException,
            genai_interactions.APITimeoutError,
        ),
    ) or status_code in (408, 504):
        return LLMErrorKind.TIMEOUT, True, status_code

    if isinstance(exc, genai_interactions.RateLimitError) or status_code == 429:
        return LLMErrorKind.RATE_LIMITED, True, status_code or 429

    if status_code == 503:
        return LLMErrorKind.SERVICE_UNAVAILABLE, True, 503

    if isinstance(
        exc,
        (
            genai_interactions.InternalServerError,
            genai_interactions.APIConnectionError,
            httpx.TransportError,
        ),
    ) or status_code in (500, 502):
        return LLMErrorKind.SERVICE_UNAVAILABLE, True, status_code

    if isinstance(
        exc,
        (
            genai_errors.APIError,
            genai_interactions.APIError,
        ),
    ) or status_code is not None:
        return LLMErrorKind.API_ERROR, False, status_code

    return LLMErrorKind.UNEXPECTED_ERROR, False, status_code


def _extract_interaction_text(interaction: Any) -> Optional[str]:
    """Safely extract non-empty text from a Gemini Interaction response object."""
    if interaction is None:
        return None

    status = getattr(interaction, "status", None)
    if isinstance(status, str) and status.lower() in ("failed", "cancelled", "canceled"):
        return None

    output_text = getattr(interaction, "output_text", None)
    if isinstance(output_text, str):
        return output_text if output_text.strip() else None

    return None


class GeminiClient:
    """
    Fault-tolerant Gemini Interactions API client with bounded retries and timeouts.
    """

    def __init__(
        self,
        config: Optional[LLMConfig] = None,
        client_factory: Optional[Callable[[str], Any]] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        retry_base_delay: float = 0.25,
    ) -> None:
        self.config = config if config is not None else LLMConfig.from_env()
        self._client_factory = client_factory
        self._sleep_fn = sleep_fn if sleep_fn is not None else time.sleep
        self._retry_base_delay = max(0.0, float(retry_base_delay))
        self._sdk_client: Any = None

    @property
    def is_configured(self) -> bool:
        """Return True when an API key is available."""
        return self.config.has_api_key

    def _get_sdk_client(self) -> Any:
        """Lazily initialize the google-genai Client when configured."""
        if self._sdk_client is not None:
            return self._sdk_client
        if not self.config.api_key:
            return None
        if self._client_factory is not None:
            self._sdk_client = self._client_factory(self.config.api_key)
        else:
            # Disable hidden SDK retries so GeminiClient.max_retries enforces the single retry budget
            self._sdk_client = genai.Client(
                api_key=self.config.api_key,
                http_options={"retry_options": {"attempts": 1}},
            )
        return self._sdk_client

    def generate(self, prompt: str, system_instruction: str) -> LLMResponse:
        """
        Generate adaptive text via Gemini Interactions API with bounded retries.

        Total attempts are bounded to `1 + config.max_retries` (max 3 total).
        Never raises exceptions or exposes API credentials.
        """
        start = time.perf_counter()

        if not self.config.has_api_key:
            return LLMResponse(
                ok=False,
                error_kind=LLMErrorKind.MISSING_API_KEY,
                error_message="Gemini API key is not configured",
                model=self.config.model,
                attempts=0,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        try:
            client = self._get_sdk_client()
        except Exception as exc:
            safe_msg = self.config.redact_secret(str(exc)) or type(exc).__name__
            logger.warning("Failed to initialize Gemini client: %s", safe_msg)
            return LLMResponse(
                ok=False,
                error_kind=LLMErrorKind.UNEXPECTED_ERROR,
                error_message=safe_msg,
                model=self.config.model,
                attempts=0,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        if client is None or not hasattr(client, "interactions"):
            return LLMResponse(
                ok=False,
                error_kind=LLMErrorKind.UNEXPECTED_ERROR,
                error_message="Gemini client does not expose interactions interface",
                model=self.config.model,
                attempts=0,
                latency_ms=(time.perf_counter() - start) * 1000.0,
            )

        max_attempts = 1 + self.config.max_retries
        last_kind = LLMErrorKind.UNEXPECTED_ERROR
        last_message = "No response received"
        last_status: Optional[int] = None

        for attempt in range(1, max_attempts + 1):
            try:
                interaction = client.interactions.create(
                    model=self.config.model,
                    input=prompt,
                    system_instruction=system_instruction,
                    generation_config={
                        "temperature": self.config.temperature,
                        "max_output_tokens": self.config.max_output_tokens,
                    },
                    store=False,
                    timeout=self.config.timeout_seconds,
                )
            except Exception as exc:
                kind, retryable, status_code = _classify_exception(exc)
                last_kind = kind
                last_status = status_code
                last_message = self.config.redact_secret(str(exc)) or type(exc).__name__

                logger.warning(
                    "Gemini request failed (attempt %d/%d, kind=%s, status=%s): %s",
                    attempt,
                    max_attempts,
                    kind.value,
                    status_code,
                    last_message,
                )

                if retryable and attempt < max_attempts:
                    if self._retry_base_delay > 0.0:
                        delay = self._retry_base_delay * (2 ** (attempt - 1))
                        self._sleep_fn(delay)
                    continue
                break

            text = _extract_interaction_text(interaction)
            if text is not None:
                return LLMResponse(
                    ok=True,
                    text=text,
                    model=self.config.model,
                    attempts=attempt,
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                )

            last_kind = LLMErrorKind.INVALID_RESPONSE
            last_message = "Gemini returned empty, failed, or malformed interaction output"
            last_status = None
            logger.warning(
                "Gemini returned invalid/empty response (attempt %d/%d, model=%s)",
                attempt,
                max_attempts,
                self.config.model,
            )
            break

        return LLMResponse(
            ok=False,
            error_kind=last_kind,
            error_message=last_message,
            model=self.config.model,
            attempts=attempt if "attempt" in locals() else max_attempts,
            status_code=last_status,
            latency_ms=(time.perf_counter() - start) * 1000.0,
        )
