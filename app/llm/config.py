"""
Environment-backed configuration for DECEPTRA's Adaptive LLM layer.

Loads provider selection, Gemini credentials, and bounded runtime parameters
via python-dotenv without exposing secrets in representations or diagnostics.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

DEFAULT_LLM_MODEL = "gemini-4-hydrogen"
DEFAULT_LLM_PROVIDER = "gemini"
DEFAULT_OLLAMA_MODEL = "gemma3:4b"
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_LLM_TEMPERATURE = 0.2
DEFAULT_LLM_TIMEOUT_SECONDS = 5.0
DEFAULT_LLM_MAX_RETRIES = 2
DEFAULT_LLM_MAX_OUTPUT_TOKENS = 512

MIN_TIMEOUT_SECONDS = 0.5
MAX_TIMEOUT_SECONDS = 30.0
MIN_RETRIES = 0
MAX_RETRIES = 2
MIN_OUTPUT_TOKENS = 32
MAX_OUTPUT_TOKENS = 2048

_PLACEHOLDER_API_KEYS = frozenset(
    {
        "your_api_key_here",
        "your_gemini_api_key_here",
        "changeme",
        "replace_me",
        "none",
        "null",
    }
)

def _normalize_model_name(raw_model: Optional[str]) -> str:
    """Keep an explicitly configured model ID unchanged.

    Model availability is checked by the Gemini API rather than inferred from a
    hard-coded list. An empty setting uses the documented application default.
    """
    if not isinstance(raw_model, str):
        return DEFAULT_LLM_MODEL
    cleaned = raw_model.strip()
    return cleaned or DEFAULT_LLM_MODEL


def _normalize_api_key(raw_key: Optional[str]) -> Optional[str]:
    """Return a clean API key string, or None when unset or placeholder."""
    if not isinstance(raw_key, str):
        return None
    cleaned = raw_key.strip()
    if not cleaned:
        return None
    if cleaned.lower() in _PLACEHOLDER_API_KEYS:
        return None
    return cleaned


def _parse_bounded_float(
    raw_value: Optional[str],
    default: float,
    minimum: float,
    maximum: float,
) -> float:
    """Parse an environment float with finite clamping."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        return default
    try:
        parsed = float(raw_value.strip())
    except ValueError:
        return default
    if not math.isfinite(parsed):
        return default
    return max(minimum, min(maximum, parsed))


def _parse_bounded_int(
    raw_value: Optional[str],
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    """Parse an environment integer with strict clamping."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        return default
    try:
        parsed = int(raw_value.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, parsed))


@dataclass(frozen=True)
class LLMConfig:
    """
    Bounded runtime configuration for adaptive Gemini honeypot responses.

    Attributes:
        api_key: Gemini API credential loaded from environment (never exposed in repr).
        model: Configured Gemini model identifier (defaults to 'gemini-4-hydrogen').
        temperature: Sampling temperature clamped to [0.0, 1.0].
        timeout_seconds: Per-request network timeout clamped to [0.5, 30.0].
        max_retries: Maximum retry attempts on transient API errors clamped to [0, 2].
        max_output_tokens: Maximum response token budget clamped to [32, 2048].
    """

    api_key: Optional[str] = field(default=None, repr=False)
    model: str = DEFAULT_LLM_MODEL
    provider: str = DEFAULT_LLM_PROVIDER
    ollama_model: str = DEFAULT_OLLAMA_MODEL
    ollama_base_url: str = DEFAULT_OLLAMA_BASE_URL
    temperature: float = DEFAULT_LLM_TEMPERATURE
    timeout_seconds: float = DEFAULT_LLM_TIMEOUT_SECONDS
    max_retries: int = DEFAULT_LLM_MAX_RETRIES
    max_output_tokens: int = DEFAULT_LLM_MAX_OUTPUT_TOKENS

    def __post_init__(self) -> None:
        normalized_key = _normalize_api_key(self.api_key)
        normalized_model = _normalize_model_name(self.model)
        provider = str(self.provider).strip().lower() if isinstance(self.provider, str) else DEFAULT_LLM_PROVIDER
        if provider not in {"gemini", "ollama"}:
            provider = DEFAULT_LLM_PROVIDER
        ollama_model = self.ollama_model.strip() if isinstance(self.ollama_model, str) else ""
        if not ollama_model:
            ollama_model = DEFAULT_OLLAMA_MODEL
        base_url = self.ollama_base_url.strip().rstrip("/") if isinstance(self.ollama_base_url, str) else ""
        if not base_url:
            base_url = DEFAULT_OLLAMA_BASE_URL
        # The local provider must never send prompts to a remote host.
        from urllib.parse import urlparse
        from ipaddress import ip_address
        parsed = urlparse(base_url)
        host = parsed.hostname or ""
        is_loopback = host.lower() == "localhost"
        try:
            is_loopback = is_loopback or ip_address(host).is_loopback
        except ValueError:
            pass
        if parsed.scheme != "http" or not is_loopback or parsed.username or parsed.password:
            base_url = DEFAULT_OLLAMA_BASE_URL

        temp = float(self.temperature) if isinstance(self.temperature, (int, float)) else DEFAULT_LLM_TEMPERATURE
        if not math.isfinite(temp):
            temp = DEFAULT_LLM_TEMPERATURE
        temp = max(0.0, min(1.0, temp))

        timeout = (
            float(self.timeout_seconds)
            if isinstance(self.timeout_seconds, (int, float))
            else DEFAULT_LLM_TIMEOUT_SECONDS
        )
        if not math.isfinite(timeout):
            timeout = DEFAULT_LLM_TIMEOUT_SECONDS
        timeout = max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, timeout))

        retries = int(self.max_retries) if isinstance(self.max_retries, int) and not isinstance(self.max_retries, bool) else DEFAULT_LLM_MAX_RETRIES
        retries = max(MIN_RETRIES, min(MAX_RETRIES, retries))

        max_tokens = (
            int(self.max_output_tokens)
            if isinstance(self.max_output_tokens, int) and not isinstance(self.max_output_tokens, bool)
            else DEFAULT_LLM_MAX_OUTPUT_TOKENS
        )
        max_tokens = max(MIN_OUTPUT_TOKENS, min(MAX_OUTPUT_TOKENS, max_tokens))

        object.__setattr__(self, "api_key", normalized_key)
        object.__setattr__(self, "model", normalized_model)
        object.__setattr__(self, "provider", provider)
        object.__setattr__(self, "ollama_model", ollama_model)
        object.__setattr__(self, "ollama_base_url", base_url)
        object.__setattr__(self, "temperature", temp)
        object.__setattr__(self, "timeout_seconds", timeout)
        object.__setattr__(self, "max_retries", retries)
        object.__setattr__(self, "max_output_tokens", max_tokens)

    @property
    def has_api_key(self) -> bool:
        """Return True only when a non-empty, non-placeholder API key is set."""
        return bool(self.api_key)

    def redact_secret(self, text: str) -> str:
        """Mask the configured API key if it ever appears inside diagnostic text."""
        if not text or not self.api_key:
            return text
        return text.replace(self.api_key, "[REDACTED_API_KEY]")

    def __repr__(self) -> str:
        key_state = "[CONFIGURED]" if self.has_api_key else "None"
        return (
            f"LLMConfig(api_key={key_state}, model={self.model!r}, "
            f"provider={self.provider!r}, ollama_model={self.ollama_model!r}, "
            f"ollama_base_url={self.ollama_base_url!r}, temperature={self.temperature}, "
            f"timeout_seconds={self.timeout_seconds}, max_retries={self.max_retries}, "
            f"max_output_tokens={self.max_output_tokens})"
        )

    @classmethod
    def from_env(
        cls,
        dotenv_path: Optional[str | Path] = None,
        override: bool = False,
        load_dotenv_file: bool = True,
    ) -> "LLMConfig":
        """
        Load LLMConfig from environment variables, optionally loading a .env file first.

        Precedence:
            API key: GEMINI_API_KEY -> LLM_API_KEY
            Model:   GEMINI_MODEL   -> LLM_MODEL
        """
        if load_dotenv_file:
            load_dotenv(dotenv_path=dotenv_path, override=override)

        raw_key = os.environ.get("GEMINI_API_KEY")
        if not _normalize_api_key(raw_key):
            raw_key = os.environ.get("LLM_API_KEY")

        raw_model = os.environ.get("GEMINI_MODEL") or os.environ.get("LLM_MODEL")
        model = _normalize_model_name(raw_model)

        temperature = _parse_bounded_float(
            os.environ.get("LLM_TEMPERATURE"),
            default=DEFAULT_LLM_TEMPERATURE,
            minimum=0.0,
            maximum=1.0,
        )
        timeout_seconds = _parse_bounded_float(
            os.environ.get("LLM_TIMEOUT_SECONDS"),
            default=DEFAULT_LLM_TIMEOUT_SECONDS,
            minimum=MIN_TIMEOUT_SECONDS,
            maximum=MAX_TIMEOUT_SECONDS,
        )
        max_retries = _parse_bounded_int(
            os.environ.get("LLM_MAX_RETRIES"),
            default=DEFAULT_LLM_MAX_RETRIES,
            minimum=MIN_RETRIES,
            maximum=MAX_RETRIES,
        )
        max_output_tokens = _parse_bounded_int(
            os.environ.get("LLM_MAX_OUTPUT_TOKENS"),
            default=DEFAULT_LLM_MAX_OUTPUT_TOKENS,
            minimum=MIN_OUTPUT_TOKENS,
            maximum=MAX_OUTPUT_TOKENS,
        )

        return cls(
            api_key=raw_key,
            model=model,
            provider=os.environ.get("LLM_PROVIDER", DEFAULT_LLM_PROVIDER),
            ollama_model=os.environ.get("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL),
            ollama_base_url=os.environ.get("OLLAMA_BASE_URL", DEFAULT_OLLAMA_BASE_URL),
            temperature=temperature,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            max_output_tokens=max_output_tokens,
        )
