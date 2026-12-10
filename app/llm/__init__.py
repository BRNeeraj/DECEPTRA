"""
Adaptive LLM layer for DECEPTRA.

Exports environment configuration (`LLMConfig`), bounded Gemini Interactions client
(`GeminiClient`, `LLMResponse`, `LLMErrorKind`), and read-only honeypot response
generation (`AdaptiveResponseGenerator`, `AdaptiveRequestContext`, `AdaptiveGenerationResult`).
"""

from app.llm.client import GeminiClient, LLMErrorKind, LLMResponse
from app.llm.config import (
    DEFAULT_LLM_MAX_OUTPUT_TOKENS,
    DEFAULT_LLM_MAX_RETRIES,
    DEFAULT_LLM_MODEL,
    DEFAULT_LLM_TEMPERATURE,
    DEFAULT_LLM_TIMEOUT_SECONDS,
    LLMConfig,
)
from app.llm.generator import (
    AdaptiveGenerationResult,
    AdaptiveRequestContext,
    AdaptiveResponseGenerator,
    HONEYPOT_SYSTEM_INSTRUCTION,
)

__all__ = [
    "AdaptiveGenerationResult",
    "AdaptiveRequestContext",
    "AdaptiveResponseGenerator",
    "DEFAULT_LLM_MAX_OUTPUT_TOKENS",
    "DEFAULT_LLM_MAX_RETRIES",
    "DEFAULT_LLM_MODEL",
    "DEFAULT_LLM_TEMPERATURE",
    "DEFAULT_LLM_TIMEOUT_SECONDS",
    "GeminiClient",
    "HONEYPOT_SYSTEM_INSTRUCTION",
    "LLMConfig",
    "LLMErrorKind",
    "LLMResponse",
]
