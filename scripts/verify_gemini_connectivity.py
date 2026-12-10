"""
Minimal Gemini API & Environment Configuration Verification Script for DECEPTRA.

Verifies:
1. Presence and non-emptiness of `.env` in the project root.
2. Inclusion of `.env` in `.gitignore`.
3. Availability of `python-dotenv` and loading of environment variables.
4. Availability of `google-genai`.
5. Presence of `GEMINI_API_KEY` (without ever printing, logging, or exposing it).
6. Support status of `LLM_MODEL` and validity of `LLM_TEMPERATURE`.
7. Live Gemini API connectivity via `client.interactions.create` with a minimal prompt.

Does NOT touch or modify the honeypot or detection engine modules.
"""

from __future__ import annotations

import math
import os
import sys
from pathlib import Path
from typing import Iterable, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Running ``python scripts/verify_gemini_connectivity.py`` places only the
# scripts directory on sys.path. Bootstrap the project root so the documented
# command can import the application package without requiring PYTHONPATH.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

def _sanitize_text(text: str, secrets: Iterable[Optional[str]]) -> str:
    """Scrub any non-empty secret values from diagnostic text."""
    sanitized = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            sanitized = sanitized.replace(secret, "[REDACTED]")
    return sanitized


def _is_env_gitignored(gitignore_path: Path) -> bool:
    """Return True if `.env` is explicitly ignored by `.gitignore`."""
    if not gitignore_path.is_file():
        return False
    for raw_line in gitignore_path.read_text(encoding="utf-8").splitlines():
        entry = raw_line.strip()
        if not entry or entry.startswith("#"):
            continue
        if entry in {".env", "/.env", "*.env"}:
            return True
    return False


def _assess_model(model: str) -> tuple[bool, str]:
    """Check only that a model ID is present; the live API verifies availability."""
    configured = model.strip()
    if not configured:
        return False, "LLM_MODEL is not set or empty."
    return True, f"Model ID '{configured}' will be checked against the configured Gemini API."


def _parse_temperature(raw_temp: Optional[str]) -> tuple[bool, Optional[float], str]:
    """Validate LLM_TEMPERATURE if configured."""
    if raw_temp is None or not raw_temp.strip():
        return True, None, "LLM_TEMPERATURE is not set (optional)."

    try:
        value = float(raw_temp.strip())
    except ValueError:
        return False, None, f"LLM_TEMPERATURE={raw_temp!r} is not a valid float."

    if not math.isfinite(value) or not (0.0 <= value <= 2.0):
        return False, None, f"LLM_TEMPERATURE={value} must be finite and within [0.0, 2.0]."

    return True, value, f"LLM_TEMPERATURE={value} is syntactically valid."


def main() -> int:
    """Run configuration verification and a minimal Gemini API connectivity test."""
    errors: list[str] = []

    env_path = PROJECT_ROOT / ".env"
    gitignore_path = PROJECT_ROOT / ".gitignore"

    print(f"Python executable: {sys.executable}")

    # 1. Check .env file presence and content size
    if not env_path.is_file():
        errors.append(".env file does not exist in project root.")
        print("[FAIL] .env file: missing")
    else:
        size_bytes = env_path.stat().st_size
        if size_bytes == 0:
            errors.append(".env file exists but is empty (0 bytes).")
            print("[FAIL] .env file: exists (0 bytes - empty)")
        else:
            print(f"[OK]   .env file: exists ({size_bytes} bytes)")

    # 2. Check .gitignore coverage
    if _is_env_gitignored(gitignore_path):
        print("[OK]   .gitignore: includes .env")
    else:
        errors.append(".env is not listed in .gitignore.")
        print("[FAIL] .gitignore: .env not covered")

    # 3. Check python-dotenv and load .env
    try:
        from dotenv import load_dotenv
    except ImportError:
        errors.append("python-dotenv is not installed in this Python environment.")
        print("[FAIL] python-dotenv: NOT installed")
    else:
        print("[OK]   python-dotenv: installed")
        if env_path.is_file() and env_path.stat().st_size > 0:
            loaded = load_dotenv(dotenv_path=env_path, override=False)
            print(f"[INFO] load_dotenv('.env'): loaded={loaded}")

    # 4. Check google-genai
    genai = None
    try:
        from google import genai as _genai  # type: ignore[import-not-found]
    except ImportError:
        errors.append("google-genai is not installed in this Python environment.")
        print("[FAIL] google-genai: NOT installed")
    else:
        genai = _genai
        sdk_version = getattr(genai, "__version__", "unknown")
        print(f"[OK]   google-genai: installed (version {sdk_version})")

    from app.llm.config import LLMConfig
    from app.llm.client import GeminiClient
    llm_config = LLMConfig.from_env(load_dotenv_file=False)
    secrets_to_mask = (llm_config.api_key,)
    if llm_config.has_api_key:
        print("[OK]   Gemini API credential: configured (value redacted)")
    else:
        errors.append("GEMINI_API_KEY or LLM_API_KEY is not configured.")
        print("[FAIL] Gemini API credential: not configured")

    # 6. Preserve the configured model ID and validate the API request settings.
    llm_model = llm_config.model
    model_ok, model_msg = _assess_model(llm_model)
    if model_ok:
        print(f"[OK]   LLM_MODEL: {model_msg}")
    else:
        errors.append(model_msg)
        print(f"[FAIL] LLM_MODEL: {model_msg}")

    raw_temperature = os.environ.get("LLM_TEMPERATURE")
    temp_ok, _, temp_msg = _parse_temperature(raw_temperature)
    if temp_ok:
        print(f"[OK]   LLM_TEMPERATURE: {temp_msg}")
    else:
        errors.append(temp_msg)
        print(f"[FAIL] LLM_TEMPERATURE: {temp_msg}")

    # 7. Run minimal live connectivity test if prerequisites pass
    if genai is None or not llm_config.has_api_key or not model_ok:
        print("\nConnectivity test skipped due to configuration/environment errors:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"\nSending minimal test prompt to configured model '{llm_model}'...")
    result = GeminiClient(config=llm_config).generate(
        prompt="Reply with exactly: DECEPTRA_GEMINI_OK",
        system_instruction="Return the requested short verification text.",
    )
    if not result.ok or not result.text.strip():
        safe_msg = _sanitize_text(result.error_message or "No text returned", secrets_to_mask)
        print(f"[FAIL] Gemini API call failed ({result.error_kind or 'empty_response'}): {safe_msg}")
        return 1

    print(f"[OK]   Gemini connectivity succeeded (model={result.model}, attempts={result.attempts}).")
    print("[OK]   Response received (content omitted).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
