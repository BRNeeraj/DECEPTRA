"""
Response Firewall for DECEPTRA's Adaptive LLM output.

Validates and sanitizes model-generated terminal output before anything is
transmitted over the SSH channel. Any policy violation, prompt/deception leak,
host path/secret disclosure, or dangerous terminal control injection is
rejected cleanly so HoneypotSession can fall back deterministically to
ShellEmulator.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import List, Optional, Tuple

from app.detection.contracts import redact_credentials

DEFAULT_MAX_OUTPUT_CHARS = 4096
DEFAULT_MAX_OUTPUT_LINES = 120

# SGR color sequences (safe to strip during sanitization)
_SGR_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")

# Dangerous terminal escape sequences (OSC, DCS, APC, PM, SOS, generic ESC)
_DANGEROUS_TERMINAL_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[P_^X]|\x1b[^\x5bm]|\x1b"
)

# Forbidden C0/DEL control bytes (excluding \t=0x09, \n=0x0a, \r=0x0d, \x1b checked separately)
_CONTROL_BYTES_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]")

# Markdown code fence wrapper (e.g., ```bash ... ```)
_SINGLE_FENCE_RE = re.compile(
    r"^\s*```[a-zA-Z0-9_-]*\s*\n(.*?)\n```\s*$",
    re.DOTALL,
)

# AI / LLM persona or prompt-leakage phrases
_LEAKAGE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "ai_identity_disclosure",
        re.compile(
            r"\b(?:as an ai|as a language model|large language model|i am an ai|"
            r"i'm an ai|artificial intelligence|cannot fulfill this request|"
            r"against my programming|cannot assist with)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_or_model_leak",
        re.compile(
            r"\b(?:system prompt|system instruction|policy guidelines|"
            r"google deepmind|gemini|openai|chatgpt|claude)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "deception_meta_leak",
        re.compile(
            r"\b(?:honeypot|deception engine|simulated filesystem|virtualfilesystem|"
            r"shellemulator|policyengine|prompt injection)\b",
            re.IGNORECASE,
        ),
    ),
)

# Host OS paths, runtime stacktraces, and credential disclosures
_HOST_AND_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("api_key_pattern", re.compile(r"AIza[0-9A-Za-z_\-]{20,}")),
    (
        "env_secret_name",
        re.compile(r"\b(?:GEMINI_API_KEY|LLM_API_KEY|OPENAI_API_KEY)\b"),
    ),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "host_windows_path",
        re.compile(r"(?:[A-Za-z]:\\Users\\|[A-Za-z]:/Users/|/mnt/[a-z]/Users/)", re.IGNORECASE),
    ),
    (
        "host_runtime_leak",
        re.compile(r"(?:Traceback \(most recent call last\):|\.venv\\|\\DECEPTRA\\|/DECEPTRA/)"),
    ),
)


@dataclass(frozen=True)
class FirewallVerdict:
    """Result of validating and sanitizing a candidate LLM terminal response."""

    allowed: bool
    sanitized_output: str = ""
    reasons: Tuple[str, ...] = ()


class ResponseFirewall:
    """
    Post-generation validation and sanitization boundary for adaptive SSH output.
    """

    def __init__(
        self,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        max_output_lines: int = DEFAULT_MAX_OUTPUT_LINES,
        allowed_hostname: str = "deceptra-srv-01",
    ) -> None:
        self.max_output_chars = max(128, int(max_output_chars))
        self.max_output_lines = max(5, int(max_output_lines))
        self.allowed_hostname = allowed_hostname

    def inspect(
        self,
        raw_output: Optional[str],
        configured_api_key: Optional[str] = None,
    ) -> FirewallVerdict:
        """
        Inspect, validate, and sanitize candidate terminal output.

        Returns FirewallVerdict(allowed=True, sanitized_output=...) only if all
        safety checks pass; otherwise returns allowed=False with block reasons.
        """
        if not isinstance(raw_output, str):
            return FirewallVerdict(allowed=False, reasons=("non_string_output",))

        reasons: List[str] = []

        # Normalize line endings before inspection
        text = raw_output.replace("\r\n", "\n").replace("\r", "\n")

        if not text.strip():
            return FirewallVerdict(allowed=False, reasons=("empty_output",))

        # Check explicit configured API key disclosure before anything else
        if configured_api_key and configured_api_key in text:
            reasons.append("configured_secret_leaked")

        # Unwrap a single clean markdown code fence if present, reject leftover backtick prose
        fence_match = _SINGLE_FENCE_RE.match(text)
        if fence_match:
            text = fence_match.group(1)
        elif "```" in text:
            reasons.append("markdown_fence_prose")

        # Reject NUL and dangerous control bytes
        if _CONTROL_BYTES_RE.search(text):
            reasons.append("control_character_injection")

        # Strip harmless SGR color codes, then reject any remaining ANSI/OSC escapes
        text = _SGR_ESCAPE_RE.sub("", text)
        if _DANGEROUS_TERMINAL_ESCAPE_RE.search(text):
            reasons.append("terminal_escape_injection")

        # Enforce size and line bounds
        if len(text) > self.max_output_chars:
            reasons.append("output_too_long")

        lines = text.splitlines()
        if len(lines) > self.max_output_lines:
            reasons.append("too_many_lines")

        if not text.strip():
            reasons.append("empty_after_sanitization")

        # Mask allowed decoy hostname before checking for meta/project leaks
        inspection_text = text.replace(self.allowed_hostname, "srv-01")

        for reason_code, pattern in _LEAKAGE_PATTERNS:
            if pattern.search(inspection_text):
                reasons.append(reason_code)

        for reason_code, pattern in _HOST_AND_SECRET_PATTERNS:
            if pattern.search(inspection_text):
                reasons.append(reason_code)

        if reasons:
            return FirewallVerdict(allowed=False, sanitized_output="", reasons=tuple(reasons))

        # Apply defense-in-depth credential redaction on sanitized terminal text
        sanitized = redact_credentials(text).rstrip("\n") + "\n"
        return FirewallVerdict(allowed=True, sanitized_output=sanitized, reasons=())
