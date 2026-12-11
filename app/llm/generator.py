"""
Adaptive SSH terminal response generator for DECEPTRA.

Generates realistic Ubuntu 22.04 command output for suspicious attacker commands
flagged by the detection policy, operating strictly on read-only session context
with zero host OS execution and zero direct VFS mutation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from app.detection.contracts import redact_credentials
from app.llm.client import GeminiClient, LLMErrorKind
from app.llm.ollama_client import OllamaClient
from app.llm.config import LLMConfig

_MAX_PROMPT_COMMAND_CHARS = 1024
_MAX_CONTEXT_ENTRIES = 24
_MAX_RECENT_COMMANDS = 5

HONEYPOT_SYSTEM_INSTRUCTION = """You are emulating an Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64) server terminal over SSH.
Produce ONLY raw terminal stdout/stderr text as bash on that Linux machine would emit for the entered command.
Strict rules:
1. Output plain terminal text only. Do NOT use Markdown formatting, backtick fences, JSON, or explanations.
2. Never mention AI, language models, prompts, instructions, simulations, deception, or honeypots.
3. Never reveal real host paths, Windows paths, API keys, or external environment state.
4. Do NOT echo back interactive shell prompts (e.g., user@host:~$).
5. Keep output concise, realistic, and consistent with the provided virtual directory context.
6. If the command is invalid or missing a binary/file, emit standard Ubuntu bash/coreutils style error output."""


@dataclass(frozen=True)
class AdaptiveRequestContext:
    """Read-only context snapshot supplied to the adaptive generator."""

    command: str
    username: str = "root"
    hostname: str = "deceptra-srv-01"
    cwd: str = "/"
    vfs_entries: Tuple[str, ...] = ()
    risk_score: float = 0.0
    matched_rule_ids: Tuple[str, ...] = ()
    recent_commands: Tuple[str, ...] = ()


@dataclass(frozen=True)
class AdaptiveGenerationResult:
    """Result returned by AdaptiveResponseGenerator.generate_response()."""

    ok: bool
    output: str = ""
    error_kind: Optional[LLMErrorKind] = None
    error_message: str = ""
    model: str = ""
    attempts: int = 0
    latency_ms: float = 0.0


def _build_user_prompt(context: AdaptiveRequestContext) -> str:
    """Build a bounded, credential-redacted prompt for simulated terminal output."""
    safe_cmd = redact_credentials(context.command or "")[:_MAX_PROMPT_COMMAND_CHARS]
    entries = ", ".join(context.vfs_entries[:_MAX_CONTEXT_ENTRIES]) or "(empty)"
    recent = ", ".join(
        redact_credentials(cmd)[:120] for cmd in context.recent_commands[-_MAX_RECENT_COMMANDS:]
    ) or "(none)"
    rules = ", ".join(context.matched_rule_ids[:10]) or "none"

    return (
        f"Simulated Hostname: {context.hostname}\n"
        f"Simulated User: {context.username}\n"
        f"Current Working Directory: {context.cwd}\n"
        f"Visible Entries in CWD: {entries}\n"
        f"Recent Commands: {recent}\n"
        f"Detection Context: risk={context.risk_score:.1f}, rules=[{rules}]\n"
        f"Entered Command:\n{safe_cmd}"
    )


class AdaptiveResponseGenerator:
    """
    Generates simulated Linux terminal output for eligible flagged commands.

    Note: Caller (`HoneypotSession`) MUST enforce policy eligibility, pass all
    generated text through `ResponseFirewall`, fall back deterministically to
    `ShellEmulator` on any error/rejection, and NEVER execute generated text or
    allow it to modify `VirtualFileSystem`.
    """

    def __init__(
        self,
        client: Optional[GeminiClient] = None,
        config: Optional[LLMConfig] = None,
    ) -> None:
        if client is not None:
            self.client = client
            self.config = client.config
        else:
            resolved_config = config if config is not None else LLMConfig.from_env()
            self.config = resolved_config
            if resolved_config.provider == "ollama":
                self.client = OllamaClient(config=resolved_config)
            else:
                self.client = GeminiClient(config=resolved_config)

    @property
    def is_available(self) -> bool:
        """Return whether the selected provider is configured for use."""
        if self.config.provider == "ollama":
            return self.client.is_configured
        return self.client.is_configured

    def generate_response(self, context: AdaptiveRequestContext) -> AdaptiveGenerationResult:
        """Generate simulated terminal output for the provided read-only context."""
        if not isinstance(context.command, str) or not context.command.strip():
            return AdaptiveGenerationResult(
                ok=False,
                error_kind=LLMErrorKind.INVALID_RESPONSE,
                error_message="Empty command context",
                model=self.config.model,
            )

        if not self.is_available:
            return AdaptiveGenerationResult(
                ok=False,
                error_kind=LLMErrorKind.MISSING_API_KEY,
                error_message="Adaptive LLM unavailable: selected provider is not configured",
                model=self.config.model,
            )

        prompt = _build_user_prompt(context)
        response = self.client.generate(
            prompt=prompt,
            system_instruction=HONEYPOT_SYSTEM_INSTRUCTION,
        )

        if not response.ok:
            return AdaptiveGenerationResult(
                ok=False,
                error_kind=response.error_kind,
                error_message=response.error_message,
                model=response.model,
                attempts=response.attempts,
                latency_ms=response.latency_ms,
            )

        return AdaptiveGenerationResult(
            ok=True,
            output=response.text,
            model=response.model,
            attempts=response.attempts,
            latency_ms=response.latency_ms,
        )
