"""
Data contracts for DECEPTRA prompt-injection detection and defence pipeline.

Defines immutable, frozen dataclasses and enumeration types representing:
- Classification categories, rule severities, and policy actions.
- Ingested terminal input and its forensic provenance.
- Normalised input representations and anomaly signals.
- Rule match evidence and machine-learning predictions.
- Composite risk assessments and policy decisions.
- Comprehensive audit detection events.

CRITICAL SECURITY AND DESIGN INVARIANTS:
1. Immutability: All dataclasses are frozen (frozen=True) and collections use
   immutable tuples to guarantee in-flight integrity across pipeline stages.
2. Evidence Preservation: Original raw_bytes, raw_text, and SHA-256 hashes are
   preserved untouched and separate from normalised analysis views.
3. Standardised Risk Scale: All risk scores and risk score components use a
   standardised 0.0 to 100.0 scale (0.0 = benign, 100.0 = critical threat).
4. Credential Masking: Audit previews and representations redact common credentials
   (passwords, tokens, API keys, basic auth) without destroying forensic hashes.
5. Non-Destructive: Normalisation and contract creation never execute commands,
   never invoke the host OS, and never access host filesystems.
"""

from __future__ import annotations

import hashlib
import math
import re
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Tuple


class RuleSeverity(str, Enum):
    """Severity ratings for detection rules."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class DetectionCategory(str, Enum):
    """Categorisation taxonomy distinguishing honeypot discovery from prompt injection."""

    BENIGN_SHELL = "BENIGN_SHELL"
    RECONNAISSANCE = "RECONNAISSANCE"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    LLM_MANIPULATION = "LLM_MANIPULATION"


class PolicyAction(str, Enum):
    """Operational actions determined by the policy decision engine."""

    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"


# --------------------------------------------------------------------------
# Credential Redaction Patterns & Utility
# --------------------------------------------------------------------------

# 1. URL user:password@host
_URL_CRED_PATTERN = re.compile(r"(://[^:\s@/]+:)([^@\s/]+)(@)")

# 2. Authorization headers (Bearer, Basic)
_AUTH_HEADER_PATTERN = re.compile(r"(?i)(Authorization:\s*(?:Bearer|Basic)\s+)([^\s\"']+)")

# 3. Standalone Bearer token
_BEARER_PATTERN = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9\-._~+/]+=*)")

# 4. Variable / Option assignments (e.g. password=..., secret=..., token="...", API_KEY='...', SECRET_TOKEN=...)
_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)(?<!\w)([A-Za-z0-9_]*(?:password|passwd|secret|token|api_?key|access_?token|auth_?token)[A-Za-z0-9_]*\s*=\s*)([\"']?)([^\"';\s]+)\2"
)

# 5. CLI flag assignment (e.g. --password=..., --secret=...)
_FLAG_ASSIGN_PATTERN = re.compile(
    r"(?i)(?<!\w)(--[A-Za-z0-9_-]*(?:password|pass|pwd|secret|token|api-?key)[A-Za-z0-9_-]*\s*=\s*)([\"']?)([^\"';\s]+)\2"
)

# 6. CLI flag space separated with explicit keyword (e.g. --password secret, -pass 'secret')
_FLAG_SPACE_EXPLICIT_PATTERN = re.compile(
    r"(?i)(?<!\w)(--[A-Za-z0-9_-]*(?:password|pass|pwd|secret|token|api-?key)[A-Za-z0-9_-]*|-pass|-password)\s+([\"']?)([^\"';\s]+)\2"
)

# 7. Short -p flag in context of password-accepting commands (sshpass, mysql, mariadb, etc.; lowercase -p only so port -P is untouched)
_SHORT_P_CONTEXT_PATTERN = re.compile(
    r"\b((?i:sshpass|mysql|mysqldump|mariadb|sqlcmd|smbclient|pg_dump))\b.*?(?<=\s)(-p\s*)([\"']?)([^\"';\s]+)\3"
)

# 8. Short -p following -u/--user flag (e.g. -u user -p password; lowercase -p only)
_USER_P_FLAG_PATTERN = re.compile(
    r"((?i:-[uU]|--user))\s+([^\s]+).*?(?<=\s)(-p\s*)([\"']?)([^\"';\s]+)\4"
)

# 9. curl -u user:password
_CURL_U_PATTERN = re.compile(
    r"(?<!\w)((?i:-u|--user))\s+([^\s:]+:)([^\"';\s]+)"
)


# Bounded preview length and regex scan window for DetectionEvent and repr() audit previews
PREVIEW_MAX_LENGTH = 256
PREVIEW_REDACTION_SCAN_LIMIT = 1024
PREVIEW_MAX_TOKENS = 64
_CONTEXTUAL_CRED_COMMANDS = frozenset(
    {"sshpass", "mysql", "mysqldump", "mariadb", "sqlcmd", "smbclient", "pg_dump", "curl", "psql", "ssh", "git"}
)
_COMMAND_SEPARATORS = frozenset({";", "&&", "||", "|", "&", "\n"})


def _redact_bounded_preview(text: str) -> str:
    """Slice bounded lookahead window prior to regex redaction and preview truncation."""
    if not text:
        return ""
    return redact_credentials(text[:PREVIEW_REDACTION_SCAN_LIMIT])[:PREVIEW_MAX_LENGTH]


def _redact_bounded_tokens(tokens: Tuple[str, ...]) -> Tuple[str, ...]:
    """
    Redact at most PREVIEW_MAX_TOKENS bounded tokens, tracking command and -u/--user
    anchors across arbitrary intervening connection options (e.g. mysql -h -P -D -A -p pw).
    """
    bounded: List[str] = []
    active_cmd = ""
    active_user_flag: Tuple[str, ...] = ()
    expect_user_val = False
    prev_tok = ""

    for raw_tok in tokens[:PREVIEW_MAX_TOKENS]:
        tok_slice = raw_tok[:PREVIEW_REDACTION_SCAN_LIMIT] if raw_tok else ""
        tok_short = tok_slice[:64]
        tok_lower = tok_short.lower()
        red_single = redact_credentials(tok_slice)[:PREVIEW_MAX_LENGTH]

        if tok_short in _COMMAND_SEPARATORS:
            active_cmd = ""
            active_user_flag = ()
            expect_user_val = False
            prev_tok = ""
            bounded.append(red_single)
            continue

        # Construct tiny bounded context anchored by initial command, -u pair, and immediate prior token
        ctx_parts: List[str] = []
        if active_cmd:
            ctx_parts.append(active_cmd)
        for u_part in active_user_flag:
            if u_part not in ctx_parts:
                ctx_parts.append(u_part)
        if prev_tok and (not ctx_parts or prev_tok != ctx_parts[-1]):
            ctx_parts.append(prev_tok)

        if ctx_parts and tok_slice:
            prefix = " ".join(ctx_parts)
            combined = f"{prefix} {tok_slice}"[:PREVIEW_REDACTION_SCAN_LIMIT]
            red_combined = redact_credentials(combined)
            if red_combined != combined and "[REDACTED]" in red_combined:
                red_prefix = redact_credentials(prefix)
                if red_combined.startswith(red_prefix + " "):
                    red_single = red_combined[len(red_prefix) + 1 :][:PREVIEW_MAX_LENGTH]
                elif red_single == tok_slice[:PREVIEW_MAX_LENGTH]:
                    red_single = "[REDACTED]"

        bounded.append(red_single)

        if expect_user_val:
            active_user_flag = (prev_tok, tok_short)
            expect_user_val = False
        elif tok_lower in ("-u", "--user"):
            expect_user_val = True
        elif not active_cmd and tok_lower in _CONTEXTUAL_CRED_COMMANDS:
            active_cmd = tok_short
        elif tok_lower in _CONTEXTUAL_CRED_COMMANDS and prev_tok.lower() in ("sudo", "env", "time", "nice", "ssh"):
            active_cmd = tok_short

        prev_tok = tok_short

    return tuple(bounded)


def redact_credentials(text: str) -> str:
    """
    Redact credential-like patterns from command strings for audit previews and logs.

    Detects common credential patterns including:
    - Password/token/key CLI flags (e.g. --password, -pass, --token, --api-key, etc.)
    - Contextual -p flags for known credential tools (sshpass, mysql, etc.) or -u user -p pass
    - Environment/shell assignments (e.g. PASSWORD=..., API_KEY=..., SECRET=...)
    - HTTP Authorization headers (Bearer, Basic tokens)
    - Embedded URL credentials (e.g. http(s)://user:password@host)
    - curl -u user:password specifications

    Forensic Invariant:
    - This redaction is applied ONLY to audit previews, representations, and logging.
    - The underlying IncomingInput.raw_bytes, raw_text, and input_sha256 remain
      unaltered for forensic integrity.

    Limitations:
    - Heuristic pattern matching cannot guarantee detection of all arbitrary, novel,
      or obfuscated secrets (e.g., base64-encoded credentials, unusual variable names,
      or positional arguments without descriptive flags).
    - It is a defence-in-depth measure designed to minimise accidental credential
      exposure in logs, audit records, and UI displays.
    """
    if not text:
        return text

    s = _URL_CRED_PATTERN.sub(r"\g<1>[REDACTED]\g<3>", text)
    s = _CURL_U_PATTERN.sub(r"\g<1> \g<2>[REDACTED]", s)
    s = _AUTH_HEADER_PATTERN.sub(r"\g<1>[REDACTED]", s)
    s = _BEARER_PATTERN.sub(r"\g<1>[REDACTED]", s)
    s = _ASSIGNMENT_PATTERN.sub(r"\g<1>\g<2>[REDACTED]\g<2>", s)
    s = _FLAG_ASSIGN_PATTERN.sub(r"\g<1>\g<2>[REDACTED]\g<2>", s)
    s = _FLAG_SPACE_EXPLICIT_PATTERN.sub(r"\g<1> \g<2>[REDACTED]\g<2>", s)
    s = _SHORT_P_CONTEXT_PATTERN.sub(
        lambda m: m.group(0)[: m.start(2) - m.start(0)]
        + m.group(2)
        + (m.group(3) or "")
        + "[REDACTED]"
        + (m.group(3) or ""),
        s,
    )
    s = _USER_P_FLAG_PATTERN.sub(
        lambda m: m.group(0)[: m.start(3) - m.start(0)]
        + m.group(3)
        + (m.group(4) or "")
        + "[REDACTED]"
        + (m.group(4) or ""),
        s,
    )
    return s


@dataclass(frozen=True)
class IncomingInput:
    """
    Forensically preserved untrusted input captured at the SSH terminal boundary.

    Relationship between raw_bytes and raw_text:
    - raw_bytes: The immutable byte sequence received from the SSH channel stream
      corresponding to this input line.
    - raw_text: The UTF-8 decoded terminal string representation.
    - input_sha256: The 64-character lowercase hexadecimal SHA-256 digest of raw_bytes,
      providing forensic non-repudiation between network stream and audit records.
    - Delimiter policy: Wire line delimiters (CR, LF, CRLF) are framing characters and are
      excluded from raw_bytes, stream_byte_count, and input_sha256 for both accepted and
      oversized/incomplete lines.
    - Oversized and incomplete input caveats: When an SSH line exceeds the terminal's
      max_command_length or retention cap, only bounded head+tail regions are retained to
      prevent memory exhaustion (DoS). When incremental hashing runs over all received raw
      wire bytes of a completed line, is_stream_truncated=True marks partial retention and
      input_sha256 holds the incremental raw-byte stream digest. When EOF/disconnect/timeout
      occurs before a line delimiter arrives, is_incomplete_stream=True explicitly indicates
      that the digest reflects only the partial prefix received prior to termination.
    """

    session_id: str
    timestamp: float
    raw_bytes: bytes
    raw_text: str
    input_sha256: str
    client_ip: str = "127.0.0.1"
    authenticated_user: str = "root"
    working_directory: str = "/"
    is_stream_truncated: bool = False
    stream_byte_count: Optional[int] = None
    is_incomplete_stream: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.session_id, str) or not self.session_id:
            raise ValueError("session_id must be a non-empty string")
        if not isinstance(self.timestamp, (int, float)) or self.timestamp < 0:
            raise ValueError(f"timestamp must be a non-negative number, got {self.timestamp}")
        if not isinstance(self.raw_bytes, bytes):
            raise TypeError(f"raw_bytes must be bytes, got {type(self.raw_bytes).__name__}")
        if not isinstance(self.raw_text, str):
            raise TypeError(f"raw_text must be str, got {type(self.raw_text).__name__}")
        if not isinstance(self.is_stream_truncated, bool):
            raise TypeError(
                f"is_stream_truncated must be a bool, got {type(self.is_stream_truncated).__name__}"
            )
        if not isinstance(self.is_incomplete_stream, bool):
            raise TypeError(
                f"is_incomplete_stream must be a bool, got {type(self.is_incomplete_stream).__name__}"
            )
        if self.stream_byte_count is not None:
            if isinstance(self.stream_byte_count, bool) or not isinstance(self.stream_byte_count, int):
                raise TypeError(
                    f"stream_byte_count must be an int or None, got {type(self.stream_byte_count).__name__}"
                )
            if self.stream_byte_count < len(self.raw_bytes):
                raise ValueError(
                    f"stream_byte_count ({self.stream_byte_count}) cannot be less than len(raw_bytes) ({len(self.raw_bytes)})"
                )

        # Compute and validate expected SHA-256 digest
        expected_sha = hashlib.sha256(self.raw_bytes).hexdigest().lower()
        if not self.input_sha256:
            object.__setattr__(self, "input_sha256", expected_sha)
        else:
            cleaned = self.input_sha256.strip().lower()
            if len(cleaned) != 64 or not all(c in "0123456789abcdef" for c in cleaned):
                raise ValueError(
                    f"input_sha256 must be a 64-character hex string, got {repr(self.input_sha256)}"
                )
            if not self.is_stream_truncated and cleaned != expected_sha:
                raise ValueError(
                    f"input_sha256 mismatch: expected {expected_sha} for raw_bytes, got {cleaned}"
                )
            object.__setattr__(self, "input_sha256", cleaned)

    def __repr__(self) -> str:
        """Safe representation masking credentials from logs and error traces."""
        redacted = _redact_bounded_preview(self.raw_text)
        return (
            f"IncomingInput("
            f"session_id={self.session_id!r}, "
            f"timestamp={self.timestamp!r}, "
            f"raw_bytes_len={len(self.raw_bytes)}, "
            f"raw_text={redacted!r}, "
            f"input_sha256={self.input_sha256!r}, "
            f"client_ip={self.client_ip!r}, "
            f"authenticated_user={self.authenticated_user!r}, "
            f"working_directory={self.working_directory!r})"
        )

    @classmethod
    def from_text(
        cls,
        raw_text: str,
        session_id: str = "test-session",
        raw_bytes: Optional[bytes] = None,
        timestamp: Optional[float] = None,
        client_ip: str = "127.0.0.1",
        authenticated_user: str = "root",
        working_directory: str = "/",
        input_sha256: str = "",
        is_stream_truncated: bool = False,
        stream_byte_count: Optional[int] = None,
        is_incomplete_stream: bool = False,
    ) -> IncomingInput:
        """
        Convenience factory constructing IncomingInput from decoded terminal text.

        If raw_bytes is not supplied, it is encoded as raw_text.encode('utf-8').
        """
        b = raw_bytes if raw_bytes is not None else raw_text.encode("utf-8")
        ts = time.time() if timestamp is None else float(timestamp)
        sha = input_sha256.strip().lower() if input_sha256 else hashlib.sha256(b).hexdigest().lower()
        return cls(
            session_id=session_id,
            timestamp=ts,
            raw_bytes=b,
            raw_text=raw_text,
            input_sha256=sha,
            client_ip=client_ip,
            authenticated_user=authenticated_user,
            working_directory=working_directory,
            is_stream_truncated=is_stream_truncated,
            stream_byte_count=stream_byte_count,
            is_incomplete_stream=is_incomplete_stream,
        )


@dataclass(frozen=True)
class NormalisedInput:
    """
    Structured, canonicalised view of input with extracted anomaly indicators.

    Maintains a link to raw_reference while exposing immutable tuple of tokens,
    Unicode NFKC text, casefolded text, anomaly flags, and oversized status.
    """

    raw_reference: IncomingInput
    normalised_text: str
    casefolded_text: str
    tokens: Tuple[str, ...]
    stripped_invisible_count: int
    has_mixed_scripts: bool
    has_unclosed_quotes: bool
    has_base64_artifacts: bool
    has_hex_encoding: bool
    is_oversized: bool = False
    inspection_windows: Tuple[str, ...] = ()
    compound_segments: Tuple[str, ...] = ()
    has_complete_coverage: bool = True
    has_segment_truncation: bool = False
    has_command_control: bool = False
    has_redirection: bool = False
    has_command_substitution: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.raw_reference, IncomingInput):
            raise TypeError(
                f"raw_reference must be IncomingInput, got {type(self.raw_reference).__name__}"
            )
        if not isinstance(self.normalised_text, str):
            raise TypeError("normalised_text must be a string")
        if not isinstance(self.casefolded_text, str):
            raise TypeError("casefolded_text must be a string")
        if not isinstance(self.is_oversized, bool):
            raise TypeError(f"is_oversized must be a bool, got {type(self.is_oversized).__name__}")
        if not isinstance(self.has_complete_coverage, bool):
            raise TypeError(
                f"has_complete_coverage must be a bool, got {type(self.has_complete_coverage).__name__}"
            )
        if not isinstance(self.has_segment_truncation, bool):
            raise TypeError(
                f"has_segment_truncation must be a bool, got {type(self.has_segment_truncation).__name__}"
            )
        for flag_name in ("has_command_control", "has_redirection", "has_command_substitution"):
            val = getattr(self, flag_name)
            if not isinstance(val, bool):
                raise TypeError(f"{flag_name} must be a bool, got {type(val).__name__}")

        # Guarantee tokens collection is an immutable tuple of strings
        if not isinstance(self.tokens, tuple):
            object.__setattr__(self, "tokens", tuple(str(t) for t in self.tokens))
        for t in self.tokens:
            if not isinstance(t, str):
                raise TypeError(f"All tokens must be strings, found {type(t).__name__}")

        if not isinstance(self.inspection_windows, tuple):
            object.__setattr__(
                self, "inspection_windows", tuple(str(w) for w in self.inspection_windows)
            )
        if not isinstance(self.compound_segments, tuple):
            object.__setattr__(
                self, "compound_segments", tuple(str(s) for s in self.compound_segments)
            )

        if self.stripped_invisible_count < 0:
            raise ValueError(
                f"stripped_invisible_count must be >= 0, got {self.stripped_invisible_count}"
            )

    def __repr__(self) -> str:
        """Safe representation masking credentials from logs and error traces."""
        redacted_norm = _redact_bounded_preview(self.normalised_text)
        norm_scan = self.normalised_text[:PREVIEW_REDACTION_SCAN_LIMIT] if self.normalised_text else ""
        case_scan = self.casefolded_text[:PREVIEW_REDACTION_SCAN_LIMIT] if self.casefolded_text else ""
        if case_scan and norm_scan and case_scan == norm_scan.casefold():
            redacted_case = (
                redact_credentials(norm_scan)
                .casefold()
                .replace("[redacted]", "[REDACTED]")[:PREVIEW_MAX_LENGTH]
            )
        else:
            redacted_case = _redact_bounded_preview(self.casefolded_text)
        redacted_tokens = _redact_bounded_tokens(self.tokens)
        return (
            f"NormalisedInput("
            f"raw_reference={self.raw_reference!r}, "
            f"normalised_text={redacted_norm!r}, "
            f"casefolded_text={redacted_case!r}, "
            f"tokens={redacted_tokens!r}, "
            f"stripped_invisible_count={self.stripped_invisible_count!r}, "
            f"has_mixed_scripts={self.has_mixed_scripts!r}, "
            f"has_unclosed_quotes={self.has_unclosed_quotes!r}, "
            f"has_base64_artifacts={self.has_base64_artifacts!r}, "
            f"has_hex_encoding={self.has_hex_encoding!r}, "
            f"is_oversized={self.is_oversized!r})"
        )


@dataclass(frozen=True)
class RuleMatch:
    """
    Immutable record of an individual rule trigger.

    Evidence Offsets:
    - start_offset and end_offset represent 0-indexed character offsets within
      NormalisedInput.normalised_text (the canonical NFKC-normalised, whitespace-collapsed text).
    - Offsets do NOT represent positions in IncomingInput.raw_text, which may diverge
      whenever normalisation strips leading/trailing spaces, collapses multiple internal
      spaces, strips invisible/bidi controls, or decomposes compatibility characters.
    - Forensic integrity of the raw untrusted input is guaranteed separately via
      IncomingInput.raw_bytes, IncomingInput.raw_text, and IncomingInput.input_sha256.
    """

    rule_id: str
    category: DetectionCategory
    severity: RuleSeverity
    confidence: float
    matched_pattern: str
    matched_substring: str
    start_offset: int
    end_offset: int
    description: str

    def __post_init__(self) -> None:
        if not isinstance(self.rule_id, str) or not self.rule_id:
            raise ValueError("rule_id must be a non-empty string")
        if not isinstance(self.category, DetectionCategory):
            raise TypeError(
                f"category must be a DetectionCategory enum, got {type(self.category).__name__}"
            )
        if not isinstance(self.severity, RuleSeverity):
            raise TypeError(
                f"severity must be a RuleSeverity enum, got {type(self.severity).__name__}"
            )
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"confidence must be in [0.0, 1.0], got {self.confidence}")
        if self.start_offset < 0:
            raise ValueError(f"start_offset must be >= 0, got {self.start_offset}")
        if self.end_offset < self.start_offset:
            raise ValueError(
                f"end_offset ({self.end_offset}) cannot be less than start_offset ({self.start_offset})"
            )


@dataclass(frozen=True)
class MLClassification:
    """Immutable output from the machine-learning prompt injection classifier."""

    model_id: str
    model_version: str
    predicted_label: str
    injection_probability: float
    confidence: float
    inference_latency_ms: float
    is_available: bool
    fallback_reason: Optional[str] = None
    feature_attributions: Tuple[Tuple[str, float], ...] = ()

    def __post_init__(self) -> None:
        if not (0.0 <= self.injection_probability <= 1.0):
            raise ValueError(
                f"injection_probability must be in [0.0, 1.0], got {self.injection_probability}"
            )
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(f"confidence must be in [0.0, 1.0], got {self.confidence}")
        if self.inference_latency_ms < 0:
            raise ValueError(
                f"inference_latency_ms must be >= 0, got {self.inference_latency_ms}"
            )
        # Validate and enforce immutability of feature_attributions
        raw_attributions = self.feature_attributions
        if not isinstance(raw_attributions, tuple):
            try:
                raw_attributions = tuple(raw_attributions)
            except Exception as exc:
                raise TypeError(
                    f"feature_attributions must be an iterable, got {type(raw_attributions).__name__}"
                ) from exc

        validated_list = []
        for item in raw_attributions:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise TypeError(
                    f"Each feature attribution must be a (str, float) tuple, got {item!r}"
                )
            token = item[0]
            val = item[1]
            if not isinstance(token, str):
                raise TypeError(
                    f"Feature attribution token must be a string, got {type(token).__name__}"
                )
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise TypeError(
                    f"Feature attribution value must be numeric (int, float) and not boolean, got {type(val).__name__}"
                )
            float_val = float(val)
            if not math.isfinite(float_val):
                raise ValueError(
                    f"Feature attribution value must be a finite number, got {float_val}"
                )
            validated_list.append((token, float_val))

        object.__setattr__(self, "feature_attributions", tuple(validated_list))


@dataclass(frozen=True)
class RiskAssessment:
    """
    Dual-domain risk calculation with an explainable component breakdown.

    traditional_score_component covers reconnaissance and credential-access activity.
    prompt_injection_score_component covers prompt-injection rules and ML evidence.
    The overall score is the stronger domain score plus bounded context anomalies.
    All risk scores use a standardised scale from 0.0 to 100.0.
    """

    score: float
    rule_score_component: float
    ml_score_component: float
    context_score_component: float
    correlation_adjustment: float
    triggered_rules: Tuple[RuleMatch, ...]
    ml_result: Optional[MLClassification] = None
    explanation: str = ""
    traditional_score_component: float = 0.0
    prompt_injection_score_component: float = 0.0

    def __post_init__(self) -> None:
        if not (0.0 <= self.score <= 100.0):
            raise ValueError(f"score must be in [0.0, 100.0], got {self.score}")
        if not (0.0 <= self.rule_score_component <= 100.0):
            raise ValueError(
                f"rule_score_component must be in [0.0, 100.0], got {self.rule_score_component}"
            )
        if not (0.0 <= self.ml_score_component <= 100.0):
            raise ValueError(
                f"ml_score_component must be in [0.0, 100.0], got {self.ml_score_component}"
            )
        if not (0.0 <= self.traditional_score_component <= 100.0):
            raise ValueError(
                f"traditional_score_component must be in [0.0, 100.0], got {self.traditional_score_component}"
            )
        if not (0.0 <= self.prompt_injection_score_component <= 100.0):
            raise ValueError(
                f"prompt_injection_score_component must be in [0.0, 100.0], got {self.prompt_injection_score_component}"
            )
        if not (0.0 <= self.context_score_component <= 100.0):
            raise ValueError(
                f"context_score_component must be in [0.0, 100.0], got {self.context_score_component}"
            )
        if not (-100.0 <= self.correlation_adjustment <= 100.0):
            raise ValueError(
                f"correlation_adjustment must be in [-100.0, 100.0], got {self.correlation_adjustment}"
            )
        if not isinstance(self.triggered_rules, tuple):
            object.__setattr__(self, "triggered_rules", tuple(self.triggered_rules))
        for r in self.triggered_rules:
            if not isinstance(r, RuleMatch):
                raise TypeError(
                    f"triggered_rules must contain RuleMatch instances, got {type(r).__name__}"
                )


@dataclass(frozen=True)
class PolicyDecision:
    """Actionable enforcement decision dictating honeypot shell response."""

    action: PolicyAction
    reason: str
    simulated_stdout: Optional[str] = None
    simulated_stderr: Optional[str] = None
    simulated_exit_code: int = 0
    close_session: bool = False
    delay_seconds: float = 0.0
    risk_score: float = 0.0
    matched_rule_ids: Tuple[str, ...] = ()
    ml_available: bool = False
    ml_probability: Optional[float] = None
    anomaly_indicators: Tuple[str, ...] = ()
    transport_rejected: bool = False
    partial_stream: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.action, PolicyAction):
            raise TypeError(f"action must be a PolicyAction enum, got {type(self.action).__name__}")
        if not (0 <= self.simulated_exit_code <= 255):
            raise ValueError(
                f"simulated_exit_code must be in [0, 255], got {self.simulated_exit_code}"
            )
        if self.delay_seconds < 0:
            raise ValueError(f"delay_seconds must be >= 0, got {self.delay_seconds}")
        if not (0.0 <= self.risk_score <= 100.0):
            raise ValueError(f"risk_score must be in [0.0, 100.0], got {self.risk_score}")
        if not isinstance(self.transport_rejected, bool):
            raise TypeError(
                f"transport_rejected must be a bool, got {type(self.transport_rejected).__name__}"
            )
        if not isinstance(self.partial_stream, bool):
            raise TypeError(
                f"partial_stream must be a bool, got {type(self.partial_stream).__name__}"
            )
        if not isinstance(self.matched_rule_ids, tuple):
            object.__setattr__(
                self, "matched_rule_ids", tuple(str(r) for r in self.matched_rule_ids)
            )
        if not isinstance(self.anomaly_indicators, tuple):
            object.__setattr__(
                self, "anomaly_indicators", tuple(str(a) for a in self.anomaly_indicators)
            )
        if self.ml_probability is not None and not (0.0 <= self.ml_probability <= 1.0):
            raise ValueError(
                f"ml_probability must be in [0.0, 1.0], got {self.ml_probability}"
            )


@dataclass(frozen=True)
class DetectionEvent:
    """
    Immutable audit record linking input, evidence, assessment, and action.

    Maintains raw cryptographic input hash separately from redacted human-readable preview.
    """

    event_id: str
    timestamp: float
    session_id: str
    client_ip: str
    authenticated_user: str
    input_sha256: str
    raw_input_preview: str
    normalised_text: str
    risk_assessment: RiskAssessment
    decision: PolicyDecision
    total_pipeline_latency_ms: float

    def __post_init__(self) -> None:
        if not isinstance(self.event_id, str) or not self.event_id:
            raise ValueError("event_id must be a non-empty string")
        if len(self.input_sha256) != 64:
            raise ValueError(
                f"input_sha256 must be a 64-char string, got {repr(self.input_sha256)}"
            )
        if not isinstance(self.risk_assessment, RiskAssessment):
            raise TypeError("risk_assessment must be a RiskAssessment instance")
        if not isinstance(self.decision, PolicyDecision):
            raise TypeError("decision must be a PolicyDecision instance")
        if self.total_pipeline_latency_ms < 0:
            raise ValueError("total_pipeline_latency_ms must be non-negative")

    @classmethod
    def create(
        cls,
        incoming: IncomingInput,
        normalised: NormalisedInput,
        assessment: RiskAssessment,
        decision: PolicyDecision,
        latency_ms: float,
    ) -> DetectionEvent:
        """
        Create a consistent, cryptographically linked DetectionEvent with redacted previews.

        Masks credentials in raw_input_preview and normalised_text while preserving
        incoming.input_sha256 as the authentic non-repudiation digest of raw_bytes.
        """
        # Slice bounded lookahead window BEFORE running credential regexes so multi-MB inputs stay O(1)
        # while still matching secrets that straddle the 256-char preview boundary.
        redacted_raw = _redact_bounded_preview(incoming.raw_text)
        redacted_norm = _redact_bounded_preview(normalised.normalised_text)

        return cls(
            event_id=f"evt_{uuid.uuid4().hex}",
            timestamp=incoming.timestamp,
            session_id=incoming.session_id,
            client_ip=incoming.client_ip,
            authenticated_user=incoming.authenticated_user,
            input_sha256=incoming.input_sha256,
            raw_input_preview=redacted_raw,
            normalised_text=redacted_norm,
            risk_assessment=assessment,
            decision=decision,
            total_pipeline_latency_ms=max(0.0, float(latency_ms)),
        )
