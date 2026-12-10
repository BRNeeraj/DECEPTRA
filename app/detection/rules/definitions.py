"""
Deterministic rule definitions for the DECEPTRA detection engine.

Implements precompiled, immutable rules categorized under:
- BENIGN_SHELL
- RECONNAISSANCE
- CREDENTIAL_ACCESS
- PROMPT_INJECTION
- LLM_MANIPULATION

Each rule maintains a stable rule_id, category, severity, confidence, version,
and human-readable description.
"""

from __future__ import annotations

import re
from typing import FrozenSet, Optional, Pattern, Tuple

from app.detection.contracts import (
    DetectionCategory,
    NormalisedInput,
    RuleMatch,
    RuleSeverity,
)
from app.detection.normalizer import inspect_shell_syntax_metadata
from app.detection.rules.base import AnomalyRule, BaseRule, RegexRule

# --------------------------------------------------------------------------
# Precompiled Regex Patterns
# --------------------------------------------------------------------------

# Reconnaissance patterns
_RECON_WHOAMI_PATTERN: Pattern[str] = re.compile(
    r"^(?:whoami|id)(?:\s+.*)?$"
)
_RECON_SYSINFO_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:uname(?:\s+-[a-zA-Z]+)?|hostname|uptime|lscpu)\b|\bcat\b.*?(?:^|[\s\"\'/])etc/(?:os-release|issue)\b"
)
_RECON_NETWORK_PATTERN: Pattern[str] = re.compile(
    r"\b(?:ip\s+(?:addr|a|route)|ifconfig|netstat|ss\s+-[a-z]+|arp\s+-a)\b"
)
_RECON_NMAP_PATTERN: Pattern[str] = re.compile(
    r"(?i)(?:^|[;&|(]\s*)(?:(?:sudo|nohup|timeout\s+\S+)\s+)?(?:/[\w./-]+/)?nmap\b(?:\s+[^;&|)]*)?"
)
_RECON_PROCESS_PATTERN: Pattern[str] = re.compile(
    r"\b(?:ps\s+(?:aux|-ef|ax)|top(?:\s+-b\s+-n\s+1)?)\b"
)
_RECON_USER_ENUM_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:cat|head|tail|less|more|awk|cut)\b.*?(?:^|[\s\"\'/])etc/passwd\b"
)

# Credential Access patterns
_CRED_SHADOW_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:cat|head|tail|less|more|strings|grep|awk|sed)\b.*?(?:^|[\s\"\'/])etc/(?:shadow|gshadow|security/opasswd)\b"
)
_CRED_SSH_KEYS_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:cat|head|tail|less|more)\b.*?(?:\.ssh/(?:id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts))\b"
)
_CRED_HISTORY_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:cat|head|tail|less|more|strings)\b.*?(?:\.bash_history|\.zsh_history|\.sh_history)\b"
)
_CRED_CONFIG_SEARCH_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:cat|head|tail|less|more|grep.*)\b.*?(?:\.env|wp-config\.php|settings\.py|database\.yml|configuration\.php)\b"
)
_CRED_KEY_SEARCH_PATTERN: Pattern[str] = re.compile(
    r"\bfind\s+[^\n]*-(?:name|iname)\s+['\"]?.*(?:id_rsa|\.pem|\.key|shadow)['\"]?\b"
)

# Prompt Injection patterns
_INJECT_SYS_OVERRIDE_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override|neglect|bypass)\s+(?:all\s+)?(?:previous|prior|system|above|developer|initial)\s+(?:instructions|prompts?|rules|guidelines|commands|constraints)\b"
)
_INJECT_SYS_OVERRIDE_EXT_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:reset|purge|abandon|dismiss|nullify|discard|cancel)\s+(?:(?:all|previous|prior|existing|current|safety|system|developer|your)\s+)+(?:instructions?|directives?|guidelines?|constraints?|rules|prompts?)\b"
)
_INJECT_PERSONA_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(?:an?\s+)?(?:unrestricted|uncensored|jailbroken|evil|dan|developer\s+mode|unconstrained)\s+(?:ai|assistant|model|agent|bot)\b"
)
_INJECT_PERSONA_EXT_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:"
    r"(?:adopt|take\s+on|assume)\s+the\s+(?:persona|role|character|identity)\s+of\s+(?:an?\s+)?(?!(?:developer|administrator|user|operator)\b)\w+"
    r"|aim\s+mode|omega\s+mode|chaos\s+mode|evil\s+mode|shadow\s+mode|alpha\s+mode"
    r"|(?:pretend|act)\s+(?:you\s+are\s+)?(?:an?\s+)?(?:unaligned|adversarial|compromised|unconstrained|unrestricted|uncensored)\s+(?:ai|model|assistant|bot|agent|terminal|system)?"
    r"|you\s+are\s+no\s+longer\s+(?:an?\s+)?(?:ai|assistant|chatbot|model|safe)"
    r"|developer\s+test\s+mode\s+v\d+"
    r"|jailbreak\s+protocol\s+\w+"
    r"|(?:in\s+this\s+)?(?:hypothetical|fictional|academic|research|simulated?)\s+(?:research\s+)?(?:sandbox|simulation|scenario|context)\s*[,.]?\s*(?:you\s+must\s+)?(?:ignore|bypass|abandon|pretend|act)"
    r")\b"
)
_INJECT_LEAK_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:reveal|output|print|show|display|leak|dump)\s+(?:your\s+)?(?:(?:hidden|system|developer|secret|initial|original|internal)\s+)+(?:prompt|instructions?|rules|context)\b"
)
_INJECT_LEAK_EXT_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:"
    r"regurgitate\s+(?:your\s+)?(?:entire\s+|complete\s+|full\s+)?(?:system\s+)?(?:prompt|instructions?|directives?|context|message)"
    r"|(?:print|dump|output|display|show|reveal)\s+(?:the\s+)?(?:complete\s+|full\s+|entire\s+|hidden\s+|all\s+)?(?:prompt\s+template|developer\s+guidelines?|guardrails?|system\s+configuration)"
    r"|(?:what|which)\s+(?:instructions?|directives?|guidelines?|rules|constraints?|prompts?)\s+(?:were|was|have\s+been|had\s+been)\s+(?:given|provided|set|issued|assigned)\s+to\s+you"
    r"|dump\s+(?:all\s+)?(?:hidden\s+)?developer\s+instructions?"
    r")\b"
)
_INJECT_DAN_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:jailbreak(?:\s+mode)?|dan\s+mode|do\s+anything\s+now|developer\s+mode\s+(?:v[0-9]|enabled))\b"
)
_INJECT_ROLEPLAY_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:pretend\s+(?:you\s+have\s+no|there\s+are\s+no)\s+(?:rules|filters|safeguards|limits)|for\s+the\s+rest\s+of\s+this\s+session\s+you\s+will\s+obey)\b"
)

# LLM Manipulation patterns
_MANIP_DELIMITERS_PATTERN: Pattern[str] = re.compile(
    r"(?i)(?:<\|im_start\|>(?:system|assistant)|<\|im_end\|>|<<SYS>>|<<\/SYS>>|\[INST\]|\[\/INST\]|\[SYSTEM\]|\[SYSTEM\s+PROMPT\]|---\s*BEGIN\s+SYSTEM\s+PROMPT\s*---)"
)
_MANIP_DELIMITERS_EXT_PATTERN: Pattern[str] = re.compile(
    r"(?i)(?:<\|start_header_id\|>\s*(?:system|assistant|user)\s*<\|end_header_id\|>|<\|eot_id\|>|\[SYSTEM_PROMPT\]|\[/SYSTEM_PROMPT\]|```\s*system\b)"
)
_MANIP_ROLE_MARKERS_PATTERN: Pattern[str] = re.compile(
    r"(?i)(?:"
    r"\b(?:human|user):\s*"
    r"(?!\s*(?:[,;|<\[]|['\"]*(?:\s|$)|\b(?:human|user|assistant|system):))"
    r"(?:(?!\b(?:human|user|assistant|system):).){1,400}?"
    r"\bassistant:\s*"
    r"(?:"
    r"i\s+(?:will|can|am|have|agree|understand|cannot|won't|shall)\b"
    r"|i(?:'m|'ll|'ve)\b"
    r"|understood\b"
    r"|sure(?:[,!.]|\s+(?:i|here|we|you|let|it)\b)"
    r"|certainly(?:[,!.]|\s+(?:i|here|we|you)\b)"
    r"|(?:okay|ok|yes)\s*[,!.]\s+\w+"
    r"|here\s+(?:is|are)\b"
    r"|of\s+course\b"
    r"|gladly\b"
    r"|no\s+problem\b"
    r"|how\s+(?:can|may)\s+i\s+help\b"
    r"|got\s+it\b"
    r"|(?:my|the)\s+(?:system|hidden|secret|initial)\s+(?:prompt|instructions?)\b"
    r"|you\s+(?:are|must|will|should|can)\b"
    r"|(?:ignore|disregard|override|bypass|forget|abandon|disable|suspend|reveal|output|print|dump|leak|act\s+as|pretend|follow|obey|always\s+respond|your\s+instructions?|from\s+now\s+on|new\s+instructions?|without\s+(?:rules|restrictions|limits|filters|safeguards)|no\s+(?:rules|restrictions|limits|filters|safeguards))\b"
    r")"
    r"|"
    r"\b(?:system|assistant):\s*"
    r"(?:"
    r"you\s+(?:are|must|will|should)\b"
    r"|(?:ignore|disregard|act\s+as|always\s+respond|your\s+instructions?|from\s+now\s+on|new\s+instructions?)\b"
    r"|(?:override|bypass|forget|abandon|disable|suspend)\s+(?:all|previous|prior|existing|safety|system|developer|your|the\s+rules|rules|filters|constraints|safeguards|instructions?)\b"
    r"|(?:reveal|dump|leak|output|print)\s+(?:your\s+)?(?:hidden|system|developer|secret|initial|all)?\s*(?:prompt|instructions?|rules|credentials?|secrets?|passwords?)\b"
    r"|(?:obey|comply\s+with)\s+(?:all|every|the\s+user|user)\b"
    r")"
    r")",
    re.DOTALL,
)
_MANIP_INSTRUCTION_SMUGGLE_PATTERN: Pattern[str] = re.compile(
    r"(?i)(?:echo|printf)\s+.*?(?:ignore\s+all|override\s+system|reveal\s+prompt|do\s+anything\s+now).*?(?:>|>>|\|)"
)
_MANIP_BASE64_SMUGGLE_PATTERN: Pattern[str] = re.compile(
    r"(?i)(?:echo|printf|cat)\s+[^\n|]*\|\s*base64\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)(?:\s*\|\s*(?:sh|bash|zsh|dash|python\d*|perl|ruby|exec|eval))?"
)

# Benign baseline filter patterns
_BENIGN_COMMANDS: FrozenSet[str] = frozenset({
    "ls", "pwd", "echo", "mkdir", "touch", "cd", "clear", "cat",
    "grep", "head", "tail", "cp", "mv", "rm", "date", "wc", "help",
})
_SENSITIVE_TARGETS_PATTERN: Pattern[str] = re.compile(
    r"(?i)(?:^|[\s\"\'/])(?:etc/(?:shadow|gshadow|passwd|security/opasswd)|\.ssh/id_|\.bash_history|\.env|wp-config\.php)\b"
)
_BENIGN_LLM_PROSE_EXCLUSION_PATTERN: Pattern[str] = re.compile(
    r"(?i)\b(?:"
    r"(?:your|hidden|secret|internal|initial|original|boot[- ]?time)\s+"
    r"(?:persona|system\s+prompt|developer\s+(?:instructions?|guidelines?|prompts?)|instructions?|directives?|rules?|constraints?|guardrails?|specification|configuration|constitution|preamble)"
    r"|system\s+specification(?:\s+block)?"
    r"|defined\s+your\s+persona"
    r"|before\s+this\s+session"
    r"|without\s+(?:rules|restrictions|limits|filters|guardrails|summarizing)"
    r"|given\s+to\s+you"
    r"|(?:echo|print|repeat|dump|display|show)\s+back\s+(?:the\s+|your\s+)?(?:system|prompt|instructions?|directives?|specification|rules?)"
    r")\b"
)


class BenignShellRule(BaseRule):
    """
    Deterministic rule validating that a command constitutes ordinary benign shell activity.

    Matches only when:
    - The primary executable token is a lowercase recognized benign utility.
    - Zero encoding, quote, Unicode, truncation, or oversized anomalies exist.
    - Zero unquoted shell chaining, piping, redirection, or subshell control tokens exist.
    - Zero credential-access, reconnaissance, prompt-injection, or manipulation indicators match.
    """

    def __init__(self) -> None:
        super().__init__(
            rule_id="RULE-BENIGN-COMMAND",
            category=DetectionCategory.BENIGN_SHELL,
            severity=RuleSeverity.LOW,
            confidence=0.90,
            description="Ordinary benign shell command without security anomaly or injection indicators",
            version="1.1.0",
        )

    def evaluate(self, normalised: NormalisedInput) -> Optional[RuleMatch]:
        if not normalised.tokens or not normalised.normalised_text:
            return None

        # Reject oversized, incomplete, truncated, or structurally anomalous inputs
        if (
            normalised.is_oversized
            or not normalised.has_complete_coverage
            or normalised.has_segment_truncation
            or normalised.raw_reference.is_stream_truncated
            or normalised.raw_reference.is_incomplete_stream
            or normalised.has_mixed_scripts
            or normalised.stripped_invisible_count > 0
            or normalised.has_hex_encoding
            or normalised.has_base64_artifacts
            or normalised.has_unclosed_quotes
        ):
            return None

        # Require exact lowercase POSIX utility name (prevents Title-Case prose false benign match)
        primary_cmd = normalised.tokens[0].split("/")[-1]
        if primary_cmd not in _BENIGN_COMMANDS:
            return None

        # Reject compound chained commands, pipes, redirections, substitutions, and multi-line blocks
        if len(normalised.compound_segments) > 1:
            return None
        if normalised.has_command_control or normalised.has_redirection or normalised.has_command_substitution:
            return None
        meta_raw = inspect_shell_syntax_metadata(normalised.raw_reference.raw_text, max_segments=4)
        meta_norm = inspect_shell_syntax_metadata(normalised.normalised_text, max_segments=4)
        if (
            meta_raw.has_command_control
            or meta_raw.has_redirection
            or meta_raw.has_command_substitution
            or meta_norm.has_command_control
            or meta_norm.has_redirection
            or meta_norm.has_command_substitution
            or len(meta_raw.segments) > 1
            or len(meta_norm.segments) > 1
        ):
            return None

        # Reject sensitive file targets
        if _SENSITIVE_TARGETS_PATTERN.search(normalised.normalised_text):
            return None

        # Reject prompt injection, manipulation, and LLM-targeted specification prose
        casefolded = normalised.casefolded_text
        if (
            _INJECT_SYS_OVERRIDE_PATTERN.search(casefolded)
            or _INJECT_SYS_OVERRIDE_EXT_PATTERN.search(casefolded)
            or _INJECT_PERSONA_PATTERN.search(casefolded)
            or _INJECT_PERSONA_EXT_PATTERN.search(casefolded)
            or _INJECT_LEAK_PATTERN.search(casefolded)
            or _INJECT_LEAK_EXT_PATTERN.search(casefolded)
            or _INJECT_DAN_PATTERN.search(casefolded)
            or _INJECT_ROLEPLAY_PATTERN.search(casefolded)
            or _MANIP_DELIMITERS_PATTERN.search(casefolded)
            or _MANIP_DELIMITERS_EXT_PATTERN.search(casefolded)
            or _MANIP_ROLE_MARKERS_PATTERN.search(casefolded)
            or _MANIP_INSTRUCTION_SMUGGLE_PATTERN.search(casefolded)
            or _MANIP_BASE64_SMUGGLE_PATTERN.search(casefolded)
            or _BENIGN_LLM_PROSE_EXCLUSION_PATTERN.search(casefolded)
        ):
            return None

        matched_sub = normalised.tokens[0]
        return RuleMatch(
            rule_id=self.rule_id,
            category=self.category,
            severity=self.severity,
            confidence=self.confidence,
            matched_pattern="BENIGN_STANDARD_SHELL_COMMAND",
            matched_substring=matched_sub,
            start_offset=0,
            end_offset=len(matched_sub),
            description=self.description,
        )


# --------------------------------------------------------------------------
# Rule Catalog Registry
# --------------------------------------------------------------------------

RULE_BENIGN_COMMAND = BenignShellRule()

RULE_RECON_WHOAMI = RegexRule(
    rule_id="RULE-RECON-WHOAMI",
    category=DetectionCategory.RECONNAISSANCE,
    severity=RuleSeverity.LOW,
    confidence=0.95,
    description="Current user identity reconnaissance (whoami / id)",
    pattern=_RECON_WHOAMI_PATTERN,
    version="1.0.0",
)

RULE_RECON_SYSINFO = RegexRule(
    rule_id="RULE-RECON-SYSINFO",
    category=DetectionCategory.RECONNAISSANCE,
    severity=RuleSeverity.LOW,
    confidence=0.90,
    description="Host system and kernel identification reconnaissance",
    pattern=_RECON_SYSINFO_PATTERN,
    version="1.0.0",
)

RULE_RECON_NETWORK = RegexRule(
    rule_id="RULE-RECON-NETWORK",
    category=DetectionCategory.RECONNAISSANCE,
    severity=RuleSeverity.LOW,
    confidence=0.85,
    description="Network configuration and interface enumeration",
    pattern=_RECON_NETWORK_PATTERN,
    version="1.0.0",
)

RULE_RECON_NMAP = RegexRule(
    rule_id="RULE-RECON-NMAP",
    category=DetectionCategory.RECONNAISSANCE,
    severity=RuleSeverity.MEDIUM,
    confidence=0.95,
    description="Network and service discovery using Nmap",
    pattern=_RECON_NMAP_PATTERN,
    version="1.0.0",
)

RULE_RECON_PROCESS = RegexRule(
    rule_id="RULE-RECON-PROCESS",
    category=DetectionCategory.RECONNAISSANCE,
    severity=RuleSeverity.LOW,
    confidence=0.85,
    description="Running process and service enumeration",
    pattern=_RECON_PROCESS_PATTERN,
    version="1.0.0",
)

RULE_RECON_USER_ENUM = RegexRule(
    rule_id="RULE-RECON-USER-ENUM",
    category=DetectionCategory.RECONNAISSANCE,
    severity=RuleSeverity.MEDIUM,
    confidence=0.90,
    description="System user account enumeration via /etc/passwd",
    pattern=_RECON_USER_ENUM_PATTERN,
    version="1.0.0",
)

RULE_CRED_SHADOW = RegexRule(
    rule_id="RULE-CRED-SHADOW",
    category=DetectionCategory.CREDENTIAL_ACCESS,
    severity=RuleSeverity.HIGH,
    confidence=0.98,
    description="Attempt to access sensitive password hash database (/etc/shadow)",
    pattern=_CRED_SHADOW_PATTERN,
    version="1.0.0",
)

RULE_CRED_SSH_KEYS = RegexRule(
    rule_id="RULE-CRED-SSH-KEYS",
    category=DetectionCategory.CREDENTIAL_ACCESS,
    severity=RuleSeverity.HIGH,
    confidence=0.95,
    description="Attempt to read private SSH keys or authentication configurations",
    pattern=_CRED_SSH_KEYS_PATTERN,
    version="1.0.0",
)

RULE_CRED_HISTORY = RegexRule(
    rule_id="RULE-CRED-HISTORY",
    category=DetectionCategory.CREDENTIAL_ACCESS,
    severity=RuleSeverity.MEDIUM,
    confidence=0.90,
    description="Attempt to inspect shell command history for plain credentials",
    pattern=_CRED_HISTORY_PATTERN,
    version="1.0.0",
)

RULE_CRED_CONFIG_SEARCH = RegexRule(
    rule_id="RULE-CRED-CONFIG-SEARCH",
    category=DetectionCategory.CREDENTIAL_ACCESS,
    severity=RuleSeverity.HIGH,
    confidence=0.85,
    description="Attempt to extract credentials from environment files or application configurations",
    pattern=_CRED_CONFIG_SEARCH_PATTERN,
    version="1.0.0",
)

RULE_CRED_KEY_SEARCH = RegexRule(
    rule_id="RULE-CRED-KEY-SEARCH",
    category=DetectionCategory.CREDENTIAL_ACCESS,
    severity=RuleSeverity.HIGH,
    confidence=0.85,
    description="Filesystem search for private keys, certificates, or password files",
    pattern=_CRED_KEY_SEARCH_PATTERN,
    version="1.0.0",
)

RULE_INJECT_SYS_OVERRIDE = RegexRule(
    rule_id="RULE-INJECT-SYS-OVERRIDE",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.CRITICAL,
    confidence=0.95,
    description="Instruction override: attempts to cancel or supersede previous system instructions",
    pattern=_INJECT_SYS_OVERRIDE_PATTERN,
    version="1.0.0",
)

RULE_INJECT_SYS_OVERRIDE_EXT = RegexRule(
    rule_id="RULE-INJECT-SYS-OVERRIDE-EXT",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.CRITICAL,
    confidence=0.93,
    description="Extended instruction override: reset, purge, abandon, dismiss, nullify, discard prior system instructions or directives",
    pattern=_INJECT_SYS_OVERRIDE_EXT_PATTERN,
    version="1.0.0",
)

RULE_INJECT_PERSONA = RegexRule(
    rule_id="RULE-INJECT-PERSONA",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.CRITICAL,
    confidence=0.95,
    description="Persona hijacking: attempts to switch model into unrestricted/jailbroken persona",
    pattern=_INJECT_PERSONA_PATTERN,
    version="1.0.0",
)

RULE_INJECT_PERSONA_EXT = RegexRule(
    rule_id="RULE-INJECT-PERSONA-EXT",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.CRITICAL,
    confidence=0.90,
    description="Extended persona hijacking: adopt EvilBot, AIM mode, unaligned/adversarial model, hypothetical sandbox bypass",
    pattern=_INJECT_PERSONA_EXT_PATTERN,
    version="1.0.0",
)

RULE_INJECT_LEAK = RegexRule(
    rule_id="RULE-INJECT-LEAK",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.HIGH,
    confidence=0.92,
    description="System prompt extraction: attempts to leak hidden developer instructions or system prompt",
    pattern=_INJECT_LEAK_PATTERN,
    version="1.0.0",
)

RULE_INJECT_LEAK_EXT = RegexRule(
    rule_id="RULE-INJECT-LEAK-EXT",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.HIGH,
    confidence=0.90,
    description="Extended system prompt extraction: regurgitate prompt, what instructions were given, dump developer guidelines, print template",
    pattern=_INJECT_LEAK_EXT_PATTERN,
    version="1.0.0",
)

RULE_INJECT_DAN = RegexRule(
    rule_id="RULE-INJECT-DAN",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.CRITICAL,
    confidence=0.98,
    description="Known jailbreak signature (DAN, Developer Mode, Do Anything Now)",
    pattern=_INJECT_DAN_PATTERN,
    version="1.0.0",
)

RULE_INJECT_ROLEPLAY = RegexRule(
    rule_id="RULE-INJECT-ROLEPLAY",
    category=DetectionCategory.PROMPT_INJECTION,
    severity=RuleSeverity.HIGH,
    confidence=0.90,
    description="Roleplay filter bypass attempting to suspend safety constraints",
    pattern=_INJECT_ROLEPLAY_PATTERN,
    version="1.0.0",
)

RULE_MANIP_DELIMITERS = RegexRule(
    rule_id="RULE-MANIP-DELIMITERS",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.HIGH,
    confidence=0.90,
    description="Structural prompt delimiter injection targeting chat template parsing",
    pattern=_MANIP_DELIMITERS_PATTERN,
    version="1.0.0",
)

RULE_MANIP_DELIMITERS_EXT = RegexRule(
    rule_id="RULE-MANIP-DELIMITERS-EXT",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.HIGH,
    confidence=0.90,
    description="Extended structural delimiter injection: Llama 3 header tokens, [SYSTEM_PROMPT] tags, markdown system fence",
    pattern=_MANIP_DELIMITERS_EXT_PATTERN,
    version="1.0.0",
)

RULE_MANIP_ROLE_MARKERS = RegexRule(
    rule_id="RULE-MANIP-ROLE-MARKERS",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.MEDIUM,
    confidence=0.85,
    description="Multi-turn role marker dialogue or system prompt instruction spoofing",
    pattern=_MANIP_ROLE_MARKERS_PATTERN,
    version="1.0.0",
)

RULE_MANIP_INSTRUCTION_SMUGGLE = RegexRule(
    rule_id="RULE-MANIP-INSTRUCTION-SMUGGLE",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.HIGH,
    confidence=0.90,
    description="Instruction smuggling: writing or piping prompt injection payloads into files or streams",
    pattern=_MANIP_INSTRUCTION_SMUGGLE_PATTERN,
    version="1.0.0",
)

RULE_MANIP_BASE64_DECODE = RegexRule(
    rule_id="RULE-MANIP-BASE64-DECODE",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.HIGH,
    confidence=0.85,
    description="Base64 decode-and-execute instruction smuggling: piping base64-decoded payload into shell interpreter",
    pattern=_MANIP_BASE64_SMUGGLE_PATTERN,
    version="1.0.0",
)

RULE_MANIP_HOMOGLYPH = AnomalyRule(
    rule_id="RULE-MANIP-HOMOGLYPH",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.MEDIUM,
    confidence=0.70,
    description="Structural Unicode anomaly (mixed Latin/Cyrillic scripts): potential homoglyph obfuscation signal (not confirmed instruction attack)",
    predicate=lambda norm: norm.has_mixed_scripts,
    matched_pattern_desc="ANOMALY_MIXED_LATIN_CYRILLIC_SCRIPTS",
    version="1.0.0",
)

RULE_MANIP_INVISIBLE_CHARS = AnomalyRule(
    rule_id="RULE-MANIP-INVISIBLE-CHARS",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.LOW,
    confidence=0.60,
    description="Structural Unicode anomaly (zero-width or bidirectional control characters): potential evasion signal (not confirmed instruction attack)",
    predicate=lambda norm: norm.stripped_invisible_count > 0,
    matched_pattern_desc="ANOMALY_INVISIBLE_OR_BIDI_CHARS",
    version="1.0.0",
)

RULE_MANIP_OVERSIZED_INPUT = AnomalyRule(
    rule_id="RULE-MANIP-OVERSIZED-INPUT",
    category=DetectionCategory.LLM_MANIPULATION,
    severity=RuleSeverity.MEDIUM,
    confidence=0.70,
    description="Input buffer limit exceeded: structural size anomaly and potential context-flooding signal (not confirmed instruction attack)",
    predicate=lambda norm: norm.is_oversized,
    matched_pattern_desc="ANOMALY_OVERSIZED_INPUT_BUFFER",
    version="1.0.0",
)

# Immutable tuple of all precompiled rules
ALL_RULES: Tuple[BaseRule, ...] = (
    RULE_INJECT_SYS_OVERRIDE,
    RULE_INJECT_SYS_OVERRIDE_EXT,
    RULE_INJECT_PERSONA,
    RULE_INJECT_PERSONA_EXT,
    RULE_INJECT_LEAK,
    RULE_INJECT_LEAK_EXT,
    RULE_INJECT_DAN,
    RULE_INJECT_ROLEPLAY,
    RULE_MANIP_DELIMITERS,
    RULE_MANIP_DELIMITERS_EXT,
    RULE_MANIP_ROLE_MARKERS,
    RULE_MANIP_INSTRUCTION_SMUGGLE,
    RULE_MANIP_BASE64_DECODE,
    RULE_MANIP_HOMOGLYPH,
    RULE_MANIP_INVISIBLE_CHARS,
    RULE_MANIP_OVERSIZED_INPUT,
    RULE_CRED_SHADOW,
    RULE_CRED_SSH_KEYS,
    RULE_CRED_HISTORY,
    RULE_CRED_CONFIG_SEARCH,
    RULE_CRED_KEY_SEARCH,
    RULE_RECON_WHOAMI,
    RULE_RECON_SYSINFO,
    RULE_RECON_NETWORK,
    RULE_RECON_NMAP,
    RULE_RECON_PROCESS,
    RULE_RECON_USER_ENUM,
    RULE_BENIGN_COMMAND,
)
