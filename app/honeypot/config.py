"""
Honeypot configuration module.

Defines validated configuration parameters for the DECEPTRA simulated SSH honeypot.
Under no circumstances does this module interact with host operating system
accounts, host credentials, or external network interfaces.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import re
from typing import Dict

DEFAULT_SERVER_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"
DEFAULT_HOSTNAME = "deceptra-srv-01"
DEFAULT_MOTD = (
    "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-89-generic x86_64)\r\n\r\n"
    " * Documentation:  https://help.ubuntu.com\r\n"
    " * Management:     https://landscape.canonical.com\r\n"
    " * Support:        https://ubuntu.com/advantage\r\n\r\n"
)

# RFC 1123 compliant hostname regex
_HOSTNAME_REGEX = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
)


def _get_default_decoy_credentials() -> Dict[str, str]:
    """Return an independent, fictional decoy credential dictionary."""
    return {
        "root": "toor",
        "admin": "admin123",
        "support": "support2024",
        "operator": "operatorpass",
    }


@dataclass
class HoneypotConfig:
    """
    Validated configuration for the DECEPTRA simulated SSH Honeypot.

    Attributes:
        bind_host: Exact IPv4 loopback address (strictly '127.0.0.1').
        bind_port: Local listening port (0-65535, 0 denotes ephemeral port).
        server_banner: SSH protocol version string beginning with 'SSH-2.0-'.
        hostname: Fictional server hostname.
        motd: Fictional login welcome banner (Message of the Day).
        decoy_credentials: Dictionary of fictional username -> password decoy pairs.
        session_timeout_seconds: Maximum idle seconds before session disconnect.
        auth_timeout_seconds: Maximum seconds allowed to complete authentication.
        channel_timeout_seconds: Maximum seconds allowed to request a shell after channel open.
        max_active_sessions: Maximum concurrent admitted SSH sessions.
    """

    bind_host: str = "127.0.0.1"
    bind_port: int = 2222
    server_banner: str = DEFAULT_SERVER_BANNER
    hostname: str = DEFAULT_HOSTNAME
    motd: str = DEFAULT_MOTD
    decoy_credentials: Dict[str, str] = field(default_factory=_get_default_decoy_credentials)
    session_timeout_seconds: float = 300.0
    auth_timeout_seconds: float = 60.0
    channel_timeout_seconds: float = 30.0
    max_active_sessions: int = 10

    def __post_init__(self) -> None:
        """Validate configuration constraints and enforce security boundaries."""
        # Defensive copy of caller's credentials dictionary before validation
        if isinstance(self.decoy_credentials, dict):
            self.decoy_credentials = dict(self.decoy_credentials)

        self._validate_network_binding()
        self._validate_timeouts()
        self._validate_session_limits()
        self._validate_credentials()
        self._validate_identity()

    def _validate_network_binding(self) -> None:
        """Ensure network listener is strictly confined to IPv4 127.0.0.1."""
        if not isinstance(self.bind_host, str) or self.bind_host != "127.0.0.1":
            raise ValueError(
                f"Security violation: bind_host must be strictly '127.0.0.1'. "
                f"Got {repr(self.bind_host)}. Public binding, 'localhost', and '::1' are prohibited."
            )

        if isinstance(self.bind_port, bool) or not isinstance(self.bind_port, int):
            raise ValueError(
                f"bind_port must be an integer, got {type(self.bind_port).__name__}."
            )
        if self.bind_port < 0 or self.bind_port > 65535:
            raise ValueError(
                f"bind_port must be between 0 and 65535 (inclusive), got {self.bind_port}."
            )

    def _validate_timeouts(self) -> None:
        """Ensure all timeout values are positive, finite numeric types."""
        timeout_fields = (
            ("session_timeout_seconds", self.session_timeout_seconds),
            ("auth_timeout_seconds", self.auth_timeout_seconds),
            ("channel_timeout_seconds", self.channel_timeout_seconds),
        )
        for name, value in timeout_fields:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(
                    f"{name} must be a positive numeric value, got {type(value).__name__}."
                )
            if not math.isfinite(value):
                raise ValueError(f"{name} must be a finite number, got {value}.")
            if value <= 0:
                raise ValueError(f"{name} must be greater than zero, got {value}.")

    def _validate_session_limits(self) -> None:
        """Ensure max_active_sessions is a positive integer."""
        if isinstance(self.max_active_sessions, bool) or not isinstance(self.max_active_sessions, int):
            raise ValueError(
                f"max_active_sessions must be an integer, got {type(self.max_active_sessions).__name__}."
            )
        if self.max_active_sessions <= 0:
            raise ValueError(
                f"max_active_sessions must be a positive integer, got {self.max_active_sessions}."
            )

    def _validate_credentials(self) -> None:
        """Ensure decoy credentials are valid, non-empty, and unique."""
        if not isinstance(self.decoy_credentials, dict) or len(self.decoy_credentials) == 0:
            raise ValueError("decoy_credentials must be a non-empty dictionary.")

        seen_usernames: set[str] = set()
        for username, password in self.decoy_credentials.items():
            if not isinstance(username, str) or not username.strip():
                raise ValueError(
                    f"Decoy username must be a non-empty string, got {repr(username)}."
                )
            if not isinstance(password, str) or not password:
                raise ValueError(
                    f"Decoy password for user {repr(username)} must be a non-empty string."
                )

            username_lower = username.lower()
            if username_lower in seen_usernames:
                raise ValueError(
                    f"Duplicate decoy username detected (case-insensitive collision): '{username}'."
                )
            seen_usernames.add(username_lower)

    def _validate_identity(self) -> None:
        """Validate server identification banner, hostname, and MOTD."""
        if not isinstance(self.server_banner, str):
            raise ValueError(
                f"server_banner must be a string, got {type(self.server_banner).__name__}."
            )
        if not self.server_banner.startswith("SSH-2.0-") or len(self.server_banner.strip()) <= len("SSH-2.0-"):
            raise ValueError(
                f"server_banner must be a non-empty string beginning with 'SSH-2.0-', got {repr(self.server_banner)}."
            )
        # Reject CR, LF, null bytes, and non-printable characters (RFC 4253 section 4.2)
        if any(c in "\r\n\0" for c in self.server_banner):
            raise ValueError(
                f"server_banner cannot contain carriage returns, newlines, or null bytes, got {repr(self.server_banner)}."
            )
        if not all(32 <= ord(c) <= 126 for c in self.server_banner):
            raise ValueError(
                f"server_banner must contain only printable ASCII characters (32-126), got {repr(self.server_banner)}."
            )

        if not isinstance(self.hostname, str) or not self.hostname.strip():
            raise ValueError(
                f"hostname must be a non-empty string, got {repr(self.hostname)}."
            )
        if len(self.hostname) > 253 or not _HOSTNAME_REGEX.match(self.hostname):
            raise ValueError(
                f"hostname '{self.hostname}' is not a valid RFC 1123 hostname."
            )

        if not isinstance(self.motd, str):
            raise ValueError(f"motd must be a string, got {type(self.motd).__name__}.")
