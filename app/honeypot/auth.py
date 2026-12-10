"""
SSH Honeypot ServerInterface implementation.

Handles client authentication against fictional decoy credentials and restricts
channel permissions to interactive shell sessions only.

SAFETY RULES:
- Never access Windows accounts or real operating system credentials.
- Never log or print password values.
- Reject all non-interactive exec requests, SFTP subsystems, and port forwarding.
- Authenticate strictly against configured HoneypotConfig decoy credentials.
"""

from __future__ import annotations

import hmac
import threading
from typing import Optional, Union

import paramiko

from app.honeypot.config import HoneypotConfig


class HoneypotServerInterface(paramiko.ServerInterface):
    """
    Paramiko ServerInterface controlling authentication and request authorization.

    Manages authentication checks against HoneypotConfig.decoy_credentials and
    strictly confines channel authorizations to authenticated interactive shell sessions.
    """

    def __init__(self, config: HoneypotConfig, client_addr: tuple[str, int]) -> None:
        """
        Initialize the honeypot server interface.

        Args:
            config: Validated HoneypotConfig instance.
            client_addr: Remote client network address tuple (ip, port).
        """
        super().__init__()
        self.config: HoneypotConfig = config
        self.client_addr: tuple[str, int] = client_addr
        self.authenticated_user: Optional[str] = None
        self.pty_allocated: bool = False
        self.shell_requested_event: threading.Event = threading.Event()
        self.request_rejected_event: threading.Event = threading.Event()

    # --------------------------------------------------------------------------
    # Authentication Callbacks
    # --------------------------------------------------------------------------

    def _clear_authenticated_state(self) -> None:
        """Reset all authentication, PTY allocation, and shell request states."""
        self.authenticated_user = None
        self.pty_allocated = False
        self.shell_requested_event.clear()

    def get_allowed_auths(self, username: str) -> str:
        """
        Return the list of allowed authentication mechanisms.

        Only password authentication is advertised and supported.
        """
        return "password"

    def check_auth_password(self, username: str, password: str) -> int:
        """
        Authenticate client credentials against fictional decoy credentials.

        Uses constant-time UTF-8 byte comparison (hmac.compare_digest) to prevent timing leaks.
        Failed attempts immediately reset all authenticated, PTY, and shell request states.
        Passwords are never stored, logged, or printed.
        """
        # Invalidate any prior authenticated state on each attempt
        self._clear_authenticated_state()

        if not isinstance(username, str) or not isinstance(password, str):
            return paramiko.AUTH_FAILED

        if username in self.config.decoy_credentials:
            expected_password = self.config.decoy_credentials[username]
            if hmac.compare_digest(
                expected_password.encode("utf-8"), password.encode("utf-8")
            ):
                self.authenticated_user = username
                return paramiko.AUTH_SUCCESSFUL

        return paramiko.AUTH_FAILED

    def check_auth_none(self, username: str) -> int:
        """Reject unauthenticated 'none' authentication requests."""
        self._clear_authenticated_state()
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        """Reject public key authentication requests."""
        self._clear_authenticated_state()
        return paramiko.AUTH_FAILED

    # --------------------------------------------------------------------------
    # Channel Authorization Callbacks
    # --------------------------------------------------------------------------

    def check_channel_request(self, kind: str, chanid: int) -> int:
        """
        Authorize opening a channel of the specified kind.

        Permits 'session' channels ONLY IF the client has successfully authenticated.
        All other channel types (e.g., direct-tcpip, forwarded-tcpip) are rejected.
        """
        if self.authenticated_user is None:
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        if kind == "session":
            return paramiko.OPEN_SUCCEEDED

        self.request_rejected_event.set()
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(
        self,
        channel: paramiko.Channel,
        term: str,
        width: int,
        height: int,
        pixelwidth: int,
        pixelheight: int,
        modes: bytes,
    ) -> bool:
        """
        Permit pseudo-terminal (PTY) allocation only for authenticated sessions.
        """
        if self.authenticated_user is None:
            return False

        self.pty_allocated = True
        return True

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        """
        Permit interactive shell requests only for authenticated sessions.
        Signals shell_requested_event upon acceptance.
        """
        if self.authenticated_user is None:
            return False

        self.shell_requested_event.set()
        return True

    def check_channel_exec_request(
        self, channel: paramiko.Channel, command: bytes
    ) -> bool:
        """
        Reject all non-interactive command execution (exec requests).
        Signals request_rejected_event.
        """
        self.request_rejected_event.set()
        return False

    def check_channel_subsystem_request(
        self, channel: paramiko.Channel, name: str
    ) -> bool:
        """
        Reject SFTP and all other subsystem requests.
        Signals request_rejected_event.
        """
        self.request_rejected_event.set()
        return False

    def check_channel_direct_tcpip_request(
        self,
        chanid: int,
        origin: tuple[str, int],
        destination: tuple[str, int],
    ) -> int:
        """
        Reject direct TCP port forwarding attempts.
        Signals request_rejected_event.
        """
        self.request_rejected_event.set()
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_port_forward_request(
        self, address: str, port: int
    ) -> int:
        """
        Reject remote port forwarding attempts.
        Signals request_rejected_event and returns explicit integer 0 to reject.
        """
        self.request_rejected_event.set()
        return 0

    def cancel_port_forward_request(self, address: str, port: int) -> None:
        """No-op for port forward cancellation."""
        pass

    def check_channel_window_change_request(
        self,
        channel: paramiko.Channel,
        width: int,
        height: int,
        pixelwidth: int,
        pixelheight: int,
    ) -> bool:
        """
        Handle terminal window size changes.
        Accepts only when the client is authenticated AND a PTY has been allocated.
        """
        if self.authenticated_user is not None and self.pty_allocated:
            return True
        return False
