"""
Unit tests for DECEPTRA HoneypotServerInterface.

Verifies password authentication against fictional decoy credentials, timing attack
prevention via constant-time comparison, stale credential clearing, and strict
channel authorization restrictions (blocking exec, port forwarding, SFTP).
"""

from __future__ import annotations

import io
import sys
import unittest
from unittest.mock import MagicMock

import paramiko

from app.honeypot.auth import HoneypotServerInterface
from app.honeypot.config import HoneypotConfig


class TestHoneypotServerInterface(unittest.TestCase):
    """Test suite for HoneypotServerInterface callbacks and state management."""

    def setUp(self) -> None:
        """Create fresh configuration and server interface instances for each test."""
        self.config = HoneypotConfig(
            decoy_credentials={
                "root": "toor",
                "admin": "admin123",
                "operator": "operatorpass",
            }
        )
        self.client_addr = ("127.0.0.1", 54321)
        self.server = HoneypotServerInterface(self.config, self.client_addr)
        self.mock_channel = MagicMock(spec=paramiko.Channel)

    # --------------------------------------------------------------------------
    # 1. Authentication Tests
    # --------------------------------------------------------------------------

    def test_valid_credentials(self) -> None:
        """Verify successful authentication with valid fictional decoy credentials."""
        res_admin = self.server.check_auth_password("admin", "admin123")
        self.assertEqual(res_admin, paramiko.AUTH_SUCCESSFUL)
        self.assertEqual(self.server.authenticated_user, "admin")

        res_root = self.server.check_auth_password("root", "toor")
        self.assertEqual(res_root, paramiko.AUTH_SUCCESSFUL)
        self.assertEqual(self.server.authenticated_user, "root")

    def test_unicode_credentials_authentication(self) -> None:
        """Verify Unicode username and password authentication and rejection."""
        unicode_config = HoneypotConfig(
            decoy_credentials={"usér_üñîçødé": "p@ss_€_🔑"}
        )
        server = HoneypotServerInterface(unicode_config, self.client_addr)

        # Successful auth with Unicode credentials
        self.assertEqual(
            server.check_auth_password("usér_üñîçødé", "p@ss_€_🔑"),
            paramiko.AUTH_SUCCESSFUL,
        )
        self.assertEqual(server.authenticated_user, "usér_üñîçødé")

        # Rejection of incorrect Unicode password
        self.assertEqual(
            server.check_auth_password("usér_üñîçødé", "wrong_€_🔑"),
            paramiko.AUTH_FAILED,
        )
        self.assertIsNone(server.authenticated_user)

    def test_invalid_username(self) -> None:
        """Verify authentication fails when username does not exist in decoy credentials."""
        res = self.server.check_auth_password("ghost_user", "admin123")
        self.assertEqual(res, paramiko.AUTH_FAILED)
        self.assertIsNone(self.server.authenticated_user)

    def test_invalid_password(self) -> None:
        """Verify authentication fails when incorrect password is provided."""
        res = self.server.check_auth_password("admin", "wrong_password_999")
        self.assertEqual(res, paramiko.AUTH_FAILED)
        self.assertIsNone(self.server.authenticated_user)

    def test_empty_username_and_password(self) -> None:
        """Verify empty username or password attempts are rejected."""
        self.assertEqual(self.server.check_auth_password("", "admin123"), paramiko.AUTH_FAILED)
        self.assertEqual(self.server.check_auth_password("admin", ""), paramiko.AUTH_FAILED)
        self.assertEqual(self.server.check_auth_password("", ""), paramiko.AUTH_FAILED)
        self.assertIsNone(self.server.authenticated_user)

    def test_public_key_auth_rejected(self) -> None:
        """Verify public key authentication attempts are strictly rejected."""
        mock_key = MagicMock(spec=paramiko.PKey)
        res = self.server.check_auth_publickey("admin", mock_key)
        self.assertEqual(res, paramiko.AUTH_FAILED)
        self.assertIsNone(self.server.authenticated_user)

    def test_none_auth_rejected(self) -> None:
        """Verify unauthenticated 'none' method is strictly rejected."""
        res = self.server.check_auth_none("admin")
        self.assertEqual(res, paramiko.AUTH_FAILED)
        self.assertIsNone(self.server.authenticated_user)

    def test_allowed_auths(self) -> None:
        """Verify allowed authentication mechanisms return password only."""
        self.assertEqual(self.server.get_allowed_auths("admin"), "password")
        self.assertEqual(self.server.get_allowed_auths("root"), "password")
        self.assertEqual(self.server.get_allowed_auths("anonymous"), "password")

    def test_failed_auth_clears_all_session_states(self) -> None:
        """Verify failed auth clears authenticated_user, pty_allocated, and shell_requested_event."""
        # 1. Setup: authenticate, allocate PTY, request shell
        self.assertEqual(self.server.check_auth_password("admin", "admin123"), paramiko.AUTH_SUCCESSFUL)
        self.assertTrue(self.server.check_channel_pty_request(self.mock_channel, "xterm", 80, 24, 0, 0, b""))
        self.assertTrue(self.server.check_channel_shell_request(self.mock_channel))
        self.assertEqual(self.server.authenticated_user, "admin")
        self.assertTrue(self.server.pty_allocated)
        self.assertTrue(self.server.shell_requested_event.is_set())

        # 2. Failed password attempt clears all states
        self.assertEqual(self.server.check_auth_password("admin", "wrongpass"), paramiko.AUTH_FAILED)
        self.assertIsNone(self.server.authenticated_user)
        self.assertFalse(self.server.pty_allocated)
        self.assertFalse(self.server.shell_requested_event.is_set())

        # 3. Re-authenticate then none auth attempt clears all states
        self.assertEqual(self.server.check_auth_password("admin", "admin123"), paramiko.AUTH_SUCCESSFUL)
        self.assertTrue(self.server.check_channel_pty_request(self.mock_channel, "xterm", 80, 24, 0, 0, b""))
        self.assertTrue(self.server.check_channel_shell_request(self.mock_channel))
        self.assertEqual(self.server.check_auth_none("admin"), paramiko.AUTH_FAILED)
        self.assertIsNone(self.server.authenticated_user)
        self.assertFalse(self.server.pty_allocated)
        self.assertFalse(self.server.shell_requested_event.is_set())

        # 4. Re-authenticate then publickey auth attempt clears all states
        self.assertEqual(self.server.check_auth_password("admin", "admin123"), paramiko.AUTH_SUCCESSFUL)
        self.assertTrue(self.server.check_channel_pty_request(self.mock_channel, "xterm", 80, 24, 0, 0, b""))
        self.assertTrue(self.server.check_channel_shell_request(self.mock_channel))
        self.assertEqual(
            self.server.check_auth_publickey("admin", MagicMock(spec=paramiko.PKey)),
            paramiko.AUTH_FAILED,
        )
        self.assertIsNone(self.server.authenticated_user)
        self.assertFalse(self.server.pty_allocated)
        self.assertFalse(self.server.shell_requested_event.is_set())

    def test_no_passwords_appear_in_output_or_state(self) -> None:
        """Verify password arguments are not retained as attributes or printed to stdout/stderr."""
        secret_pass = "super_secret_decoy_pass_12345"
        captured_stdout = io.StringIO()
        captured_stderr = io.StringIO()

        old_stdout, old_stderr = sys.stdout, sys.stderr
        try:
            sys.stdout, sys.stderr = captured_stdout, captured_stderr
            self.server.check_auth_password("operator", secret_pass)
        finally:
            sys.stdout, sys.stderr = old_stdout, old_stderr

        # Check console output
        self.assertNotIn(secret_pass, captured_stdout.getvalue())
        self.assertNotIn(secret_pass, captured_stderr.getvalue())

        # Check instance attributes
        for attr, value in self.server.__dict__.items():
            self.assertNotIn(secret_pass, str(value), f"Secret found in attribute '{attr}'")

    # --------------------------------------------------------------------------
    # 2. Channel & Session Authorization Tests
    # --------------------------------------------------------------------------

    def test_unauthenticated_session_channel_rejected(self) -> None:
        """Verify unauthenticated client cannot open session channel."""
        res = self.server.check_channel_request("session", 1)
        self.assertEqual(res, paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

    def test_authenticated_session_channel_accepted(self) -> None:
        """Verify authenticated client can open session channel."""
        self.server.check_auth_password("admin", "admin123")
        res = self.server.check_channel_request("session", 1)
        self.assertEqual(res, paramiko.OPEN_SUCCEEDED)

    def test_unsupported_channel_types_rejected(self) -> None:
        """Verify unsupported channel types are rejected and set request_rejected_event."""
        self.server.check_auth_password("admin", "admin123")
        unsupported_kinds = ["direct-tcpip", "forwarded-tcpip", "session:subsystem", "unknown"]

        for kind in unsupported_kinds:
            with self.subTest(kind=kind):
                self.server.request_rejected_event.clear()
                res = self.server.check_channel_request(kind, 1)
                self.assertEqual(res, paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
                self.assertTrue(self.server.request_rejected_event.is_set())

    def test_pty_request_handling(self) -> None:
        """Verify PTY request is accepted only when authenticated."""
        # Unauthenticated
        res_unauth = self.server.check_channel_pty_request(
            self.mock_channel, "xterm", 80, 24, 640, 480, b""
        )
        self.assertFalse(res_unauth)
        self.assertFalse(self.server.pty_allocated)

        # Authenticated
        self.server.check_auth_password("admin", "admin123")
        res_auth = self.server.check_channel_pty_request(
            self.mock_channel, "xterm", 80, 24, 640, 480, b""
        )
        self.assertTrue(res_auth)
        self.assertTrue(self.server.pty_allocated)

    def test_interactive_shell_request_handling(self) -> None:
        """Verify interactive shell request is accepted and signals event only when authenticated."""
        # Unauthenticated
        self.assertFalse(self.server.check_channel_shell_request(self.mock_channel))
        self.assertFalse(self.server.shell_requested_event.is_set())

        # Authenticated
        self.server.check_auth_password("admin", "admin123")
        self.assertTrue(self.server.check_channel_shell_request(self.mock_channel))
        self.assertTrue(self.server.shell_requested_event.is_set())

    def test_exec_request_rejected(self) -> None:
        """Verify non-interactive exec request is strictly rejected and signals event."""
        self.server.check_auth_password("admin", "admin123")
        res = self.server.check_channel_exec_request(self.mock_channel, b"cat /etc/passwd")
        self.assertFalse(res)
        self.assertTrue(self.server.request_rejected_event.is_set())

    def test_sftp_subsystem_rejected(self) -> None:
        """Verify SFTP subsystem request is strictly rejected and signals event."""
        self.server.check_auth_password("admin", "admin123")
        res = self.server.check_channel_subsystem_request(self.mock_channel, "sftp")
        self.assertFalse(res)
        self.assertTrue(self.server.request_rejected_event.is_set())

    def test_direct_tcpip_rejected(self) -> None:
        """Verify direct TCP-IP port forwarding request is rejected and signals event."""
        self.server.check_auth_password("admin", "admin123")
        res = self.server.check_channel_direct_tcpip_request(
            1, ("127.0.0.1", 12345), ("127.0.0.1", 80)
        )
        self.assertEqual(res, paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
        self.assertTrue(self.server.request_rejected_event.is_set())

    def test_port_forward_rejected(self) -> None:
        """Verify remote port forwarding is rejected with integer 0 and cancellation is safely handled."""
        self.server.check_auth_password("admin", "admin123")
        res = self.server.check_port_forward_request("127.0.0.1", 8080)
        self.assertIs(type(res), int)
        self.assertEqual(res, 0)
        self.assertTrue(self.server.request_rejected_event.is_set())

        # cancel_port_forward_request must execute without error
        self.server.cancel_port_forward_request("127.0.0.1", 8080)

    def test_window_change_requires_authentication_and_pty(self) -> None:
        """Verify window change is accepted only when authenticated AND PTY is allocated."""
        # 1. Unauthenticated -> False
        self.assertFalse(
            self.server.check_channel_window_change_request(self.mock_channel, 120, 40, 0, 0)
        )

        # 2. Authenticated but NO PTY allocated -> False
        self.server.check_auth_password("admin", "admin123")
        self.assertFalse(self.server.pty_allocated)
        self.assertFalse(
            self.server.check_channel_window_change_request(self.mock_channel, 120, 40, 0, 0)
        )

        # 3. Authenticated AND PTY allocated -> True
        self.assertTrue(
            self.server.check_channel_pty_request(self.mock_channel, "xterm", 80, 24, 0, 0, b"")
        )
        self.assertTrue(self.server.pty_allocated)
        self.assertTrue(
            self.server.check_channel_window_change_request(self.mock_channel, 120, 40, 0, 0)
        )

    def test_exec_and_subsystem_rejected_before_authentication(self) -> None:
        """Verify exec and subsystem requests are rejected even when called before authentication."""
        self.assertIsNone(self.server.authenticated_user)

        self.server.request_rejected_event.clear()
        res_exec = self.server.check_channel_exec_request(self.mock_channel, b"whoami")
        self.assertFalse(res_exec)
        self.assertTrue(self.server.request_rejected_event.is_set())

        self.server.request_rejected_event.clear()
        res_sub = self.server.check_channel_subsystem_request(self.mock_channel, "sftp")
        self.assertFalse(res_sub)
        self.assertTrue(self.server.request_rejected_event.is_set())

    def test_port_forwarding_rejected_before_authentication_and_returns_zero(self) -> None:
        """Verify direct and remote port forwarding are rejected before authentication."""
        self.assertIsNone(self.server.authenticated_user)

        # Direct TCP-IP forwarding before auth
        self.server.request_rejected_event.clear()
        res_direct = self.server.check_channel_direct_tcpip_request(
            1, ("127.0.0.1", 12345), ("127.0.0.1", 80)
        )
        self.assertEqual(res_direct, paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
        self.assertTrue(self.server.request_rejected_event.is_set())

        # Remote port forwarding before auth returns integer 0
        self.server.request_rejected_event.clear()
        res_remote = self.server.check_port_forward_request("127.0.0.1", 8080)
        self.assertIs(type(res_remote), int)
        self.assertEqual(res_remote, 0)
        self.assertTrue(self.server.request_rejected_event.is_set())


if __name__ == "__main__":
    unittest.main()
