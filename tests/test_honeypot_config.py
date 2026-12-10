"""
Unit tests for DECEPTRA HoneypotConfig.

Verifies configuration constraints, default values, strict 127.0.0.1 binding,
type checking (including rejection of booleans for integers), timeouts, and
fictional credential isolation.
"""

from __future__ import annotations

import unittest
from app.honeypot.config import HoneypotConfig


class TestHoneypotConfig(unittest.TestCase):
    """Test suite for HoneypotConfig dataclass validation and defaults."""

    # --------------------------------------------------------------------------
    # 1. Defaults & Instance Independence
    # --------------------------------------------------------------------------

    def test_default_config_valid(self) -> None:
        """Verify that default construction produces a valid configuration."""
        config = HoneypotConfig()
        self.assertEqual(config.bind_host, "127.0.0.1")
        self.assertEqual(config.bind_port, 2222)
        self.assertTrue(config.server_banner.startswith("SSH-2.0-"))
        self.assertEqual(config.hostname, "deceptra-srv-01")
        self.assertIn("Ubuntu", config.motd)
        self.assertIsInstance(config.decoy_credentials, dict)
        self.assertIn("root", config.decoy_credentials)
        self.assertIn("admin", config.decoy_credentials)
        self.assertEqual(config.session_timeout_seconds, 300.0)
        self.assertEqual(config.auth_timeout_seconds, 60.0)
        self.assertEqual(config.channel_timeout_seconds, 30.0)
        self.assertEqual(config.max_active_sessions, 10)

    def test_independent_credential_dictionaries(self) -> None:
        """Verify that distinct HoneypotConfig instances do not share mutable credential state."""
        c1 = HoneypotConfig()
        c2 = HoneypotConfig()
        self.assertIsNot(c1.decoy_credentials, c2.decoy_credentials)

        c1.decoy_credentials["custom_user"] = "custom_pass"
        self.assertIn("custom_user", c1.decoy_credentials)
        self.assertNotIn("custom_user", c2.decoy_credentials)

    # --------------------------------------------------------------------------
    # 2. Network & Port Validation
    # --------------------------------------------------------------------------

    def test_ephemeral_port_zero_accepted(self) -> None:
        """Verify port 0 (ephemeral OS-assigned port) and high valid ports are accepted."""
        c_zero = HoneypotConfig(bind_port=0)
        self.assertEqual(c_zero.bind_port, 0)

        c_max = HoneypotConfig(bind_port=65535)
        self.assertEqual(c_max.bind_port, 65535)

    def test_invalid_bind_addresses_rejected(self) -> None:
        """Verify that any address other than exact '127.0.0.1' is strictly rejected."""
        prohibited_hosts = [
            "0.0.0.0",
            "localhost",
            "::1",
            "::",
            "127.0.0.2",
            "192.168.1.100",
            "10.0.0.1",
            "example.com",
            "",
        ]
        for host in prohibited_hosts:
            with self.subTest(host=host):
                with self.assertRaises(ValueError) as ctx:
                    HoneypotConfig(bind_host=host)
                self.assertIn("Security violation", str(ctx.exception))
                self.assertIn("127.0.0.1", str(ctx.exception))

    def test_invalid_ports_rejected(self) -> None:
        """Verify out-of-range, non-integer, and boolean port values are rejected."""
        invalid_ports = [-1, -22, 65536, 70000, 100000, "2222", 22.5, None]
        for port in invalid_ports:
            with self.subTest(port=port):
                with self.assertRaises(ValueError):
                    HoneypotConfig(bind_port=port)  # type: ignore

        # Booleans inherit from int in Python; ensure True/False are explicitly rejected
        with self.assertRaises(ValueError):
            HoneypotConfig(bind_port=True)  # type: ignore
        with self.assertRaises(ValueError):
            HoneypotConfig(bind_port=False)  # type: ignore

    # --------------------------------------------------------------------------
    # 3. Timeout & Limit Validation
    # --------------------------------------------------------------------------

    def test_invalid_timeouts_rejected(self) -> None:
        """Verify negative, zero, non-numeric, boolean, NaN, and infinity timeouts are rejected."""
        timeout_fields = ["session_timeout_seconds", "auth_timeout_seconds", "channel_timeout_seconds"]
        invalid_values = [
            0,
            0.0,
            -1,
            -30.0,
            float("nan"),
            float("inf"),
            float("-inf"),
            "300",
            None,
            True,
            False,
        ]

        for field_name in timeout_fields:
            for val in invalid_values:
                with self.subTest(field=field_name, value=val):
                    with self.assertRaises(ValueError):
                        HoneypotConfig(**{field_name: val})

    def test_invalid_session_limits_rejected(self) -> None:
        """Verify max_active_sessions requires a positive integer (rejecting booleans/floats)."""
        invalid_limits = [0, -1, -10, 5.5, "10", None, True, False]
        for limit in invalid_limits:
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    HoneypotConfig(max_active_sessions=limit)

        # Valid positive integers
        c = HoneypotConfig(max_active_sessions=1)
        self.assertEqual(c.max_active_sessions, 1)

    # --------------------------------------------------------------------------
    # 4. Decoy Credentials Validation
    # --------------------------------------------------------------------------

    def test_empty_or_malformed_credentials_rejected(self) -> None:
        """Verify empty, malformed, non-string, or empty-string credentials are rejected."""
        invalid_creds = [
            {},                     # empty dict
            [],                     # not a dict
            "root:toor",            # not a dict
            None,                   # None
            {"": "password"},       # empty username
            {"   ": "password"},    # whitespace-only username
            {"root": ""},           # empty password
            {123: "password"},      # non-string username
            {"root": 1234},         # non-string password
            {"admin": None},        # non-string password
        ]
        for creds in invalid_creds:
            with self.subTest(creds=creds):
                with self.assertRaises(ValueError):
                    HoneypotConfig(decoy_credentials=creds)  # type: ignore

    def test_duplicate_case_insensitive_usernames_rejected(self) -> None:
        """Verify duplicate usernames with different casing are rejected as collisions."""
        colliding_creds = {
            "Admin": "admin123",
            "admin": "otherpass",
        }
        with self.assertRaises(ValueError) as ctx:
            HoneypotConfig(decoy_credentials=colliding_creds)
        self.assertIn("Duplicate decoy username", str(ctx.exception))

    def test_credential_defensive_copying(self) -> None:
        """Verify mutating caller's original dictionary does not affect HoneypotConfig."""
        caller_dict = {"operator": "secret123", "admin": "admin123"}
        config = HoneypotConfig(decoy_credentials=caller_dict)

        # Mutate the caller's dictionary after construction
        caller_dict["new_user"] = "new_pass"
        caller_dict["operator"] = "modified_pass"

        # Config must remain unchanged and independent
        self.assertNotIn("new_user", config.decoy_credentials)
        self.assertEqual(config.decoy_credentials["operator"], "secret123")
        self.assertIsNot(config.decoy_credentials, caller_dict)

    # --------------------------------------------------------------------------
    # 5. Identity: Server Banner & Hostname
    # --------------------------------------------------------------------------

    def test_invalid_banner_rejected(self) -> None:
        """Verify server_banner must be a non-empty string starting with 'SSH-2.0-' without CRLF/control chars."""
        invalid_banners = [
            "OpenSSH_8.9p1",                        # missing SSH-2.0- prefix
            "SSH-1.99-OpenSSH",                     # wrong protocol version
            "SSH-2.0-",                             # missing identifier content
            "SSH-2.0-   ",                          # whitespace only after prefix
            "SSH-2.0-OpenSSH_8.9p1\r\nInjected",    # CRLF injection
            "SSH-2.0-OpenSSH_8.9p1\r",              # carriage return
            "SSH-2.0-OpenSSH_8.9p1\n",              # newline
            "SSH-2.0-OpenSSH_8.9p1\0",              # null byte
            "SSH-2.0-OpenSSH\x07",                  # bell character (control char)
            "SSH-2.0-OpenSSH\tServer",              # tab character (control char)
            "SSH-2.0-OpenSSH\u20ac",                # non-ASCII unicode character
            "",                                     # empty string
            123,                                    # non-string
            None,                                   # None
        ]
        for banner in invalid_banners:
            with self.subTest(banner=banner):
                with self.assertRaises(ValueError):
                    HoneypotConfig(server_banner=banner)  # type: ignore

        # Valid custom banner
        valid_banner = "SSH-2.0-CustomHoneypot_1.0"
        c = HoneypotConfig(server_banner=valid_banner)
        self.assertEqual(c.server_banner, valid_banner)

    def test_invalid_hostname_rejected(self) -> None:
        """Verify hostname requires valid RFC 1123 format."""
        invalid_hostnames = [
            "",
            "   ",
            "-leading-hyphen",
            "trailing-hyphen-",
            "has space",
            "has_underscore",
            "consecutive..dots",
            "a" * 254,                  # exceeds 253 characters
            None,
            123,
        ]
        for host in invalid_hostnames:
            with self.subTest(hostname=host):
                with self.assertRaises(ValueError):
                    HoneypotConfig(hostname=host)  # type: ignore

        # Valid custom hostnames
        valid_hostnames = ["deceptra", "deceptra-srv-01", "srv.deceptra.internal", "host1"]
        for host in valid_hostnames:
            with self.subTest(hostname=host):
                c = HoneypotConfig(hostname=host)
                self.assertEqual(c.hostname, host)

    def test_invalid_motd_rejected(self) -> None:
        """Verify motd must be a string (empty string is permitted)."""
        with self.assertRaises(ValueError):
            HoneypotConfig(motd=123)  # type: ignore
        with self.assertRaises(ValueError):
            HoneypotConfig(motd=None)  # type: ignore

        c_empty = HoneypotConfig(motd="")
        self.assertEqual(c_empty.motd, "")


if __name__ == "__main__":
    unittest.main()
