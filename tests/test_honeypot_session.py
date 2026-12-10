"""
Unit tests for DECEPTRA HoneypotSession.

Verifies the isolated execution environment, virtual filesystem isolation,
terminal input handling (CR/LF/CRLF, split chunks, multibyte UTF-8, backspace,
Ctrl+C, Ctrl+D), timeouts, error handling, idempotent channel cleanup on send
failures, oversized command line suffix discarding, and confirms zero host OS execution.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from typing import Optional, Union

import paramiko

from app.detection.pipeline import (
    DetectionPipeline,
    InMemoryEventStore,
    reset_default_event_store,
    reset_default_pipeline,
)
from app.honeypot.config import HoneypotConfig
from app.honeypot.session import HoneypotSession
from app.storage.repository import SQLiteEventRepository, reset_default_repository


class FakeChannel:
    """Fake Paramiko Channel for deterministic, socket-free testing."""

    def __init__(self, incoming: Optional[list[Union[bytes, Exception]]] = None) -> None:
        self.incoming: list[Union[bytes, Exception]] = list(incoming or [])
        self.sent: list[bytes] = []
        self.exit_status: Optional[int] = None
        self.closed: bool = False
        self.close_count: int = 0
        self.timeout: Optional[float] = None

    def recv(self, nbytes: int) -> bytes:
        if self.closed:
            raise OSError("Channel is closed")
        if not self.incoming:
            return b""
        item = self.incoming.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def sendall(self, data: bytes) -> None:
        if self.closed:
            raise OSError("Channel is closed")
        self.sent.append(data)

    def send_exit_status(self, status: int) -> None:
        self.exit_status = status

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def close(self) -> None:
        self.closed = True
        self.close_count += 1

    def get_combined_output(self) -> str:
        return b"".join(self.sent).decode("utf-8", errors="replace")


class TestHoneypotSession(unittest.TestCase):
    """Test suite for HoneypotSession terminal behaviour and safety."""

    def setUp(self) -> None:
        reset_default_event_store()
        reset_default_pipeline()
        reset_default_repository()

        self.event_store = InMemoryEventStore()
        self.pipeline = DetectionPipeline(event_store=self.event_store, repository=None)

        self.addCleanup(reset_default_repository)
        self.addCleanup(reset_default_pipeline)
        self.addCleanup(reset_default_event_store)

        pipeline_patcher = patch(
            "app.honeypot.session.get_default_pipeline",
            return_value=self.pipeline,
        )
        pipeline_patcher.start()
        self.addCleanup(pipeline_patcher.stop)

        self.config = HoneypotConfig(
            hostname="deceptra-srv-01",
            motd="Welcome to DECEPTRA Honeypot\r\n",
            session_timeout_seconds=300.0,
        )

    def _create_session(
        self,
        channel: FakeChannel,
        username: str = "root",
        pty_allocated: bool = False,
        max_command_length: int = 4096,
        pipeline: Optional[DetectionPipeline] = None,
    ) -> HoneypotSession:
        """Construct a HoneypotSession bound to the test's isolated in-memory pipeline by default."""
        return HoneypotSession(
            channel,
            self.config,
            username=username,
            pty_allocated=pty_allocated,
            max_command_length=max_command_length,
            pipeline=pipeline if pipeline is not None else self.pipeline,
        )

    # --------------------------------------------------------------------------
    # 1. Initialization & State Isolation
    # --------------------------------------------------------------------------

    def test_session_init_and_independent_vfs(self) -> None:
        """Verify each session receives its own independent VirtualFileSystem."""
        chan1 = FakeChannel()
        chan2 = FakeChannel()
        session1 = self._create_session(chan1, username="root")
        session2 = self._create_session(chan2, username="admin")

        self.assertIsNot(session1.vfs, session2.vfs)
        self.assertIsNot(session1.shell, session2.shell)

        # Modifying session1 VFS must not affect session2
        session1.vfs.write_file("/tmp/session1_file.txt", "isolated")
        self.assertTrue(session1.vfs.exists("/tmp/session1_file.txt"))
        self.assertFalse(session2.vfs.exists("/tmp/session1_file.txt"))

    def test_correct_username_and_hostname_passed_to_shell(self) -> None:
        """Verify shell receives the authenticated username and configured hostname."""
        chan = FakeChannel()
        session = self._create_session(chan, username="support")
        self.assertEqual(session.shell.user, "support")
        self.assertEqual(session.shell.hostname, "deceptra-srv-01")

    # --------------------------------------------------------------------------
    # 2. MOTD & Prompt Rendering
    # --------------------------------------------------------------------------

    def test_motd_and_prompt_rendering(self) -> None:
        """Verify MOTD banner and prompt are rendered to the channel."""
        chan = FakeChannel([b"exit\r"])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("Welcome to DECEPTRA Honeypot", output)
        self.assertIn("root@deceptra-srv-01:~# ", output)

    def test_prompt_rendering_for_non_root_user(self) -> None:
        """Verify prompt shows $ symbol and correct home directory for non-root users."""
        chan = FakeChannel([b"exit\r"])
        session = self._create_session(chan, username="admin", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("admin@deceptra-srv-01:~$ ", output)

    # --------------------------------------------------------------------------
    # 3. Command Execution & Output
    # --------------------------------------------------------------------------

    def test_basic_command_input_and_output(self) -> None:
        """Verify command execution returns stdout and re-prompts."""
        chan = FakeChannel([b"echo 'hello world'\r", b"exit\r"])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("hello world\r\n", output)
        self.assertTrue(chan.closed)
        self.assertEqual(chan.exit_status, 0)

    def test_stderr_handling(self) -> None:
        """Verify errors produce stderr formatted with CRLF."""
        chan = FakeChannel([b"cat /missing_file.txt\r", b"exit\r"])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("cat: /missing_file.txt: No such file or directory\r\n", output)

    def test_multiple_commands_in_one_session(self) -> None:
        """Verify running multiple commands consecutively in the same session."""
        chan = FakeChannel([
            b"mkdir /tmp/testdir\r",
            b"cd /tmp/testdir\r",
            b"pwd\r",
            b"exit\r",
        ])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("/tmp/testdir\r\n", output)
        self.assertIn("root@deceptra-srv-01:/tmp/testdir# ", output)

    # --------------------------------------------------------------------------
    # 4. Line Ending (CR, LF, CRLF) & Split Chunk Handling
    # --------------------------------------------------------------------------

    def test_cr_lf_and_crlf_handling(self) -> None:
        """Verify CR alone, LF alone, and CRLF execute commands exactly once."""
        # Test CR alone
        chan_cr = FakeChannel([b"whoami\r", b"exit\r"])
        session_cr = self._create_session(chan_cr, username="root", pty_allocated=False)
        session_cr.run()
        self.assertEqual(chan_cr.get_combined_output().count("root\r\n"), 1)

        # Test LF alone
        chan_lf = FakeChannel([b"whoami\n", b"exit\n"])
        session_lf = self._create_session(chan_lf, username="root", pty_allocated=False)
        session_lf.run()
        self.assertEqual(chan_lf.get_combined_output().count("root\r\n"), 1)

        # Test CRLF together
        chan_crlf = FakeChannel([b"whoami\r\n", b"exit\r\n"])
        session_crlf = self._create_session(chan_crlf, username="root", pty_allocated=False)
        session_crlf.run()
        self.assertEqual(chan_crlf.get_combined_output().count("root\r\n"), 1)

    def test_line_endings_split_across_receive_chunks(self) -> None:
        """Verify CRLF split across separate network recv() chunks does not execute empty line."""
        chan = FakeChannel([
            b"echo line_one\r",   # Chunk 1 ends in \r
            b"\n",                # Chunk 2 begins with \n
            b"echo line_two\r\n", # Chunk 3
            b"exit\r\n",
        ])
        session = self._create_session(chan, username="root", pty_allocated=False)
        session.run()

        output = chan.get_combined_output()
        self.assertEqual(output.count("line_one\r\n"), 1)
        self.assertEqual(output.count("line_two\r\n"), 1)
        self.assertEqual(output.count("root@deceptra-srv-01:~# "), 3)

    # --------------------------------------------------------------------------
    # 5. Multibyte UTF-8 & Unicode-Aware Backspace
    # --------------------------------------------------------------------------

    def test_utf8_multibyte_split_across_receive_chunks(self) -> None:
        """Verify 3-byte UTF-8 character split across receive chunks decodes properly."""
        # '€' in UTF-8 is b'\xe2\x82\xac'
        chan = FakeChannel([
            b"echo '\xe2\x82",  # First 2 bytes of Euro symbol
            b"\xac'\r",          # Final byte + closing quote + Enter
            b"exit\r",
        ])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("€\r\n", output)

    def test_unicode_aware_backspace_handling(self) -> None:
        """Verify backspace removes a full Unicode character, not a raw byte."""
        # Type "echo '", then '€', then backspace \x7f, then '$', closing quote, Enter
        chan = FakeChannel([
            b"echo '\xe2\x82\xac\x7f$'\r",
            b"exit\r",
        ])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("$\r\n", output)
        self.assertNotIn("€\r\n", output)

    # --------------------------------------------------------------------------
    # 6. Terminal Control: Ctrl+C and Ctrl+D
    # --------------------------------------------------------------------------

    def test_ctrl_c_clears_current_input_line(self) -> None:
        """Verify Ctrl+C (\x03) interrupts the line and re-prompts without executing."""
        chan = FakeChannel([
            b"malicious_command_that_should_not_run",
            b"\x03",            # Ctrl+C
            b"whoami\r",        # Valid command
            b"exit\r",
        ])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("^C\r\n", output)
        self.assertIn("root\r\n", output)
        self.assertNotIn("command not found", output)

    def test_ctrl_d_ends_session_safely(self) -> None:
        """Verify Ctrl+D (\x04) on empty line terminates the session cleanly."""
        chan = FakeChannel([
            b"\x04",            # Ctrl+D
        ])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        self.assertTrue(chan.closed)
        self.assertEqual(chan.exit_status, 0)
        self.assertIn("exit\r\n", chan.get_combined_output())

    def test_ctrl_d_ignored_on_non_empty_buffer(self) -> None:
        """Verify Ctrl+D is ignored when line buffer contains text."""
        chan = FakeChannel([
            b"who",
            b"\x04",            # Ignored
            b"ami\r",           # Completes "whoami"
            b"exit\r",
        ])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        output = chan.get_combined_output()
        self.assertIn("root\r\n", output)

    # --------------------------------------------------------------------------
    # 7. Timeouts, Errors & Buffer Limits
    # --------------------------------------------------------------------------

    def test_inactivity_timeout(self) -> None:
        """Verify session terminates with exit status 1 on inactivity timeout."""
        chan = FakeChannel([socket.timeout("Inactivity timeout")])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        self.assertTrue(chan.closed)
        self.assertEqual(chan.exit_status, 1)
        self.assertIn("Session timed out after inactivity.", chan.get_combined_output())

    def test_channel_closure_and_receive_eof(self) -> None:
        """Verify channel closing or returning empty bytes terminates session cleanly."""
        chan = FakeChannel([])  # Empty list returns b"" (EOF)
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        self.assertTrue(chan.closed)

    # --------------------------------------------------------------------------
    # 8. Correction 1: Reliable Idempotent Channel Cleanup
    # --------------------------------------------------------------------------

    def test_channel_send_failure_results_in_channel_closure(self) -> None:
        """Verify send failure closes channel, sets closed flags, and stops loop."""
        chan = FakeChannel([b"pwd\r"])
        chan.sendall = MagicMock(side_effect=OSError("Pipe broken"))
        session = self._create_session(chan, username="root", pty_allocated=True)

        session.run()

        self.assertTrue(session._closed)
        self.assertTrue(session._channel_closed)
        self.assertTrue(chan.closed)
        self.assertEqual(chan.close_count, 1)

    def test_failed_initial_send_does_not_leave_channel_open(self) -> None:
        """Verify failure during initial MOTD / prompt closes channel immediately."""
        chan = FakeChannel([b"whoami\r"])
        chan.sendall = MagicMock(side_effect=OSError("Network failure on handshake"))
        session = self._create_session(chan, username="root")

        session.run()

        self.assertTrue(session._closed)
        self.assertTrue(session._channel_closed)
        self.assertTrue(chan.closed)
        self.assertEqual(chan.close_count, 1)

    def test_cleanup_occurs_only_once(self) -> None:
        """Verify close() invokes channel.close() at most once."""
        chan = FakeChannel()
        session = self._create_session(chan, username="root")

        session.close()
        session.close()
        session.close()

        self.assertTrue(session._closed)
        self.assertTrue(session._channel_closed)
        self.assertTrue(chan.closed)
        self.assertEqual(chan.close_count, 1)

    def test_repeated_close_calls_safe(self) -> None:
        """Verify repeated close() calls across different lifecycle points are safe."""
        chan = FakeChannel([b"exit\r"])
        session = self._create_session(chan, username="root")
        session.run()

        self.assertTrue(session._closed)
        # Calling close again after run() must be a safe no-op
        session.close()
        session.close()
        self.assertEqual(chan.close_count, 1)

    def test_channel_close_exception_handled_safely(self) -> None:
        """Verify exceptions raised during channel closure are caught and suppressed."""
        chan = FakeChannel()
        chan.close = MagicMock(side_effect=OSError("Socket already destroyed"))
        session = self._create_session(chan, username="root")

        # Must not raise an unhandled exception
        session.close()
        self.assertTrue(session._closed)
        self.assertTrue(session._channel_closed)

    # --------------------------------------------------------------------------
    # 9. Correction 2: Discard Remainder of Oversized Input Lines
    # --------------------------------------------------------------------------

    def test_max_command_length_enforcement(self) -> None:
        """Verify exceeding max_command_length produces a warning and clears buffer."""
        session = self._create_session(
            FakeChannel(), username="root", pty_allocated=True, max_command_length=20
        )
        chan = FakeChannel([
            b"a" * 25,          # Exceeds max length of 20
            b"\r",
            b"pwd\r",
            b"exit\r",
        ])
        session.channel = chan
        session.run()

        output = chan.get_combined_output()
        self.assertIn("bash: line too long\r\n", output)
        self.assertIn("/root\r\n", output)

    def test_max_command_length_discards_suffix_in_same_chunk(self) -> None:
        """Verify trailing command suffix after length overflow in same chunk is never executed."""
        chan = FakeChannel([
            b"a" * 20 + b"_malicious_suffix\r",
            b"exit\r",
        ])
        session = self._create_session(
            chan, username="root", pty_allocated=True, max_command_length=15
        )
        session.run()

        output = chan.get_combined_output()
        self.assertIn("bash: line too long\r\n", output)
        self.assertNotIn("_malicious_suffix", output)
        self.assertNotIn("command not found", output)

    def test_max_command_length_discards_across_multiple_chunks(self) -> None:
        """Verify characters across multiple chunks are discarded until terminator."""
        chan = FakeChannel([
            b"a" * 12,                    # Chunk 1: exceeds limit 10
            b"bbbb_should_be_ignored",    # Chunk 2: trailing characters discarded
            b"cccc\r",                    # Chunk 3: trailing discarded, \r triggers error
            b"echo ok\r",                 # Next line (7 chars <= 10) executed cleanly
            b"exit\r",
        ])
        session = self._create_session(
            chan, username="root", pty_allocated=True, max_command_length=10
        )
        session.run()

        output = chan.get_combined_output()
        self.assertEqual(output.count("bash: line too long\r\n"), 1)
        self.assertNotIn("bbbb", output)
        self.assertNotIn("cccc", output)
        self.assertIn("ok\r\n", output)

    def test_crlf_split_across_chunks_after_oversized_line(self) -> None:
        """Verify CRLF split across chunks after oversized line emits error and prompt once."""
        chan = FakeChannel([
            b"a" * 15 + b"\r",  # Chunk 1: oversized line terminated with \r
            b"\n",              # Chunk 2: \n of CRLF
            b"whoami\r\n",      # Chunk 3: valid command
            b"exit\r\n",
        ])
        session = self._create_session(
            chan, username="root", pty_allocated=False, max_command_length=10
        )
        session.run()

        output = chan.get_combined_output()
        self.assertEqual(output.count("bash: line too long\r\n"), 1)
        self.assertEqual(output.count("root\r\n"), 1)

    def test_valid_command_immediately_following_rejected_line(self) -> None:
        """Verify valid command following rejected line executes with normal shell output."""
        chan = FakeChannel([
            b"x" * 20 + b"\n",  # Rejected line with Unix LF
            b"pwd\n",           # Normal command
            b"exit\n",
        ])
        session = self._create_session(
            chan, username="root", pty_allocated=False, max_command_length=10
        )
        session.run()

        output = chan.get_combined_output()
        self.assertIn("bash: line too long\r\n", output)
        self.assertIn("/root\r\n", output)

    def test_ctrl_c_cancels_oversized_rejected_line(self) -> None:
        """Verify Ctrl+C cancels an oversized rejected line without emitting 'line too long'."""
        chan = FakeChannel([
            b"x" * 20,          # Triggers rejection without terminator
            b"\x03",            # Ctrl+C cancels the input line
            b"whoami\r",        # Next command executes normally
            b"exit\r",
        ])
        session = self._create_session(
            chan, username="root", pty_allocated=True, max_command_length=10
        )
        session.run()

        output = chan.get_combined_output()
        self.assertIn("^C\r\n", output)
        self.assertNotIn("bash: line too long", output)
        self.assertIn("root\r\n", output)

    # --------------------------------------------------------------------------
    # 10. PTY vs Non-PTY Echo Behaviour
    # --------------------------------------------------------------------------

    def test_pty_echoes_characters_and_non_pty_does_not(self) -> None:
        """Verify characters are echoed when PTY is allocated, and not echoed when not."""
        # PTY allocated -> characters echoed
        chan_pty = FakeChannel([b"hi\r", b"exit\r"])
        session_pty = self._create_session(chan_pty, username="root", pty_allocated=True)
        session_pty.run()
        self.assertIn("h", [b.decode("utf-8", errors="ignore") for b in chan_pty.sent])
        self.assertIn("i", [b.decode("utf-8", errors="ignore") for b in chan_pty.sent])

        # Non-PTY -> characters not echoed individually
        chan_nopty = FakeChannel([b"hi\r", b"exit\r"])
        session_nopty = self._create_session(chan_nopty, username="root", pty_allocated=False)
        session_nopty.run()
        raw_sent = chan_nopty.sent
        self.assertNotIn(b"h", raw_sent)
        self.assertNotIn(b"i", raw_sent)

    # --------------------------------------------------------------------------
    # 11. Critical Safety: Zero Host Command Execution
    # --------------------------------------------------------------------------

    @patch("subprocess.run")
    @patch("subprocess.Popen")
    @patch("os.system")
    def test_no_host_execution_or_filesystem_access(
        self, mock_system: MagicMock, mock_popen: MagicMock, mock_run: MagicMock
    ) -> None:
        """Verify that shell commands never execute real OS commands or subprocesses."""
        chan = FakeChannel([
            b"echo test > /tmp/out.txt\r",
            b"cat /tmp/out.txt\r",
            b"pwd\r",
            b"whoami\r",
            b"exit\r",
        ])
        session = self._create_session(chan, username="root", pty_allocated=True)
        session.run()

        # Zero host execution calls
        mock_system.assert_not_called()
        mock_popen.assert_not_called()
        mock_run.assert_not_called()

        # Verify host filesystem has no trace of out.txt
        self.assertFalse(os.path.exists("out.txt"))
        self.assertFalse(os.path.exists("/tmp/out.txt"))

    # --------------------------------------------------------------------------
    # 12. Test Database Isolation & State-Leak Prevention
    # --------------------------------------------------------------------------

    def test_session_uses_isolated_in_memory_store_without_default_db(self) -> None:
        """Verify HoneypotSession tests record events in InMemoryEventStore and never touch data/deceptra_events.db."""
        db_path = pathlib.Path("data/deceptra_events.db")
        before_snapshot = None
        if db_path.exists():
            before_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
            conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro&immutable=1", uri=True)
            try:
                before_count = conn.execute("SELECT COUNT(*) FROM detection_events").fetchone()[0]
            finally:
                conn.close()
            before_snapshot = (db_path.stat().st_size, before_sha, before_count)

        with patch(
            "app.storage.repository.get_default_repository",
            side_effect=AssertionError("Default SQLite repository must not be called in session tests"),
        ):
            # Both explicit pipeline injection and pipeline=None under test isolation stay in memory
            s_explicit = self._create_session(FakeChannel([b"whoami\r", b"exit\r"]), username="root")
            s_default = HoneypotSession(FakeChannel([b"pwd\r", b"exit\r"]), self.config, username="root")

            self.assertIsNone(s_explicit.pipeline.repository)
            self.assertIsNone(s_default.pipeline.repository)
            s_explicit.run()
            s_default.run()

        self.assertEqual(len(self.event_store), 4)

        if before_snapshot is not None:
            after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
            conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro&immutable=1", uri=True)
            try:
                after_count = conn.execute("SELECT COUNT(*) FROM detection_events").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual((db_path.stat().st_size, after_sha, after_count), before_snapshot)

    def test_session_explicit_temporary_sqlite_persistence_isolated_from_default_db(self) -> None:
        """Verify SQLite persistence works with a dedicated temporary DB without touching data/deceptra_events.db."""
        db_path = pathlib.Path("data/deceptra_events.db")
        before_snapshot = None
        if db_path.exists():
            before_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
            conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro&immutable=1", uri=True)
            try:
                before_count = conn.execute("SELECT COUNT(*) FROM detection_events").fetchone()[0]
            finally:
                conn.close()
            before_snapshot = (db_path.stat().st_size, before_sha, before_count)

        temp_dir = tempfile.mkdtemp(prefix="deceptra_sess_sqlite_")
        temp_db = os.path.join(temp_dir, "session_events.db")
        temp_repo = SQLiteEventRepository(db_path=temp_db)
        try:
            temp_store = InMemoryEventStore()
            temp_pipeline = DetectionPipeline(event_store=temp_store, repository=temp_repo)
            chan = FakeChannel([b"whoami\r", b"exit\r"])
            session = self._create_session(chan, username="root", pipeline=temp_pipeline)
            session.run()

            self.assertEqual(len(temp_store), 2)
            temp_repo.close()

            reopened = SQLiteEventRepository(db_path=temp_db)
            try:
                self.assertEqual(len(reopened), 2)
                stored = reopened.get_by_session_id(session.session_id)
                self.assertEqual(len(stored), 2)
            finally:
                reopened.close()
        finally:
            temp_repo.close()
            shutil.rmtree(temp_dir, ignore_errors=True)

        if before_snapshot is not None:
            after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
            conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro&immutable=1", uri=True)
            try:
                after_count = conn.execute("SELECT COUNT(*) FROM detection_events").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual((db_path.stat().st_size, after_sha, after_count), before_snapshot)

    def test_no_shared_state_leaks_across_isolated_sessions(self) -> None:
        """Verify fresh per-test InMemoryEventStore starts empty and leaks no state between sessions."""
        import app.storage.repository as repo_mod

        self.assertEqual(len(self.event_store), 0)
        self.assertIsNone(repo_mod._GLOBAL_REPOSITORY)

        sess_a = self._create_session(FakeChannel([b"echo alpha > /tmp/a.txt\r", b"exit\r"]))
        sess_a.run()
        self.assertEqual(len(self.event_store), 2)

        isolated_store_b = InMemoryEventStore()
        isolated_pipe_b = DetectionPipeline(event_store=isolated_store_b, repository=None)
        self.assertEqual(len(isolated_store_b), 0)

        sess_b = self._create_session(FakeChannel([b"cat /tmp/a.txt\r", b"exit\r"]), pipeline=isolated_pipe_b)
        sess_b.run()
        self.assertEqual(len(isolated_store_b), 2)
        self.assertEqual(len(self.event_store), 2)
        self.assertIsNone(repo_mod._GLOBAL_REPOSITORY)

    # --------------------------------------------------------------------------
    # 13. Live SSH Nmap Detection & PTY Escape Sequence Regression Tests
    # --------------------------------------------------------------------------

    def test_nmap_ssh_session_matches_rule_and_persists_to_temp_sqlite(self) -> None:
        """Verify nmap -sV 127.0.0.1 through HoneypotSession matches RULE-RECON-NMAP and persists cleanly."""
        db_path = pathlib.Path("data/deceptra_events.db")
        before_snapshot = None
        if db_path.exists():
            before_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
            before_snapshot = (db_path.stat().st_size, before_sha)

        temp_dir = tempfile.mkdtemp(prefix="deceptra_nmap_sqlite_")
        temp_db = os.path.join(temp_dir, "nmap_events.db")
        temp_repo = SQLiteEventRepository(db_path=temp_db)
        try:
            temp_store = InMemoryEventStore()
            temp_pipeline = DetectionPipeline(event_store=temp_store, repository=temp_repo)
            raw_chunks = [bytes([b]) for b in b"nmap -sV 127.0.0.1\r\n"] + [b"exit\r\n"]
            chan = FakeChannel(raw_chunks)
            session = self._create_session(
                chan, username="root", pty_allocated=True, pipeline=temp_pipeline
            )
            session.run()

            events = temp_store.get_by_session_id(session.session_id)
            self.assertEqual(len(events), 2)
            nmap_event = events[0]
            self.assertEqual(nmap_event.raw_input_preview, "nmap -sV 127.0.0.1")
            self.assertEqual(
                nmap_event.input_sha256,
                hashlib.sha256(b"nmap -sV 127.0.0.1").hexdigest(),
            )
            self.assertIn("RULE-RECON-NMAP", nmap_event.decision.matched_rule_ids)
            self.assertEqual(nmap_event.risk_assessment.traditional_score_component, 6.0)
            self.assertEqual(
                nmap_event.risk_assessment.score,
                round(
                    max(
                        nmap_event.risk_assessment.traditional_score_component,
                        nmap_event.risk_assessment.prompt_injection_score_component,
                    )
                    + nmap_event.risk_assessment.context_score_component,
                    2,
                ),
            )
            temp_repo.close()

            reopened = SQLiteEventRepository(db_path=temp_db)
            try:
                stored_rows = reopened.get_by_session_id(session.session_id)
                self.assertEqual(len(stored_rows), 2)
                stored_nmap = next(r for r in stored_rows if r.raw_input_preview == "nmap -sV 127.0.0.1")
                self.assertIn("RULE-RECON-NMAP", stored_nmap.matched_rule_ids)
                self.assertEqual(stored_nmap.risk_score, nmap_event.risk_assessment.score)
            finally:
                reopened.close()
        finally:
            temp_repo.close()
            shutil.rmtree(temp_dir, ignore_errors=True)

        if before_snapshot is not None:
            after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
            self.assertEqual((db_path.stat().st_size, after_sha), before_snapshot)

    def test_nmap_ssh_pty_editing_ansi_sequences_and_wrappers(self) -> None:
        """Verify PTY backspace, ANSI arrow/bracketed-paste sequences, and wrappers still detect RULE-RECON-NMAP."""
        positive_cases = [
            ("backspace", [b"nmap -sV 127.0.0.2\x7f1\r\n", b"exit\r\n"], "nmap -sV 127.0.0.1"),
            ("up_arrow_csi", [b"\x1b[Anmap -sV 127.0.0.1\r", b"exit\r"], "nmap -sV 127.0.0.1"),
            ("split_csi", [b"nmap\x1b", b"[D -sV 127.0.0.1\r", b"exit\r"], "nmap -sV 127.0.0.1"),
            ("ss3_arrow", [b"\x1bOAnmap -sV 127.0.0.1\r", b"exit\r"], "nmap -sV 127.0.0.1"),
            ("bracketed_paste", [b"\x1b[200~nmap -sV 127.0.0.1\x1b[201~\r", b"exit\r"], "nmap -sV 127.0.0.1"),
            ("osc_title_then_cmd", [b"\x1b]0;term\x07nmap -sV 127.0.0.1\r", b"exit\r"], "nmap -sV 127.0.0.1"),
            ("stray_esc_before_cmd", [b"\x1bnmap -sV 127.0.0.1\r", b"exit\r"], "nmap -sV 127.0.0.1"),
            ("sudo_wrapper", [b"sudo nmap -sV 127.0.0.1\r", b"exit\r"], "sudo nmap -sV 127.0.0.1"),
            ("full_path", [b"/usr/bin/nmap -sV 127.0.0.1\r", b"exit\r"], "/usr/bin/nmap -sV 127.0.0.1"),
        ]

        for label, chunks, expected_preview in positive_cases:
            with self.subTest(case=label):
                store = InMemoryEventStore()
                pipe = DetectionPipeline(event_store=store, repository=None)
                chan = FakeChannel(chunks)
                sess = self._create_session(chan, username="root", pty_allocated=True, pipeline=pipe)
                sess.run()

                events = store.get_by_session_id(sess.session_id)
                self.assertGreaterEqual(len(events), 2)
                evt = events[0]
                self.assertEqual(evt.raw_input_preview, expected_preview)
                self.assertIn("RULE-RECON-NMAP", evt.decision.matched_rule_ids)
                self.assertGreaterEqual(evt.risk_assessment.traditional_score_component, 6.0)

        # Negative control through HoneypotSession must still remain benign
        neg_store = InMemoryEventStore()
        neg_pipe = DetectionPipeline(event_store=neg_store, repository=None)
        neg_sess = self._create_session(
            FakeChannel([b"echo nmap\r", b"exit\r"]),
            username="root",
            pty_allocated=True,
            pipeline=neg_pipe,
        )
        neg_sess.run()
        neg_evt = neg_store.get_by_session_id(neg_sess.session_id)[0]
        self.assertNotIn("RULE-RECON-NMAP", neg_evt.decision.matched_rule_ids)
        self.assertIn("RULE-BENIGN-COMMAND", neg_evt.decision.matched_rule_ids)


if __name__ == "__main__":
    unittest.main()
