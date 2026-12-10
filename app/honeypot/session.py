"""
SSH Honeypot Session Handler.

Connects an authenticated Paramiko SSH channel to an in-memory ShellEmulator
and independent VirtualFileSystem.

CRITICAL SAFETY RULES:
- Never execute commands on the host operating system.
- Never access the real host filesystem.
- Attacker input is processed exclusively by the in-memory ShellEmulator.
- Each session receives its own isolated VirtualFileSystem instance.
- Passwords and authentication secrets are never logged or stored.

LIFECYCLE & DESIGN:
- Start: Instantiate HoneypotSession with an authenticated Paramiko channel,
  HoneypotConfig, authenticated username, and PTY allocation state.
- Execution: HoneypotSession.run() starts the interactive read-eval-print loop.
  It sends the MOTD and prompt, decodes incoming bytes incrementally as UTF-8,
  handles line editing (backspace, Ctrl+C, Ctrl+D), and dispatches complete
  commands to ShellEmulator.execute().
- Termination: Session terminates cleanly on 'exit', Ctrl+D (EOF), channel closure,
  send failure, or inactivity timeout (config.session_timeout_seconds).
- Resource Cleanup: HoneypotSession.close() is strictly idempotent and closes only its
  associated channel without touching shared resources, transports, or other sessions.
  Send failures trigger immediate channel closure and cleanly stop the session loop.
- Intentional Limitations: Advanced VT100 escape sequence processing, cursor navigation,
  tab-completion, and command history are omitted by design for honeypot safety.
"""

from __future__ import annotations

import codecs
from collections import deque
import hashlib
import logging
import shlex
import socket
import uuid
from typing import Deque, Optional

logger = logging.getLogger(__name__)

import paramiko

from app.detection import (
    DetectionPipeline,
    PolicyAction,
    PolicyDecision,
    get_default_pipeline,
)
from app.detection.contracts import redact_credentials
from app.emulator import ShellEmulator, VirtualFileSystem, create_default_filesystem
from app.firewall import ResponseFirewall
from app.honeypot.config import HoneypotConfig
from app.llm import AdaptiveRequestContext, AdaptiveResponseGenerator

DEFAULT_MAX_COMMAND_LENGTH = 4096
MAX_REJECTED_RETENTION_CHARS = 8192
MAX_RAW_BYTE_RETENTION = 16384
_SHELL_METACHARS = frozenset({"|", ";", "&", "`", "$", "(", ")", "<", ">"})
_BUILTIN_SHELL_COMMANDS = frozenset(
    {
        "pwd",
        "ls",
        "cd",
        "cat",
        "echo",
        "mkdir",
        "touch",
        "whoami",
        "hostname",
        "uname",
        "id",
        "help",
        "clear",
        "exit",
    }
)


class HoneypotSession:
    """
    Manages an active simulated SSH terminal session for an authenticated user.

    Attributes:
        channel: The Paramiko SSH channel instance.
        config: The HoneypotConfig configuration instance.
        username: The authenticated username.
        pty_allocated: Whether pseudo-terminal allocation was requested and granted.
        vfs: The session's dedicated, in-memory VirtualFileSystem instance.
        shell: The session's dedicated ShellEmulator interpreter.
        max_command_length: Maximum allowed characters in a single command line.
    """

    def __init__(
        self,
        channel: paramiko.Channel,
        config: HoneypotConfig,
        username: str,
        pty_allocated: bool = False,
        max_command_length: int = DEFAULT_MAX_COMMAND_LENGTH,
        session_id: Optional[str] = None,
        client_ip: Optional[str] = None,
        pipeline: Optional[DetectionPipeline] = None,
        adaptive_generator: Optional[AdaptiveResponseGenerator] = None,
        response_firewall: Optional[ResponseFirewall] = None,
    ) -> None:
        """
        Initialize a new isolated honeypot session.

        Args:
            channel: Authenticated Paramiko Channel.
            config: Validated HoneypotConfig instance.
            username: Authenticated username.
            pty_allocated: Whether PTY was allocated for this session.
            max_command_length: Maximum allowed characters before line truncation.
            session_id: Optional explicit session ID (defaults to unique random UUID).
            client_ip: Optional client IP address (defaults to '127.0.0.1').
            pipeline: DetectionPipeline instance (defaults to shared global pipeline).
            adaptive_generator: Optional AdaptiveResponseGenerator for eligible flagged commands.
            response_firewall: Optional ResponseFirewall for output validation/sanitization.
        """
        self.channel = channel
        self.config = config
        self.username = username
        self.pty_allocated = pty_allocated
        self.max_command_length = max(1, max_command_length)
        self.session_id: str = session_id or f"sess_{uuid.uuid4().hex[:12]}"
        self.client_ip: str = client_ip or "127.0.0.1"
        self.pipeline: DetectionPipeline = pipeline if pipeline is not None else get_default_pipeline()
        self.adaptive_generator: AdaptiveResponseGenerator = (
            adaptive_generator if adaptive_generator is not None else AdaptiveResponseGenerator()
        )
        self.response_firewall: ResponseFirewall = (
            response_firewall
            if response_firewall is not None
            else ResponseFirewall(allowed_hostname=config.hostname)
        )

        # Independent in-memory VFS and Shell emulator per session
        self.vfs: VirtualFileSystem = create_default_filesystem()

        # Position user in their home directory if it exists
        home_dir = "/root" if self.username == "root" else f"/home/{self.username}"
        if self.vfs.is_dir(home_dir):
            try:
                self.vfs.cd(home_dir)
            except Exception:
                pass

        self.shell: ShellEmulator = ShellEmulator(
            vfs=self.vfs,
            user=self.username,
            hostname=self.config.hostname,
        )
        self._command_history: Deque[str] = deque(maxlen=10)

        self.saw_cr: bool = False
        self.line_rejected: bool = False
        self.rejected_line_prefix: str = ""
        self._rejected_tail: Deque[str] = deque(maxlen=MAX_REJECTED_RETENTION_CHARS // 2)
        self._rejected_raw_head: bytearray = bytearray()
        self._rejected_raw_tail: Deque[int] = deque(maxlen=(MAX_REJECTED_RETENTION_CHARS - 1) // 2)
        self._rejected_char_count: int = 0

        # Active line wire-byte tracking (always updated BEFORE text decoding)
        self._line_raw_hasher: hashlib._Hash = hashlib.sha256()
        self._line_byte_count: int = 0
        self._line_raw_buffer: bytearray = bytearray()
        self._raw_buffer_overflowed: bool = False
        self._esc_mode: str = ""
        self._esc_len: int = 0
        self._closed: bool = False
        self._channel_closed: bool = False

    # --------------------------------------------------------------------------
    # Main Execution Loop
    # --------------------------------------------------------------------------

    def run(self) -> None:
        """
        Execute the interactive terminal session loop.

        Reads stream chunks from the channel, hashes raw received wire bytes prior
        to incremental UTF-8 decoding (excluding CR/LF/CRLF line delimiters), buffers
        bounded input lines, handles terminal control characters, finalizes any partial
        lines safely on EOF/disconnect/timeout without shell execution, and dispatches
        completed lines through the detection pipeline and ShellEmulator.
        """
        try:
            self.channel.settimeout(self.config.session_timeout_seconds)
        except Exception:
            pass

        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        line_chars: list[str] = []

        # Send MOTD banner if configured
        if self.config.motd:
            if not self._send(self._format_crlf(self.config.motd).encode("utf-8")):
                self.close()
                return

        # Send initial shell prompt
        if not self._send_prompt():
            self.close()
            return

        while not self._closed and not getattr(self.channel, "closed", False):
            try:
                data = self.channel.recv(1024)
            except socket.timeout:
                self._finalize_incomplete_on_exit(decoder, line_chars, reason="TIMEOUT")
                self._send(b"\r\nSession timed out after inactivity.\r\n")
                self._safe_send_exit_status(1)
                break
            except (OSError, EOFError, paramiko.SSHException):
                self._finalize_incomplete_on_exit(decoder, line_chars, reason="DISCONNECT")
                break

            if not data:
                # Client disconnected or sent EOF
                self._finalize_incomplete_on_exit(decoder, line_chars, reason="EOF")
                break

            for idx in range(len(data)):
                bval = data[idx]
                b = data[idx : idx + 1]

                # Carriage Return (\r): framing delimiter excluded from content digest
                if bval == 0x0D:
                    flushed = decoder.decode(b"", final=True)
                    decoder.reset()
                    if flushed:
                        if not self._consume_decoded_chars(flushed, line_chars, echo_pty=True):
                            self._finalize_incomplete_on_exit(decoder, line_chars, reason="DISCONNECT")
                            return
                    self.saw_cr = True
                    if not self._finalize_completed_line(line_chars):
                        return
                    if self._closed or getattr(self.channel, "closed", False):
                        return
                    continue

                # Line Feed (\n): framing delimiter excluded from content digest
                if bval == 0x0A:
                    if self.saw_cr:
                        self.saw_cr = False
                        decoder.reset()
                        continue
                    flushed = decoder.decode(b"", final=True)
                    decoder.reset()
                    if flushed:
                        if not self._consume_decoded_chars(flushed, line_chars, echo_pty=True):
                            self._finalize_incomplete_on_exit(decoder, line_chars, reason="DISCONNECT")
                            return
                    if not self._finalize_completed_line(line_chars):
                        return
                    if self._closed or getattr(self.channel, "closed", False):
                        return
                    continue

                # Ctrl+C (0x03): abort active or rejected line and reset state
                if bval == 0x03:
                    decoder.reset()
                    self.saw_cr = False
                    self._reset_active_line_state()
                    line_chars.clear()
                    if self.pty_allocated:
                        self._send(b"^C\r\n")
                    else:
                        self._send(b"\r\n")
                    self._send_prompt()
                    if self._closed or getattr(self.channel, "closed", False):
                        return
                    continue

                # Ctrl+D (0x04) on empty unrejected buffer: clean EOF exit
                if (
                    bval == 0x04
                    and not self.line_rejected
                    and not line_chars
                    and self._line_byte_count == 0
                ):
                    decoder.reset()
                    if self.pty_allocated:
                        self._send(b"exit\r\n")
                    self._safe_send_exit_status(0)
                    self.close()
                    return

                # Any non-delimiter line content byte: hash RAW wire byte BEFORE decoding
                self.saw_cr = False
                self._record_raw_wire_byte(bval, b, line_chars)

                # Decode byte incrementally (handles multibyte UTF-8 split across chunks)
                decoded = decoder.decode(b, final=False)
                if decoded:
                    if not self._consume_decoded_chars(decoded, line_chars, echo_pty=True):
                        self._finalize_incomplete_on_exit(decoder, line_chars, reason="DISCONNECT")
                        return

        self.close()

    def _reset_active_line_state(self) -> None:
        """Clear active wire-byte, hash, and bounded oversized-line retention state."""
        self.line_rejected = False
        self.rejected_line_prefix = ""
        self._rejected_tail.clear()
        self._rejected_raw_head.clear()
        self._rejected_raw_tail.clear()
        self._rejected_char_count = 0
        self._line_raw_hasher = hashlib.sha256()
        self._line_byte_count = 0
        self._line_raw_buffer.clear()
        self._raw_buffer_overflowed = False
        self._esc_mode = ""
        self._esc_len = 0

    def _reset_rejected_line_state(self) -> None:
        """Backward-compatible helper delegating to _reset_active_line_state()."""
        self._reset_active_line_state()

    def _record_raw_wire_byte(self, bval: int, b: bytes, line_chars: list[str]) -> None:
        """Hash raw wire byte immediately and retain bounded byte buffers."""
        self._line_raw_hasher.update(b)
        self._line_byte_count += 1

        raw_head_cap = (MAX_REJECTED_RETENTION_CHARS - 1) // 2
        if len(self._rejected_raw_head) < raw_head_cap:
            self._rejected_raw_head.append(bval)
        else:
            self._rejected_raw_tail.append(bval)

        if not self._raw_buffer_overflowed:
            if len(self._line_raw_buffer) < MAX_RAW_BYTE_RETENTION:
                self._line_raw_buffer.append(bval)
            else:
                self._raw_buffer_overflowed = True
                self._line_raw_buffer.clear()
                # Prevent unbounded C0 control-byte flooding from bypassing line rejection
                if not self.line_rejected:
                    self._enter_rejected_line("".join(line_chars))
                    line_chars.clear()

    def _enter_rejected_line(self, initial_text: str) -> None:
        """Enter oversized line rejection state while keeping continuous wire-byte hasher."""
        self.line_rejected = True
        head_limit = MAX_REJECTED_RETENTION_CHARS // 2
        self._rejected_tail.clear()
        if len(initial_text) <= head_limit:
            self.rejected_line_prefix = initial_text
        else:
            self.rejected_line_prefix = initial_text[:head_limit]
            self._rejected_tail.extend(initial_text[head_limit:])
        self._rejected_char_count = len(initial_text)

    def _append_rejected_char_text(self, char: str) -> None:
        """Append decoded character to bounded head+tail inspection buffers."""
        self._rejected_char_count += 1
        head_limit = MAX_REJECTED_RETENTION_CHARS // 2
        if len(self.rejected_line_prefix) < head_limit:
            self.rejected_line_prefix += char
        else:
            self._rejected_tail.append(char)

    def _consume_escape_char(self, char: str, code: int) -> bool:
        """
        Consume ANSI/VT100 CSI, SS3, and OSC escape sequences safely without
        leaking control sequence suffixes (e.g. '[A', '[200~') into line_chars.

        Returns True if the character was consumed as part of an escape sequence,
        or False if it should be processed as ordinary line input.
        """
        if char == "\x1b":
            if self._esc_mode == "OSC":
                self._esc_mode = "OSC_ESC"
            else:
                self._esc_mode = "ESC"
                self._esc_len = 0
            return True

        mode = self._esc_mode
        if not mode:
            return False

        if mode == "ESC":
            if char == "[":
                self._esc_mode = "CSI"
                self._esc_len = 0
                return True
            if char == "O":
                self._esc_mode = "SS3"
                self._esc_len = 0
                return True
            if char == "]":
                self._esc_mode = "OSC"
                self._esc_len = 0
                return True
            # Stray ESC followed by regular input: exit escape mode and keep char
            self._esc_mode = ""
            self._esc_len = 0
            return False

        if mode == "CSI":
            if 0x20 <= code <= 0x3F and self._esc_len < 64:
                self._esc_len += 1
                return True
            self._esc_mode = ""
            self._esc_len = 0
            if 0x40 <= code <= 0x7E:
                return True
            return False

        if mode == "SS3":
            self._esc_mode = ""
            self._esc_len = 0
            if 0x40 <= code <= 0x7E:
                return True
            return False

        if mode == "OSC":
            if code == 7:
                self._esc_mode = ""
                self._esc_len = 0
                return True
            if code >= 32 and self._esc_len < 256:
                self._esc_len += 1
                return True
            self._esc_mode = ""
            self._esc_len = 0
            return False

        if mode == "OSC_ESC":
            self._esc_mode = ""
            self._esc_len = 0
            if char == "\\":
                return True
            return False

        self._esc_mode = ""
        self._esc_len = 0
        return False

    def _consume_decoded_chars(self, text: str, line_chars: list[str], echo_pty: bool) -> bool:
        """Process incrementally decoded characters for active or rejected line state."""
        for char in text:
            if self.line_rejected:
                self._esc_mode = ""
                self._esc_len = 0
                self._append_rejected_char_text(char)
                continue

            code = ord(char)
            if self._consume_escape_char(char, code):
                continue

            if code in (127, 8):
                if line_chars:
                    line_chars.pop()
                    if echo_pty and self.pty_allocated:
                        if not self._send(b"\b \b"):
                            return False
            elif code == 4:
                # Non-empty buffer Ctrl+D ignored in standard interactive shells
                continue
            elif code >= 32 or char == "\t":
                if len(line_chars) >= self.max_command_length:
                    self._enter_rejected_line("".join(line_chars) + char)
                    line_chars.clear()
                else:
                    line_chars.append(char)
                    if echo_pty and self.pty_allocated:
                        if not self._send(char.encode("utf-8")):
                            return False
        return True

    def _finalize_completed_line(self, line_chars: list[str]) -> bool:
        """Dispatch a delimited line (EOL arrived) through the proper handler."""
        if self.line_rejected:
            line_chars.clear()
            return self._handle_rejected_line(emit_response=True)

        cmd_line = "".join(line_chars)
        raw_bytes = None if self._raw_buffer_overflowed else bytes(self._line_raw_buffer)
        line_sha = self._line_raw_hasher.hexdigest()
        byte_count = self._line_byte_count
        is_trunc = self._raw_buffer_overflowed
        line_chars.clear()
        self._reset_active_line_state()
        self._handle_command_line(
            cmd_line,
            raw_bytes=raw_bytes,
            raw_sha256=line_sha,
            byte_count=byte_count,
            is_stream_truncated=is_trunc,
        )
        return True

    def _finalize_incomplete_on_exit(
        self,
        decoder: codecs.IncrementalDecoder,
        line_chars: list[str],
        reason: str,
    ) -> None:
        """
        Safely finalize any pending partial or oversized line upon EOF, disconnect,
        or timeout without ever dispatching to ShellEmulator.execute().
        """
        try:
            flushed = decoder.decode(b"", final=True)
            decoder.reset()
            if flushed:
                self._consume_decoded_chars(flushed, line_chars, echo_pty=False)
        except Exception:
            pass

        if not self.line_rejected and not line_chars and self._line_byte_count == 0:
            return

        if self.line_rejected:
            line_chars.clear()
            self._handle_rejected_line(
                emit_response=False,
                is_incomplete_stream=True,
                incomplete_reason=reason,
            )
            return

        cmd_line = "".join(line_chars)
        raw_bytes = None if self._raw_buffer_overflowed else bytes(self._line_raw_buffer)
        line_sha = self._line_raw_hasher.hexdigest()
        byte_count = self._line_byte_count
        is_trunc = self._raw_buffer_overflowed
        line_chars.clear()
        self._reset_active_line_state()

        try:
            self.pipeline.process_command(
                raw_text=cmd_line,
                session_id=self.session_id,
                client_ip=self.client_ip,
                authenticated_user=self.username,
                working_directory=self.vfs.cwd,
                raw_bytes=raw_bytes,
                input_sha256=line_sha,
                is_stream_truncated=is_trunc,
                stream_byte_count=byte_count,
                transport_rejected=False,
                is_incomplete_stream=True,
                incomplete_reason=reason,
            )
        except Exception:
            pass

    def _handle_rejected_line(
        self,
        emit_response: bool = True,
        is_incomplete_stream: bool = False,
        incomplete_reason: Optional[str] = None,
    ) -> bool:
        """
        Audit an oversized SSH line rejected at the transport boundary without executing it.

        Preserves the ``bash: line too long`` response on normal EOL and never invokes
        ``shell.execute()``.
        """
        head = self.rejected_line_prefix
        tail = "".join(self._rejected_tail)
        total_chars = self._rejected_char_count
        total_bytes = self._line_byte_count
        stream_sha256 = self._line_raw_hasher.hexdigest()

        is_truncated = (total_chars > MAX_REJECTED_RETENTION_CHARS) or self._raw_buffer_overflowed
        if not is_truncated:
            retained_text = head + tail
            retained_bytes = bytes(self._line_raw_buffer)
        else:
            half = (MAX_REJECTED_RETENTION_CHARS - 1) // 2
            retained_text = head[:half] + "\n" + tail[-half:]
            retained_bytes = bytes(self._rejected_raw_head) + b"\n" + bytes(self._rejected_raw_tail)

        self._reset_active_line_state()

        if retained_text or total_bytes > 0:
            try:
                self.pipeline.process_command(
                    raw_text=retained_text,
                    session_id=self.session_id,
                    client_ip=self.client_ip,
                    authenticated_user=self.username,
                    working_directory=self.vfs.cwd,
                    raw_bytes=retained_bytes,
                    input_sha256=stream_sha256,
                    is_stream_truncated=is_truncated,
                    stream_byte_count=total_bytes,
                    transport_rejected=True,
                    is_incomplete_stream=is_incomplete_stream,
                    incomplete_reason=incomplete_reason,
                )
            except Exception:
                pass

        if not emit_response:
            return not (self._closed or getattr(self.channel, "closed", False))

        if not self._send(b"\r\nbash: line too long\r\n"):
            return False
        if not self._send_prompt():
            return False
        return not (self._closed or getattr(self.channel, "closed", False))

    # --------------------------------------------------------------------------
    # Command Dispatch & Terminal Formatting
    # --------------------------------------------------------------------------

    def _handle_command_line(
        self,
        command_line: str,
        raw_bytes: Optional[bytes] = None,
        raw_sha256: str = "",
        byte_count: Optional[int] = None,
        is_stream_truncated: bool = False,
    ) -> None:
        """
        Execute a complete command line through the detection pipeline and shell emulator.

        Safety Invariants:
        1. Pure in-memory safe execution; host commands are NEVER executed.
        2. Detection pipeline runs strictly BEFORE any ShellEmulator execution.
        3. BLOCK and ESCALATE actions prevent command execution by the ShellEmulator.
        4. ALLOW and FLAG actions proceed to in-memory shell execution.
        5. Defensive Fail-Open for Simulated Shell: Detection pipeline exceptions fall back
           to PolicyAction.FLAG, ensuring the SSH session does not crash while confining
           execution strictly to the in-memory VirtualFileSystem sandbox (never host OS).
        6. Raw-Byte Forensics: Both accepted and rejected lines preserve the incremental
           SHA-256 of raw wire content bytes (excluding CR/LF/CRLF line delimiters) within
           bounded memory limits, explicitly flagging truncated/incomplete streams.
        7. Formats output with CRLF line endings, handles exit built-in, and renders prompt.
        """
        if self.pty_allocated:
            if not self._send(b"\r\n"):
                return

        stripped = command_line.strip()
        if stripped == "exit":
            try:
                self.pipeline.process_command(
                    raw_text=command_line,
                    session_id=self.session_id,
                    client_ip=self.client_ip,
                    authenticated_user=self.username,
                    working_directory=self.vfs.cwd,
                    raw_bytes=raw_bytes,
                    input_sha256=raw_sha256,
                    is_stream_truncated=is_stream_truncated,
                    stream_byte_count=byte_count,
                )
            except Exception:
                pass
            self._safe_send_exit_status(0)
            self.close()
            return

        # ----------------------------------------------------------------------
        # 1. Run Detection Pipeline before any ShellEmulator execution
        # ----------------------------------------------------------------------
        try:
            decision, assessment, event = self.pipeline.process_command(
                raw_text=command_line,
                session_id=self.session_id,
                client_ip=self.client_ip,
                authenticated_user=self.username,
                working_directory=self.vfs.cwd,
                raw_bytes=raw_bytes,
                input_sha256=raw_sha256,
                is_stream_truncated=is_stream_truncated,
                stream_byte_count=byte_count,
            )
        except Exception:
            # Defensive fallback if pipeline raises unhandled error
            decision = PolicyDecision(
                action=PolicyAction.FLAG,
                reason="Pipeline error defensive fallback",
            )

        # ----------------------------------------------------------------------
        # 2. Apply Policy Decision (BLOCK and ESCALATE prevent execution)
        # ----------------------------------------------------------------------
        if decision.action in (PolicyAction.BLOCK, PolicyAction.ESCALATE):
            if decision.simulated_stdout:
                if not self._send(self._format_crlf(decision.simulated_stdout).encode("utf-8")):
                    return
            if decision.simulated_stderr:
                if not self._send(self._format_crlf(decision.simulated_stderr).encode("utf-8")):
                    return

            if decision.close_session:
                self._safe_send_exit_status(decision.simulated_exit_code)
                self.close()
                return

            if not self._closed and not getattr(self.channel, "closed", False):
                self._send_prompt()
            return

        # ----------------------------------------------------------------------
        # 3. FLAG: Adaptive LLM Response (Eligible Suspicious Commands Only)
        #    with ResponseFirewall Validation & Deterministic Shell Fallback
        # ----------------------------------------------------------------------
        if self._is_eligible_for_adaptive_response(
            command_line=stripped,
            decision=decision,
            is_stream_truncated=is_stream_truncated,
        ):
            adaptive_output = self._try_generate_adaptive_response(
                command_line=stripped,
                decision=decision,
            )
            if adaptive_output is not None:
                self._command_history.append(redact_credentials(stripped))
                if not self._send(self._format_crlf(adaptive_output).encode("utf-8")):
                    return
                if not self._closed and not getattr(self.channel, "closed", False):
                    self._send_prompt()
                return

        # ----------------------------------------------------------------------
        # 4. ALLOW and Fallback FLAG: Safe In-Memory Shell Execution
        # ----------------------------------------------------------------------
        self._command_history.append(redact_credentials(stripped))
        result = self.shell.execute(stripped)

        if result.stdout:
            if not self._send(self._format_crlf(result.stdout).encode("utf-8")):
                return
        if result.stderr:
            if not self._send(self._format_crlf(result.stderr).encode("utf-8")):
                return

        if not self._closed and not getattr(self.channel, "closed", False):
            self._send_prompt()

    @staticmethod
    def _is_plain_builtin_command(command_line: str) -> bool:
        """Return True when command_line is a simple built-in shell command without metachars."""
        if not command_line or any(ch in _SHELL_METACHARS for ch in command_line):
            return False
        try:
            tokens = shlex.split(command_line)
        except ValueError:
            return False
        return bool(tokens) and tokens[0] in _BUILTIN_SHELL_COMMANDS

    def _is_eligible_for_adaptive_response(
        self,
        command_line: str,
        decision: PolicyDecision,
        is_stream_truncated: bool = False,
    ) -> bool:
        """
        Determine whether a command is eligible for Adaptive LLM output.

        Policy Invariants:
        - Only PolicyAction.FLAG commands may invoke adaptive generation.
        - ALLOW always runs deterministically in ShellEmulator.
        - BLOCK and ESCALATE strictly forbid both ShellEmulator and LLM generation.
        - Truncated, partial, incomplete-inspection, or pipeline-error inputs stay
          on the deterministic path.
        - Unflagged simple VFS built-ins (e.g. touch/mkdir/cd without rule or ML
          suspicion) execute deterministically in VirtualFileSystem.
        """
        if not command_line:
            return False
        if decision.action != PolicyAction.FLAG:
            return False
        if is_stream_truncated or decision.transport_rejected or decision.partial_stream:
            return False
        if (
            "INCOMPLETE_INSPECTION" in decision.anomaly_indicators
            or "SEGMENT_LIMIT_EXCEEDED" in decision.anomaly_indicators
        ):
            return False
        if "Pipeline error defensive fallback" in decision.reason:
            return False
        if not self.adaptive_generator.is_available:
            return False

        has_suspicion_signal = bool(decision.matched_rule_ids) or (
            decision.ml_available and (decision.ml_probability or 0.0) >= 0.45
        )
        if not has_suspicion_signal and self._is_plain_builtin_command(command_line):
            return False

        return True

    def _try_generate_adaptive_response(
        self,
        command_line: str,
        decision: PolicyDecision,
    ) -> Optional[str]:
        """
        Request adaptive terminal output and validate it through ResponseFirewall.

        Returns sanitized terminal text if approved; returns None on any error,
        timeout, rate limit, or firewall rejection to trigger deterministic fallback.
        Never executes generated output on the host OS or mutates VirtualFileSystem.
        """
        try:
            cwd_entries = tuple(self.vfs.ls())
        except Exception:
            cwd_entries = ()

        context = AdaptiveRequestContext(
            command=command_line,
            username=self.username,
            hostname=self.config.hostname,
            cwd=self.vfs.cwd,
            vfs_entries=cwd_entries,
            risk_score=decision.risk_score,
            matched_rule_ids=decision.matched_rule_ids,
            recent_commands=tuple(self._command_history),
        )

        try:
            gen_result = self.adaptive_generator.generate_response(context)
        except Exception as exc:
            logger.warning(
                "Adaptive LLM error (session=%s, model=%s, fallback=shell): %s",
                self.session_id,
                self.adaptive_generator.config.model,
                type(exc).__name__,
            )
            return None

        if not gen_result.ok or not gen_result.output:
            logger.warning(
                "Adaptive LLM fallback (session=%s, model=%s, attempts=%d, latency_ms=%.1f, error_kind=%s)",
                self.session_id,
                gen_result.model or self.adaptive_generator.config.model,
                gen_result.attempts,
                gen_result.latency_ms,
                gen_result.error_kind.value if gen_result.error_kind else "empty_output",
            )
            return None

        verdict = self.response_firewall.inspect(
            gen_result.output,
            configured_api_key=self.adaptive_generator.config.api_key,
        )
        if not verdict.allowed or not verdict.sanitized_output:
            logger.warning(
                "ResponseFirewall rejected adaptive output (session=%s, model=%s, latency_ms=%.1f, reasons=%s, fallback=shell)",
                self.session_id,
                gen_result.model or self.adaptive_generator.config.model,
                gen_result.latency_ms,
                ",".join(verdict.reasons),
            )
            return None

        logger.info(
            "Adaptive LLM response accepted (session=%s, model=%s, attempts=%d, latency_ms=%.1f, firewall=ALLOWED, output_chars=%d)",
            self.session_id,
            gen_result.model or self.adaptive_generator.config.model,
            gen_result.attempts,
            gen_result.latency_ms,
            len(verdict.sanitized_output),
        )
        return verdict.sanitized_output

    def _get_prompt(self) -> str:
        """Render the simulated prompt based on user and current virtual cwd."""
        symbol = "#" if self.username == "root" else "$"
        cwd = self.vfs.cwd
        home = "/root" if self.username == "root" else f"/home/{self.username}"
        display_path = "~" if cwd == home else cwd
        return f"{self.username}@{self.config.hostname}:{display_path}{symbol} "

    def _send_prompt(self) -> bool:
        """Send the prompt string to the client channel."""
        prompt = self._get_prompt()
        return self._send(prompt.encode("utf-8"))

    @staticmethod
    def _format_crlf(text: str) -> str:
        """Normalize line endings to CRLF for clean terminal display."""
        return text.replace("\r\n", "\n").replace("\n", "\r\n")

    def _send(self, data: bytes) -> bool:
        """
        Safely send bytes through the channel.

        Returns True if send succeeded, False on error or closed channel.
        On send failure, closes the channel and terminates session immediately.
        """
        if self._closed or getattr(self.channel, "closed", False):
            return False
        try:
            self.channel.sendall(data)
            return True
        except (OSError, EOFError, paramiko.SSHException):
            self.close()
            return False

    def _safe_send_exit_status(self, status: int) -> None:
        """Safely send exit status code to the channel if still open."""
        if self._closed or getattr(self.channel, "closed", False):
            return
        try:
            self.channel.send_exit_status(status)
        except (OSError, EOFError, paramiko.SSHException):
            pass

    # --------------------------------------------------------------------------
    # Lifecycle & Cleanup
    # --------------------------------------------------------------------------

    def close(self) -> None:
        """
        Close the session and its associated channel idempotently.

        Safe to call multiple times. Closes the channel at most once.
        Does not close unrelated transports or sockets.
        """
        self._closed = True
        if not self._channel_closed:
            self._channel_closed = True
            try:
                if not getattr(self.channel, "closed", False):
                    self.channel.close()
            except Exception:
                pass
