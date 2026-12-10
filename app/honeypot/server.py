"""
SSH Honeypot Server Listener and Lifecycle Manager.

Manages the lifecycle of a safe, simulated SSH server strictly confined to
IPv4 loopback (127.0.0.1). Generates ephemeral host keys exclusively in memory,
enforces atomic session admission, and dispatches authenticated interactive shell
requests to isolated HoneypotSession instances.

CRITICAL SECURITY RULES:
1. Bind exclusively to IPv4 '127.0.0.1'. Any attempt to bind to public or LAN
   interfaces, '0.0.0.0', or other hosts is strictly prohibited and rejected.
2. Ephemeral SSH host keys are generated in volatile memory only. Key material
   is NEVER written to disk, filesystem caches, or persistent storage.
3. Attacker commands are never executed on the host operating system.
4. Real host filesystem is never accessed. Each session receives a fresh,
   independent in-memory VirtualFileSystem and ShellEmulator.
5. All non-interactive exec requests, SFTP/subsystems, and port forwarding are rejected.
6. Passwords, private keys, and authentication secrets are never logged or stored.
"""

from __future__ import annotations

import enum
import logging
import socket
import threading
import time
from typing import Optional, Set

import paramiko

from app.honeypot.auth import HoneypotServerInterface
from app.honeypot.config import HoneypotConfig
from app.honeypot.session import HoneypotSession

logger = logging.getLogger(__name__)


class ServerState(enum.Enum):
    """Lifecycle states for HoneypotServer."""

    STOPPED = "STOPPED"
    STARTING = "STARTING"
    RUNNING = "RUNNING"
    STOPPING = "STOPPING"


def generate_ephemeral_host_key(bits: int = 2048) -> paramiko.RSAKey:
    """
    Generate an in-memory ephemeral RSA private key for the SSH honeypot.

    SECURITY GUARANTEE:
    Key material is held strictly in volatile memory and never persisted
    to the host filesystem, configuration files, or logs.
    """
    return paramiko.RSAKey.generate(bits=bits)


class HoneypotServer:
    """
    Simulated SSH honeypot server listener and lifecycle manager.

    Strictly binds to 127.0.0.1, serializes lifecycle operations, enforces
    atomic concurrency limits, isolates listener generations, and coordinates
    authenticated sessions safely.
    """

    def __init__(
        self,
        config: Optional[HoneypotConfig] = None,
        host_key: Optional[paramiko.PKey] = None,
    ) -> None:
        """
        Initialize the honeypot server.

        Args:
            config: Validated HoneypotConfig instance (defaults to standard config).
            host_key: Optional pre-generated in-memory host key (e.g. for fast testing).
                      If None, an ephemeral RSA-2048 key is generated in memory.

        Raises:
            ValueError: If config.bind_host is not strictly '127.0.0.1'.
        """
        self.config: HoneypotConfig = config if config is not None else HoneypotConfig()

        # Enforce strict loopback restriction at construction
        if self.config.bind_host != "127.0.0.1":
            raise ValueError(
                f"Security violation: bind_host must be strictly '127.0.0.1', got {repr(self.config.bind_host)}"
            )

        # In-memory ephemeral host key (never written to disk)
        self._host_key: paramiko.PKey = (
            host_key if host_key is not None else generate_ephemeral_host_key(2048)
        )

        # Lifecycle synchronization mutex (serializes start/stop operations)
        self._lifecycle_lock: threading.Lock = threading.Lock()

        # Session tracking and state synchronization lock
        self._lock: threading.Lock = threading.Lock()

        # Server state machine
        self._state: ServerState = ServerState.STOPPED
        self._generation_id: int = 0
        self._current_shutdown_event: threading.Event = threading.Event()
        self._current_ready_event: threading.Event = threading.Event()

        # Active resources
        self._bound_port: Optional[int] = None
        self._listener_socket: Optional[socket.socket] = None
        self._listener_thread: Optional[threading.Thread] = None

        # Session tracking
        self._active_sessions: int = 0
        self._active_transports: Set[paramiko.Transport] = set()
        self._active_sockets: Set[socket.socket] = set()
        self._client_threads: list[threading.Thread] = []

    # --------------------------------------------------------------------------
    # Read-Only Properties
    # --------------------------------------------------------------------------

    @property
    def bound_port(self) -> Optional[int]:
        """Return the actual local port the listener is bound to, or None if not running."""
        with self._lock:
            return self._bound_port

    @property
    def port(self) -> Optional[int]:
        """Convenience alias for bound_port."""
        return self.bound_port

    @property
    def is_running(self) -> bool:
        """Return True if the listener is running and accepting connections."""
        with self._lock:
            return self._state == ServerState.RUNNING

    @property
    def state(self) -> ServerState:
        """Return the current lifecycle state."""
        with self._lock:
            return self._state

    @property
    def generation_id(self) -> int:
        """Return the current server generation identifier."""
        with self._lock:
            return self._generation_id

    @property
    def active_sessions(self) -> int:
        """Return the number of currently active admitted client sessions for the running server."""
        with self._lock:
            return self._active_sessions

    @property
    def active_workers(self) -> int:
        """Return the number of client worker threads currently active."""
        with self._lock:
            self._client_threads = [t for t in self._client_threads if t.is_alive()]
            return len(self._client_threads)

    @property
    def host_key(self) -> paramiko.PKey:
        """Return the in-memory ephemeral host key used by this server."""
        return self._host_key

    # --------------------------------------------------------------------------
    # Lifecycle Management
    # --------------------------------------------------------------------------

    def start(self) -> None:
        """
        Start the SSH listener in a background thread for a new generation.

        Serialized by _lifecycle_lock so it cannot overlap with an in-progress stop().
        Creates an IPv4 TCP socket bound strictly to 127.0.0.1.
        Entire startup sequence is guarded; any failure cleanly closes sockets,
        resets state to STOPPED, unblocks readiness waiters, and re-raises the original exception.

        Raises:
            ValueError: If bind_host is not '127.0.0.1'.
            OSError: If socket binding or listening fails.
            RuntimeError: If listener thread startup fails.
        """
        with self._lifecycle_lock:
            with self._lock:
                if self._state == ServerState.RUNNING:
                    return
                if self._state in (ServerState.STARTING, ServerState.STOPPING):
                    return

                if self.config.bind_host != "127.0.0.1":
                    raise ValueError(
                        f"Security violation: bind_host must be strictly '127.0.0.1', got {repr(self.config.bind_host)}"
                    )

                # Prune and check if previous listener thread is still active
                if self._listener_thread is not None and not self._listener_thread.is_alive():
                    self._listener_thread = None

                if self._listener_thread is not None and self._listener_thread.is_alive():
                    raise RuntimeError(
                        "Cannot start server: previous generation listener thread is still active"
                    )

                # Prune and check if previous worker threads are still active
                self._client_threads = [t for t in self._client_threads if t.is_alive()]
                if self._client_threads:
                    raise RuntimeError(
                        f"Cannot start server: {len(self._client_threads)} previous generation worker(s) are still active"
                    )

                self._state = ServerState.STARTING
                self._generation_id += 1
                gen_id = self._generation_id
                shutdown_event = threading.Event()
                ready_event = threading.Event()
                self._current_shutdown_event = shutdown_event
                self._current_ready_event = ready_event
                self._active_sessions = 0
                self._active_transports.clear()
                self._active_sockets.clear()
                self._client_threads.clear()

            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((self.config.bind_host, self.config.bind_port))
                sock.listen(max(5, self.config.max_active_sessions))
                sock.settimeout(0.5)  # Finite timeout for responsive shutdown observation
                bound_port = sock.getsockname()[1]

                listener_thread = threading.Thread(
                    target=self._listen_loop,
                    args=(gen_id, sock, shutdown_event),
                    name=f"HoneypotListenerThread-gen{gen_id}",
                    daemon=True,
                )

                with self._lock:
                    self._listener_socket = sock
                    self._bound_port = bound_port
                    self._listener_thread = listener_thread
                    self._state = ServerState.RUNNING

                listener_thread.start()
                ready_event.set()
            except BaseException as exc:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
                with self._lock:
                    self._listener_socket = None
                    self._bound_port = None
                    self._listener_thread = None
                    self._state = ServerState.STOPPED
                    shutdown_event.set()
                    ready_event.set()
                raise exc

    def wait_until_ready(self, timeout: float = 5.0) -> bool:
        """
        Wait for the server listener to initialize and begin listening.

        Args:
            timeout: Maximum seconds to wait.

        Returns:
            True if server is successfully running, False if timed out or failed.
        """
        with self._lock:
            ready_event = self._current_ready_event
        ready = ready_event.wait(timeout=timeout)
        with self._lock:
            return ready and self._state == ServerState.RUNNING

    def stop(self, timeout: float = 5.0) -> None:
        """
        Stop the server and cleanly shut down all active listeners, transports, and sessions.

        Serialized by _lifecycle_lock so concurrent start/stop cannot overlap.
        Does NOT hold the session-tracking lock (_lock) during network closures or thread joins.
        Bounded: client worker thread joins are bounded to avoid hanging indefinitely.
        Retains accurate tracking of any worker threads that have not yet terminated.

        Args:
            timeout: Maximum duration allowed for clean shutdown.
        """
        with self._lifecycle_lock:
            with self._lock:
                if self._state != ServerState.RUNNING:
                    return
                self._state = ServerState.STOPPING

                shutdown_event = self._current_shutdown_event
                shutdown_event.set()

                listener_sock = self._listener_socket
                self._listener_socket = None
                self._bound_port = None
                listener_thread = self._listener_thread
                self._listener_thread = None

                active_transports = list(self._active_transports)
                active_sockets = list(self._active_sockets)
                client_threads = list(self._client_threads)

            # Close listener socket immediately outside _lock to stop accept()
            if listener_sock is not None:
                try:
                    listener_sock.close()
                except Exception:
                    pass

            # Close all active transports and client sockets outside _lock to unblock network I/O
            for transport in active_transports:
                try:
                    transport.close()
                except Exception:
                    pass

            for sock in active_sockets:
                try:
                    sock.close()
                except Exception:
                    pass

            # Bounded join on listener thread outside _lock
            start_time = time.monotonic()
            deadline = start_time + max(0.1, timeout)

            if listener_thread is not None and listener_thread.is_alive():
                remaining = max(0.0, deadline - time.monotonic())
                listener_thread.join(timeout=min(1.0, remaining))

            # Bounded join on client worker threads outside _lock
            if client_threads:
                rem = max(0.0, deadline - time.monotonic())
                per_thread_timeout = max(0.05, rem / len(client_threads))
                for thread in client_threads:
                    rem = max(0.0, deadline - time.monotonic())
                    if rem <= 0:
                        break
                    if thread.is_alive():
                        thread.join(timeout=min(per_thread_timeout, rem))

            with self._lock:
                # Retain tracking of listener thread if it did not finish within timeout
                if listener_thread is not None and listener_thread.is_alive():
                    self._listener_thread = listener_thread
                else:
                    self._listener_thread = None

                # Retain accurate tracking of any workers that have not yet finished
                self._client_threads = [t for t in self._client_threads if t.is_alive()]
                if not self._client_threads and self._listener_thread is None:
                    self._active_sessions = 0
                    self._active_transports.clear()
                    self._active_sockets.clear()
                self._state = ServerState.STOPPED

    # --------------------------------------------------------------------------
    # Background Listener Loop (Per-Generation Scoped)
    # --------------------------------------------------------------------------

    def _listen_loop(
        self, gen_id: int, sock: socket.socket, shutdown_event: threading.Event
    ) -> None:
        """
        Accept incoming TCP connections on loopback and dispatch to workers.

        Scoped strictly to its own generation: sock and shutdown_event are generation-local,
        preventing cross-generation listener interference or zombie socket access.
        """
        while not shutdown_event.is_set():
            try:
                client_sock, client_addr = sock.accept()
            except socket.timeout:
                continue
            except (OSError, ValueError):
                # Socket closed during stop()
                break

            if shutdown_event.is_set():
                try:
                    client_sock.close()
                except Exception:
                    pass
                break

            # Atomic admission check, slot reservation, worker creation and registration
            with self._lock:
                if (
                    shutdown_event.is_set()
                    or self._state != ServerState.RUNNING
                    or gen_id != self._generation_id
                ):
                    try:
                        client_sock.close()
                    except Exception:
                        pass
                    break

                if self._active_sessions >= self.config.max_active_sessions:
                    # Session limit reached: reject cleanly
                    try:
                        client_sock.close()
                    except Exception:
                        pass
                    continue

                self._active_sessions += 1
                self._active_sockets.add(client_sock)

                worker = threading.Thread(
                    target=self._handle_client,
                    args=(client_sock, client_addr, gen_id, shutdown_event),
                    name=f"HoneypotClientWorker-gen{gen_id}-{client_addr[0]}:{client_addr[1]}",
                    daemon=True,
                )
                self._client_threads.append(worker)

                try:
                    worker.start()
                except Exception:
                    # Thread startup failed: clean up reservation immediately
                    self._active_sessions = max(0, self._active_sessions - 1)
                    self._active_sockets.discard(client_sock)
                    self._client_threads.remove(worker)
                    try:
                        client_sock.close()
                    except Exception:
                        pass

    # --------------------------------------------------------------------------
    # Client Worker & SSH Transport Lifecycle (Per-Generation Scoped)
    # --------------------------------------------------------------------------

    def _handle_client(
        self,
        client_sock: socket.socket,
        client_addr: tuple[str, int],
        gen_id: int,
        shutdown_event: threading.Event,
    ) -> None:
        """
        Handle the complete SSH transport, authentication, and session lifecycle for a client.

        Bound strictly to generation shutdown_event and gen_id. Guarantees slot release
        and resource cleanup under all exit paths.
        """
        slot_released = False
        transport: Optional[paramiko.Transport] = None
        session: Optional[HoneypotSession] = None
        channel: Optional[paramiko.Channel] = None

        def release_slot() -> None:
            nonlocal slot_released
            if not slot_released:
                slot_released = True
                current_t = threading.current_thread()
                with self._lock:
                    if gen_id == self._generation_id:
                        self._active_sessions = max(0, self._active_sessions - 1)
                        self._active_sockets.discard(client_sock)
                        if transport is not None:
                            self._active_transports.discard(transport)
                        self._client_threads = [
                            t for t in self._client_threads
                            if t.is_alive() and t is not current_t
                        ]

        try:
            # 1. Check generation shutdown immediately upon worker start
            with self._lock:
                if shutdown_event.is_set():
                    return

            # 2. Configure finite socket timeout
            client_sock.settimeout(self.config.auth_timeout_seconds)

            # 3. Create Paramiko transport
            transport = paramiko.Transport(client_sock)

            # 4. Explicitly configure supported Paramiko timeouts
            transport.banner_timeout = self.config.auth_timeout_seconds
            transport.handshake_timeout = self.config.auth_timeout_seconds
            transport.auth_timeout = self.config.auth_timeout_seconds
            transport.channel_timeout = self.config.channel_timeout_seconds

            with self._lock:
                if shutdown_event.is_set():
                    return
                self._active_transports.add(transport)

            transport.add_server_key(self._host_key)
            transport.local_version = self.config.server_banner

            server_interface = HoneypotServerInterface(self.config, client_addr)

            # 5. Protocol negotiation (kex) bounded by auth_timeout_seconds
            negotiation_event = threading.Event()
            transport.start_server(event=negotiation_event, server=server_interface)

            if not negotiation_event.wait(timeout=self.config.auth_timeout_seconds):
                return

            if not transport.is_active() or shutdown_event.is_set():
                return

            # 6. Wait for client authentication bounded by auth_timeout_seconds
            auth_start = time.monotonic()
            auth_timeout = self.config.auth_timeout_seconds
            while (
                not shutdown_event.is_set()
                and transport.is_active()
                and not transport.is_authenticated()
            ):
                if time.monotonic() - auth_start >= auth_timeout:
                    # Unauthenticated client exceeded auth_timeout_seconds
                    return
                time.sleep(0.05)

            if not transport.is_authenticated() or shutdown_event.is_set():
                return

            # 7. Wait for authenticated channel open bounded by channel_timeout_seconds
            channel = transport.accept(timeout=self.config.channel_timeout_seconds)
            if channel is None or shutdown_event.is_set():
                return

            # 8. Wait for interactive shell request bounded by channel_timeout_seconds
            shell_ready = False
            start_time = time.monotonic()
            timeout = self.config.channel_timeout_seconds

            while (
                not shutdown_event.is_set()
                and transport.is_active()
                and not getattr(channel, "closed", False)
            ):
                if server_interface.shell_requested_event.is_set():
                    shell_ready = True
                    break
                if server_interface.request_rejected_event.is_set():
                    # Exec, SFTP, or port forwarding was requested and rejected
                    break

                elapsed = time.monotonic() - start_time
                remaining = timeout - elapsed
                if remaining <= 0:
                    break

                if server_interface.shell_requested_event.wait(timeout=min(0.1, remaining)):
                    shell_ready = True
                    break

            if not shell_ready or shutdown_event.is_set():
                return

            # 9. Interactive shell approved -> Run HoneypotSession
            session = HoneypotSession(
                channel=channel,
                config=self.config,
                username=server_interface.authenticated_user or "nobody",
                pty_allocated=server_interface.pty_allocated,
            )
            session.run()

        except Exception:
            pass
        finally:
            if session is not None:
                try:
                    session.close()
                except Exception:
                    pass
            elif channel is not None:
                try:
                    channel.close()
                except Exception:
                    pass

            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

            try:
                client_sock.close()
            except Exception:
                pass

            release_slot()
