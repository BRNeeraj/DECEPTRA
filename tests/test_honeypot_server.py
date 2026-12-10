"""
Unit and integration tests for DECEPTRA HoneypotServer.

Verifies loopback-only binding (127.0.0.1), ephemeral in-memory host keys,
server lifecycle (start, stop, restarts, startup failure cleanup), authentication
and channel timeouts, request rejections (exec, sftp, port-forwarding),
atomic session concurrency limits and thread failure reservation release,
shutdown and worker registration race prevention, lifecycle serialization,
deterministic concurrent start/stop testing, VFS session isolation,
and zero resource leaks.
"""

from __future__ import annotations

import hashlib
import logging
import pathlib
import socket
import sqlite3
import threading
import time
import unittest
from unittest.mock import patch
from typing import Optional

import paramiko

from app.detection.pipeline import (
    DetectionPipeline,
    InMemoryEventStore,
    reset_default_event_store,
    reset_default_pipeline,
)
from app.honeypot.config import HoneypotConfig
from app.honeypot.server import HoneypotServer, ServerState, generate_ephemeral_host_key
from app.storage.repository import reset_default_repository


class TestHoneypotServer(unittest.TestCase):
    """Test suite for HoneypotServer lifecycle, security boundaries, and SSH behavior."""

    @classmethod
    def setUpClass(cls) -> None:
        """Generate a single in-memory ephemeral host key shared across tests for speed."""
        cls.shared_host_key = generate_ephemeral_host_key(2048)
        # Suppress expected Paramiko transport disconnection traces during test teardown
        logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

    def setUp(self) -> None:
        """Prepare fresh configuration and isolated detection pipeline for each test."""
        reset_default_event_store()
        reset_default_pipeline()
        reset_default_repository()

        self.event_store = InMemoryEventStore()
        self.pipeline = DetectionPipeline(event_store=self.event_store, repository=None)

        # Register singleton reset first so it runs last in LIFO cleanup (after tearDown stops servers)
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
            bind_host="127.0.0.1",
            bind_port=0,  # OS assigned ephemeral port
            auth_timeout_seconds=5.0,
            channel_timeout_seconds=5.0,
            session_timeout_seconds=10.0,
            max_active_sessions=5,
        )
        self.servers_to_stop: list[HoneypotServer] = []
        self.clients_to_close: list[paramiko.SSHClient] = []
        self.sockets_to_close: list[socket.socket] = []
        self.threads_to_join: list[threading.Thread] = []

    def tearDown(self) -> None:
        """Ensure all clients, sockets, servers, and helper threads are safely terminated."""
        for client in self.clients_to_close:
            try:
                client.close()
            except Exception:
                pass
        for sock in self.sockets_to_close:
            try:
                sock.close()
            except Exception:
                pass
        for server in self.servers_to_stop:
            try:
                server.stop(timeout=2.0)
            except Exception:
                pass
        for thread in self.threads_to_join:
            try:
                thread.join(timeout=1.0)
            except Exception:
                pass

    def _create_and_start_server(
        self, config: Optional[HoneypotConfig] = None
    ) -> HoneypotServer:
        """Helper to create and start a test HoneypotServer with cleanup registration."""
        cfg = config if config is not None else self.config
        server = HoneypotServer(config=cfg, host_key=self.shared_host_key)
        server.start()
        self.servers_to_stop.append(server)
        ready = server.wait_until_ready(timeout=5.0)
        self.assertTrue(ready, "Server failed to reach ready state within timeout")
        return server

    def _connect_client(
        self,
        port: int,
        username: str = "root",
        password: str = "toor",
        timeout: float = 5.0,
    ) -> paramiko.SSHClient:
        """Helper to connect a Paramiko SSHClient to the loopback honeypot."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.clients_to_close.append(client)
        client.connect(
            hostname="127.0.0.1",
            port=port,
            username=username,
            password=password,
            timeout=timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        return client

    # --------------------------------------------------------------------------
    # 1. Loopback Binding & Port Resolution
    # --------------------------------------------------------------------------

    def test_server_binds_to_127_0_0_1(self) -> None:
        """Verify the server binds exclusively to IPv4 loopback 127.0.0.1."""
        server = self._create_and_start_server()
        self.assertTrue(server.is_running)
        self.assertIsNotNone(server.bound_port)
        self.assertEqual(server.config.bind_host, "127.0.0.1")

        # Verify a raw TCP socket can connect to 127.0.0.1 on the bound port
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sockets_to_close.append(probe)
        probe.settimeout(2.0)
        probe.connect(("127.0.0.1", server.bound_port))
        self.assertTrue(True)

    def test_actual_listener_socket_address_is_strictly_127_0_0_1(self) -> None:
        """Verify the operating system socket is bound strictly to IPv4 127.0.0.1."""
        server = self._create_and_start_server()
        self.assertIsNotNone(server._listener_socket)
        sock_addr, sock_port = server._listener_socket.getsockname()
        self.assertEqual(sock_addr, "127.0.0.1")
        self.assertEqual(sock_port, server.bound_port)

    def test_port_0_resolves_to_actual_bound_port(self) -> None:
        """Verify configuring port 0 resolves to a positive, non-zero OS assigned port."""
        server = self._create_and_start_server()
        self.assertIsNotNone(server.bound_port)
        self.assertIsInstance(server.bound_port, int)
        self.assertGreater(server.bound_port, 0)
        self.assertLessEqual(server.bound_port, 65535)
        self.assertEqual(server.port, server.bound_port)

    def test_invalid_bind_address_rejection(self) -> None:
        """Verify that any non-loopback bind address is rejected at init and at start."""
        with self.assertRaises(ValueError):
            HoneypotConfig(bind_host="0.0.0.0")

        with self.assertRaises(ValueError):
            HoneypotConfig(bind_host="192.168.1.100")

        dummy_config = HoneypotConfig(bind_host="127.0.0.1")
        dummy_config.bind_host = "0.0.0.0"
        with self.assertRaises(ValueError):
            HoneypotServer(config=dummy_config)

    # --------------------------------------------------------------------------
    # 2. Host Key Generation (In-Memory Only)
    # --------------------------------------------------------------------------

    def test_default_ephemeral_host_key_generation(self) -> None:
        """Verify that omitting host_key generates an in-memory key without disk writes."""
        server = HoneypotServer(config=self.config)
        self.assertIsNotNone(server.host_key)
        self.assertIsInstance(server.host_key, paramiko.RSAKey)
        self.assertEqual(server.host_key.get_name(), "ssh-rsa")

    # --------------------------------------------------------------------------
    # 3. Server Lifecycle & Startup Failure Cleanup
    # --------------------------------------------------------------------------

    def test_server_starts_and_stops_cleanly(self) -> None:
        """Verify start() and stop() transition server state cleanly."""
        server = self._create_and_start_server()
        self.assertTrue(server.is_running)
        self.assertEqual(server.state, ServerState.RUNNING)
        port = server.bound_port

        server.stop(timeout=2.0)
        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        self.assertIsNone(server.bound_port)

        # Confirm port is closed and no longer accepting connections
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        with self.assertRaises((ConnectionRefusedError, OSError, socket.timeout)):
            probe.connect(("127.0.0.1", port))
        probe.close()

    def test_repeated_start_and_stop_behavior(self) -> None:
        """Verify calling start() and stop() repeatedly is safe and idempotent."""
        server = self._create_and_start_server()

        server.start()
        self.assertTrue(server.is_running)

        server.stop(timeout=2.0)
        self.assertFalse(server.is_running)
        server.stop(timeout=2.0)
        self.assertFalse(server.is_running)

        server.start()
        self.assertTrue(server.wait_until_ready(timeout=5.0))
        self.assertTrue(server.is_running)
        self.assertIsNotNone(server.bound_port)

        server.stop(timeout=2.0)
        self.assertFalse(server.is_running)

    def test_startup_failure_cleanup(self) -> None:
        """Verify socket binding failure cleans up without leaving running state."""
        occupier = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        occupier.bind(("127.0.0.1", 0))
        occupied_port = occupier.getsockname()[1]
        self.sockets_to_close.append(occupier)

        conflict_config = HoneypotConfig(
            bind_host="127.0.0.1",
            bind_port=occupied_port,
        )
        server = HoneypotServer(config=conflict_config, host_key=self.shared_host_key)

        with self.assertRaises(OSError):
            server.start()

        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        self.assertIsNone(server.bound_port)
        self.assertIsNone(server._listener_socket)
        self.assertIsNone(server._listener_thread)
        self.assertFalse(server.wait_until_ready(timeout=0.1))

    def test_listener_thread_startup_failure_cleanup(self) -> None:
        """Verify failure in listener-thread creation or start() rolls back all state."""
        server = HoneypotServer(config=self.config, host_key=self.shared_host_key)

        original_start = threading.Thread.start

        def mock_start(t_self: threading.Thread) -> None:
            if t_self.name.startswith("HoneypotListenerThread"):
                raise RuntimeError("Simulated listener thread start failure")
            original_start(t_self)

        with patch.object(threading.Thread, "start", side_effect=mock_start, autospec=True):
            with self.assertRaises(RuntimeError):
                server.start()

        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        self.assertIsNone(server.bound_port)
        self.assertIsNone(server._listener_socket)
        self.assertIsNone(server._listener_thread)
        self.assertFalse(server.wait_until_ready(timeout=0.1))

    # --------------------------------------------------------------------------
    # 4. Lifecycle Concurrency & Generation Isolation (Events & Barriers)
    # --------------------------------------------------------------------------

    def test_start_called_while_stop_is_joining_workers(self) -> None:
        """Verify start() blocks until stop() finishes and cannot overlap or corrupt state."""
        server = self._create_and_start_server()

        worker_can_exit = threading.Event()
        stop_is_joining = threading.Event()

        def slow_worker() -> None:
            worker_can_exit.wait(timeout=5.0)

        dummy_worker = threading.Thread(
            target=slow_worker, name="HoneypotClientWorker-test-hold"
        )
        dummy_worker.start()
        with server._lock:
            server._client_threads.append(dummy_worker)

        orig_join = threading.Thread.join

        def mock_join(t_self: threading.Thread, timeout: Optional[float] = None) -> None:
            if "HoneypotClientWorker-test-hold" in getattr(t_self, "name", ""):
                stop_is_joining.set()
                worker_can_exit.wait(timeout=5.0)
            orig_join(t_self, timeout=timeout)

        # Thread 1: Executes stop()
        stop_thread = threading.Thread(
            target=lambda: server.stop(timeout=5.0),
            name="TestThread-Stop",
        )
        self.threads_to_join.append(stop_thread)

        # Thread 2: Concurrently calls start()
        start_done = threading.Event()
        start_result = {"started": False, "error": None}

        def run_start() -> None:
            try:
                server.start()
                start_result["started"] = True
            except Exception as e:
                start_result["error"] = e
            finally:
                start_done.set()

        start_thread = threading.Thread(target=run_start, name="TestThread-Start")
        self.threads_to_join.append(start_thread)

        with patch.object(threading.Thread, "join", side_effect=mock_join, autospec=True):
            stop_thread.start()

            # Wait until stop() is actively inside its worker join phase holding _lifecycle_lock
            self.assertTrue(stop_is_joining.wait(timeout=5.0))

            # Trigger concurrent start()
            start_thread.start()
            time.sleep(0.1)

            # While stop() is joining, start() MUST NOT have completed or entered RUNNING
            self.assertFalse(start_done.is_set())
            self.assertFalse(start_result["started"])

            # Now allow worker to exit so stop() can finish
            worker_can_exit.set()

            stop_thread.join(timeout=5.0)
            start_thread.join(timeout=5.0)

        # Both must have completed cleanly in sequential generation order
        self.assertTrue(start_done.is_set())
        self.assertTrue(start_result["started"])
        self.assertTrue(server.is_running)
        self.assertEqual(server.generation_id, 2)

    def test_two_concurrent_stop_calls(self) -> None:
        """Verify two concurrent stop() calls synchronize cleanly via _lifecycle_lock."""
        server = self._create_and_start_server()
        cli = self._connect_client(server.bound_port, username="root", password="toor")
        ch = cli.invoke_shell()
        time.sleep(0.1)

        barrier = threading.Barrier(2)

        def do_stop() -> None:
            barrier.wait()
            server.stop(timeout=2.0)

        t1 = threading.Thread(target=do_stop, name="TestStop-1")
        t2 = threading.Thread(target=do_stop, name="TestStop-2")
        self.threads_to_join.extend([t1, t2])

        t1.start()
        t2.start()

        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        self.assertEqual(server.active_sessions, 0)
        try:
            ch.close()
        except Exception:
            pass
        try:
            cli.close()
        except Exception:
            pass

    def test_start_cannot_clear_old_generation_shutdown_signal(self) -> None:
        """Verify restart creates a distinct shutdown event and never clears old generation signal."""
        server = self._create_and_start_server()
        gen1_shutdown = server._current_shutdown_event
        self.assertFalse(gen1_shutdown.is_set())

        # Stop gen 1
        server.stop(timeout=2.0)
        self.assertTrue(gen1_shutdown.is_set())

        # Start gen 2
        server.start()
        self.assertTrue(server.wait_until_ready(timeout=5.0))
        gen2_shutdown = server._current_shutdown_event

        # Gen 1 shutdown signal MUST remain set permanently
        self.assertTrue(gen1_shutdown.is_set())
        # Gen 2 has a fresh, independent event
        self.assertFalse(gen2_shutdown.is_set())
        self.assertIsNot(gen1_shutdown, gen2_shutdown)

    def test_old_listener_cannot_accept_on_new_listener_socket(self) -> None:
        """Verify old generation listener thread is scoped to its socket and does not touch new socket."""
        server = self._create_and_start_server()
        sock1 = server._listener_socket
        thread1 = server._listener_thread

        server.stop(timeout=2.0)
        self.assertFalse(thread1.is_alive())

        server.start()
        self.assertTrue(server.wait_until_ready(timeout=5.0))
        sock2 = server._listener_socket
        thread2 = server._listener_thread

        self.assertIsNot(sock1, sock2)
        self.assertIsNot(thread1, thread2)

    def test_sequential_restart_after_shutdown_completes(self) -> None:
        """Verify sequential start/stop cycles function reliably across multiple generations."""
        server = HoneypotServer(config=self.config, host_key=self.shared_host_key)
        self.servers_to_stop.append(server)

        for cycle in range(1, 4):
            server.start()
            self.assertTrue(server.wait_until_ready(timeout=5.0))
            self.assertEqual(server.generation_id, cycle)
            self.assertTrue(server.is_running)

            port = server.bound_port
            self.assertIsNotNone(port)

            cli = self._connect_client(port, username="root", password="toor")
            ch = cli.invoke_shell()
            ch.send(f"echo cycle_{cycle}\r".encode("utf-8"))
            time.sleep(0.1)
            ch.close()
            cli.close()

            server.stop(timeout=2.0)
            self.assertFalse(server.is_running)
            self.assertEqual(server.state, ServerState.STOPPED)
            self.assertEqual(server.active_sessions, 0)
            self.assertIsNone(server.bound_port)

    def test_worker_alive_beyond_bounded_stop_remains_tracked(self) -> None:
        """Verify a worker that deliberately remains alive beyond stop(timeout=...) remains tracked."""
        server = self._create_and_start_server()

        worker_hold = threading.Event()
        worker_started = threading.Event()

        def slow_worker() -> None:
            worker_started.set()
            worker_hold.wait(timeout=5.0)

        worker = threading.Thread(
            target=slow_worker,
            name="HoneypotClientWorker-test-lingering",
            daemon=True,
        )
        worker.start()
        self.threads_to_join.append(worker)
        self.assertTrue(worker_started.wait(timeout=2.0))

        with server._lock:
            server._client_threads.append(worker)
            server._active_sessions += 1

        # Stop with small timeout so worker is guaranteed to still be alive when stop() returns
        server.stop(timeout=0.1)

        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        # Worker must remain alive and tracked
        self.assertTrue(worker.is_alive())
        self.assertEqual(server.active_workers, 1)
        self.assertEqual(server.active_sessions, 1)
        with server._lock:
            self.assertIn(worker, server._client_threads)

        # Cleanup worker
        worker_hold.set()
        worker.join(timeout=2.0)

    def test_restart_rejected_while_previous_worker_is_alive(self) -> None:
        """Verify restart attempted while a previous worker is alive is rejected with RuntimeError."""
        server = self._create_and_start_server()
        initial_gen = server.generation_id
        initial_shutdown_event = server._current_shutdown_event

        worker_hold = threading.Event()
        worker_started = threading.Event()

        def slow_worker() -> None:
            worker_started.set()
            worker_hold.wait(timeout=5.0)

        worker = threading.Thread(
            target=slow_worker,
            name="HoneypotClientWorker-test-lingering-restart",
            daemon=True,
        )
        worker.start()
        self.threads_to_join.append(worker)
        self.assertTrue(worker_started.wait(timeout=2.0))

        with server._lock:
            server._client_threads.append(worker)
            server._active_sessions += 1

        server.stop(timeout=0.1)
        self.assertTrue(worker.is_alive())

        # Attempt to restart while previous generation worker is still alive
        with self.assertRaises(RuntimeError) as ctx:
            server.start()

        self.assertIn("previous generation worker(s) are still active", str(ctx.exception))

        # Verify old tracking was NOT cleared and no new listener was created
        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        self.assertIsNone(server.bound_port)
        self.assertIsNone(server._listener_socket)
        self.assertEqual(server.generation_id, initial_gen)
        self.assertIs(server._current_shutdown_event, initial_shutdown_event)
        self.assertEqual(server.active_workers, 1)
        self.assertEqual(server.active_sessions, 1)
        with server._lock:
            self.assertIn(worker, server._client_threads)

        # Cleanup worker
        worker_hold.set()
        worker.join(timeout=2.0)

    def test_restart_succeeds_after_lingering_worker_exits(self) -> None:
        """Verify restart succeeds with new generation ID and shutdown event after lingering worker exits."""
        server = self._create_and_start_server()
        initial_gen = server.generation_id
        initial_shutdown_event = server._current_shutdown_event

        worker_hold = threading.Event()
        worker_started = threading.Event()

        def slow_worker() -> None:
            worker_started.set()
            worker_hold.wait(timeout=5.0)

        worker = threading.Thread(
            target=slow_worker,
            name="HoneypotClientWorker-test-exit-restart",
            daemon=True,
        )
        worker.start()
        self.threads_to_join.append(worker)
        self.assertTrue(worker_started.wait(timeout=2.0))

        with server._lock:
            server._client_threads.append(worker)
            server._active_sessions += 1

        server.stop(timeout=0.1)
        self.assertTrue(worker.is_alive())

        # Verify restart is initially rejected
        with self.assertRaises(RuntimeError):
            server.start()

        # Signal worker to exit and wait for it
        worker_hold.set()
        worker.join(timeout=2.0)
        self.assertFalse(worker.is_alive())

        # Now start must succeed cleanly
        server.start()
        self.assertTrue(server.wait_until_ready(timeout=5.0))
        self.assertTrue(server.is_running)
        self.assertEqual(server.state, ServerState.RUNNING)
        self.assertEqual(server.generation_id, initial_gen + 1)
        self.assertIsNot(server._current_shutdown_event, initial_shutdown_event)
        self.assertFalse(server._current_shutdown_event.is_set())
        self.assertIsNotNone(server.bound_port)
        self.assertEqual(server.active_sessions, 0)
        self.assertEqual(server.active_workers, 0)

        server.stop(timeout=2.0)

    def test_late_cleanup_from_old_generation_cannot_alter_new_generation_tracking(self) -> None:
        """Verify late cleanup from an old generation worker cannot alter new generation tracking."""
        # 1. Start generation 1
        server = self._create_and_start_server()
        self.assertEqual(server.generation_id, 1)
        gen1_shutdown = server._current_shutdown_event

        # 2. Stop generation 1 cleanly
        server.stop(timeout=2.0)
        self.assertFalse(server.is_running)

        # 3. Start generation 2
        server.start()
        self.assertTrue(server.wait_until_ready(timeout=5.0))
        self.assertEqual(server.generation_id, 2)

        # Establish generation 2 state: 1 active session, 1 active socket, 1 active transport
        dummy_sock_gen2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sockets_to_close.append(dummy_sock_gen2)
        dummy_transport_gen2 = paramiko.Transport(dummy_sock_gen2)

        with server._lock:
            server._active_sessions = 1
            server._active_sockets.add(dummy_sock_gen2)
            server._active_transports.add(dummy_transport_gen2)

        # Verify baseline gen 2 tracking
        self.assertEqual(server.active_sessions, 1)
        with server._lock:
            self.assertIn(dummy_sock_gen2, server._active_sockets)
            self.assertIn(dummy_transport_gen2, server._active_transports)

        # Now execute actual _handle_client lifecycle cleanup for an old worker with gen_id=1
        old_client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sockets_to_close.append(old_client_sock)

        # _handle_client runs its cleanup in finally: release_slot()
        # Because gen_id (1) != server._generation_id (2), release_slot() must not touch gen 2 state
        server._handle_client(
            client_sock=old_client_sock,
            client_addr=("127.0.0.1", 12345),
            gen_id=1,
            shutdown_event=gen1_shutdown,
        )

        # Verify Generation 2 tracking was COMPLETELY UNTOUCHED
        self.assertEqual(server.active_sessions, 1)
        with server._lock:
            self.assertIn(dummy_sock_gen2, server._active_sockets)
            self.assertIn(dummy_transport_gen2, server._active_transports)
            self.assertEqual(len(server._active_sockets), 1)
            self.assertEqual(len(server._active_transports), 1)

        server.stop(timeout=2.0)

    def test_restart_rejected_while_previous_listener_is_alive(self) -> None:
        """Verify restart attempted while a previous listener thread is alive is rejected."""
        server = self._create_and_start_server()

        listener_hold = threading.Event()
        listener_started = threading.Event()

        def slow_listener() -> None:
            listener_started.set()
            listener_hold.wait(timeout=5.0)

        dummy_listener = threading.Thread(
            target=slow_listener,
            name="HoneypotListenerThread-test-lingering",
            daemon=True,
        )
        dummy_listener.start()
        self.threads_to_join.append(dummy_listener)
        self.assertTrue(listener_started.wait(timeout=2.0))

        with server._lock:
            server._listener_thread = dummy_listener

        server.stop(timeout=0.1)
        self.assertTrue(dummy_listener.is_alive())

        # Attempt to restart while previous listener thread is still alive
        with self.assertRaises(RuntimeError) as ctx:
            server.start()

        self.assertIn("previous generation listener thread is still active", str(ctx.exception))
        self.assertFalse(server.is_running)

        # Release listener
        listener_hold.set()
        dummy_listener.join(timeout=2.0)
        self.assertFalse(dummy_listener.is_alive())

        # Start now succeeds cleanly
        server.start()
        self.assertTrue(server.wait_until_ready(timeout=5.0))
        self.assertTrue(server.is_running)
        server.stop(timeout=2.0)

    # --------------------------------------------------------------------------
    # 5. Authentication and Channel Timeouts
    # --------------------------------------------------------------------------

    def test_auth_timeout_with_unauthenticated_client(self) -> None:
        """Verify unauthenticated client that completes kex but never authenticates times out."""
        timeout_config = HoneypotConfig(
            bind_host="127.0.0.1",
            bind_port=0,
            auth_timeout_seconds=0.6,
            channel_timeout_seconds=2.0,
        )
        server = self._create_and_start_server(config=timeout_config)

        # Connect raw socket and negotiate SSH kex without sending authentication
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sockets_to_close.append(raw_sock)
        raw_sock.connect(("127.0.0.1", server.bound_port))

        t_cli = paramiko.Transport(raw_sock)
        t_cli.start_client()
        self.assertTrue(t_cli.is_active())

        # Verify connection was admitted
        time.sleep(0.1)
        self.assertEqual(server.active_sessions, 1)

        # Wait for auth_timeout_seconds to expire
        start_t = time.monotonic()
        while time.monotonic() - start_t < 2.0:
            if server.active_sessions == 0:
                break
            time.sleep(0.05)

        elapsed = time.monotonic() - start_t
        self.assertEqual(server.active_sessions, 0)
        self.assertLess(elapsed, 1.8)

        t_cli.close()

    def test_shell_request_timeout(self) -> None:
        """Verify authenticated client that opens channel but never requests shell times out."""
        timeout_config = HoneypotConfig(
            bind_host="127.0.0.1",
            bind_port=0,
            auth_timeout_seconds=5.0,
            channel_timeout_seconds=0.6,
        )
        server = self._create_and_start_server(config=timeout_config)

        client = self._connect_client(server.bound_port, username="root", password="toor")
        chan = client.get_transport().open_session()
        self.assertIsNotNone(chan)
        self.assertEqual(server.active_sessions, 1)

        start_t = time.monotonic()
        while time.monotonic() - start_t < 2.0:
            if server.active_sessions == 0:
                break
            time.sleep(0.05)

        self.assertEqual(server.active_sessions, 0)
        chan.close()

    # --------------------------------------------------------------------------
    # 6. Worker Startup Failure & Concurrency Reservation
    # --------------------------------------------------------------------------

    def test_worker_thread_startup_failure_and_reservation_release(self) -> None:
        """Verify worker thread start failure releases slot reservation cleanly."""
        server = self._create_and_start_server()

        original_start = threading.Thread.start

        def mock_worker_start(t_self: threading.Thread) -> None:
            if "HoneypotClientWorker" in getattr(t_self, "name", ""):
                raise RuntimeError("Simulated worker thread spawn failure")
            original_start(t_self)

        with patch.object(threading.Thread, "start", side_effect=mock_worker_start, autospec=True):
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sockets_to_close.append(raw_sock)
            try:
                raw_sock.connect(("127.0.0.1", server.bound_port))
            except Exception:
                pass
            time.sleep(0.2)

        self.assertEqual(server.active_sessions, 0)
        self.assertEqual(len(server._active_sockets), 0)

    def test_shutdown_racing_with_worker_registration(self) -> None:
        """Verify shutdown while client worker is registering/starting releases reservation."""
        server = self._create_and_start_server()

        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sockets_to_close.append(cli)
        cli.connect(("127.0.0.1", server.bound_port))

        server.stop(timeout=2.0)

        self.assertEqual(server.active_sessions, 0)
        self.assertFalse(server.is_running)

    def test_all_workers_eventually_exit_after_shutdown(self) -> None:
        """Verify all active worker threads exit cleanly after stop()."""
        server = self._create_and_start_server()

        cli1 = self._connect_client(server.bound_port, username="root", password="toor")
        ch1 = cli1.invoke_shell()

        cli2 = self._connect_client(server.bound_port, username="admin", password="admin123")
        ch2 = cli2.invoke_shell()
        time.sleep(0.2)

        self.assertEqual(server.active_sessions, 2)
        self.assertEqual(server.active_workers, 2)

        server.stop(timeout=2.0)

        start_t = time.monotonic()
        while time.monotonic() - start_t < 2.0:
            if server.active_workers == 0:
                break
            time.sleep(0.05)

        self.assertEqual(server.active_workers, 0)
        self.assertEqual(server.active_sessions, 0)

    def test_active_session_count_returns_to_zero_after_shutdown(self) -> None:
        """Verify active_sessions counter returns strictly to zero after shutdown."""
        server = self._create_and_start_server()

        cli = self._connect_client(server.bound_port, username="root", password="toor")
        ch = cli.invoke_shell()
        time.sleep(0.2)
        self.assertEqual(server.active_sessions, 1)

        server.stop(timeout=2.0)
        self.assertEqual(server.active_sessions, 0)

    # --------------------------------------------------------------------------
    # 7. Authentication, Command Execution & Prohibited Requests
    # --------------------------------------------------------------------------

    def test_successful_password_authentication(self) -> None:
        """Verify valid decoy credentials authenticate successfully."""
        server = self._create_and_start_server()
        client = self._connect_client(server.bound_port, username="root", password="toor")
        self.assertTrue(client.get_transport().is_authenticated())

    def test_failed_authentication_rejection(self) -> None:
        """Verify invalid passwords or unknown usernames are rejected."""
        server = self._create_and_start_server()

        with self.assertRaises(paramiko.AuthenticationException):
            self._connect_client(server.bound_port, username="root", password="wrongpassword")

        with self.assertRaises(paramiko.AuthenticationException):
            self._connect_client(server.bound_port, username="attacker", password="password")

    def test_interactive_shell_request_and_simulated_command(self) -> None:
        """Verify interactive shell request runs simulated commands in in-memory shell."""
        server = self._create_and_start_server()
        client = self._connect_client(server.bound_port, username="root", password="toor")

        channel = client.invoke_shell()
        channel.settimeout(5.0)

        channel.send(b"echo hello_deceptra_honeypot\r")
        time.sleep(0.3)

        response = b""
        start_t = time.monotonic()
        while time.monotonic() - start_t < 3.0:
            if channel.recv_ready():
                response += channel.recv(4096)
                if b"hello_deceptra_honeypot" in response:
                    break
            time.sleep(0.1)

        decoded = response.decode("utf-8", errors="replace")
        self.assertIn("hello_deceptra_honeypot", decoded)
        self.assertIn("root@deceptra-srv-01:~# ", decoded)

        channel.close()

    def test_exec_request_rejected(self) -> None:
        """Verify non-interactive exec requests are rejected and channel closed."""
        server = self._create_and_start_server()
        client = self._connect_client(server.bound_port, username="root", password="toor")

        with self.assertRaises(paramiko.SSHException):
            stdin, stdout, stderr = client.exec_command("whoami", timeout=3.0)
            stdout.read()

    def test_sftp_subsystem_rejected(self) -> None:
        """Verify SFTP subsystem open requests are strictly rejected."""
        server = self._create_and_start_server()
        client = self._connect_client(server.bound_port, username="root", password="toor")

        with self.assertRaises(paramiko.SSHException):
            client.open_sftp()

    def test_port_forwarding_rejected(self) -> None:
        """Verify direct TCP/IP port forwarding requests are strictly rejected."""
        server = self._create_and_start_server()
        client = self._connect_client(server.bound_port, username="root", password="toor")

        transport = client.get_transport()
        self.assertIsNotNone(transport)

        with self.assertRaises(paramiko.ChannelException):
            transport.open_channel(
                "direct-tcpip",
                dest_addr=("127.0.0.1", 80),
                src_addr=("127.0.0.1", 12345),
                timeout=3.0,
            )

    def test_session_limit_enforcement(self) -> None:
        """Verify server admits at most max_active_sessions and cleanly rejects excess."""
        limit_config = HoneypotConfig(
            bind_host="127.0.0.1",
            bind_port=0,
            max_active_sessions=2,
            auth_timeout_seconds=5.0,
            channel_timeout_seconds=5.0,
        )
        server = self._create_and_start_server(config=limit_config)

        cli1 = self._connect_client(server.bound_port, username="root", password="toor")
        ch1 = cli1.invoke_shell()
        time.sleep(0.2)

        cli2 = self._connect_client(server.bound_port, username="admin", password="admin123")
        ch2 = cli2.invoke_shell()
        time.sleep(0.2)

        self.assertEqual(server.active_sessions, 2)

        excess_rejected = False
        try:
            cli3 = self._connect_client(
                server.bound_port, username="support", password="support2024", timeout=2.0
            )
            ch3 = cli3.invoke_shell()
            time.sleep(0.2)
            if not ch3.active:
                excess_rejected = True
        except (paramiko.SSHException, socket.error, TimeoutError, OSError):
            excess_rejected = True

        self.assertTrue(excess_rejected)
        self.assertEqual(server.active_sessions, 2)

        for ch in (ch1, ch2):
            try:
                ch.close()
            except Exception:
                pass

    def test_multiple_sessions_receive_isolated_vfs(self) -> None:
        """Verify separate SSH sessions receive strictly isolated VirtualFileSystems."""
        server = self._create_and_start_server()

        cli1 = self._connect_client(server.bound_port, username="root", password="toor")
        ch1 = cli1.invoke_shell()
        time.sleep(0.2)

        cli2 = self._connect_client(server.bound_port, username="root", password="toor")
        ch2 = cli2.invoke_shell()
        time.sleep(0.2)

        ch1.send(b"echo 'session1_secret' > /tmp/isolated_session_test.txt\r")
        time.sleep(0.3)

        ch2.send(b"cat /tmp/isolated_session_test.txt\r")
        time.sleep(0.3)

        ch2_out = b""
        start_t = time.monotonic()
        while time.monotonic() - start_t < 2.0:
            if ch2.recv_ready():
                ch2_out += ch2.recv(4096)
                if b"No such file or directory" in ch2_out:
                    break
            time.sleep(0.1)

        decoded = ch2_out.decode("utf-8", errors="replace")
        self.assertIn("No such file or directory", decoded)
        self.assertNotIn("session1_secret", decoded)

        for ch in (ch1, ch2):
            try:
                ch.close()
            except Exception:
                pass

    def test_no_worker_or_transport_leaks_after_shutdown(self) -> None:
        """Verify no socket, transport, or worker threads leak after server stop()."""
        server = self._create_and_start_server()

        cli = self._connect_client(server.bound_port, username="root", password="toor")
        ch = cli.invoke_shell()
        ch.send(b"whoami\r")
        time.sleep(0.2)

        server.stop(timeout=2.0)

        self.assertEqual(len(server._active_transports), 0)
        self.assertEqual(len(server._active_sockets), 0)
        self.assertEqual(server.active_sessions, 0)
        self.assertEqual(server.active_workers, 0)

    def test_server_sessions_use_isolated_in_memory_pipeline_and_do_not_touch_default_db(self) -> None:
        """Verify SSH server sessions use isolated InMemoryEventStore and never write to data/deceptra_events.db."""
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
            side_effect=AssertionError("Default SQLite repository must not be called in server tests"),
        ):
            server = self._create_and_start_server()
            client = self._connect_client(server.bound_port, username="root", password="toor")
            channel = client.invoke_shell()
            channel.settimeout(5.0)
            channel.send(b"echo isolated_server_probe\rwhoami\rexit\r")

            response = b""
            start_t = time.monotonic()
            while time.monotonic() - start_t < 3.0:
                if channel.recv_ready():
                    response += channel.recv(4096)
                    if b"isolated_server_probe" in response and b"root" in response:
                        break
                time.sleep(0.05)

            channel.close()
            server.stop(timeout=2.0)

        self.assertIsNone(self.pipeline.repository)
        self.assertGreaterEqual(len(self.event_store), 2)
        previews = [e.raw_input_preview for e in self.event_store.get_events()]
        self.assertTrue(any("isolated_server_probe" in p for p in previews))

        if before_snapshot is not None:
            after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
            conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro&immutable=1", uri=True)
            try:
                after_count = conn.execute("SELECT COUNT(*) FROM detection_events").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual((db_path.stat().st_size, after_sha, after_count), before_snapshot)

    def test_server_tests_do_not_leak_shared_pipeline_or_event_store_state(self) -> None:
        """Verify each server test begins with a fresh empty InMemoryEventStore and no global repository."""
        import app.storage.repository as repo_mod

        self.assertEqual(len(self.event_store), 0)
        self.assertIsNone(self.pipeline.repository)
        self.assertIsNone(repo_mod._GLOBAL_REPOSITORY)

        server = self._create_and_start_server()
        client = self._connect_client(server.bound_port, username="root", password="toor")
        channel = client.invoke_shell()
        channel.settimeout(5.0)
        channel.send(b"echo isolation_state_check\r")

        response = b""
        start_t = time.monotonic()
        expected_output = b"echo isolation_state_check\r\nisolation_state_check\r\n"
        expected_prompt = b"root@deceptra-srv-01:~# "
        while time.monotonic() - start_t < 5.0:
            if channel.recv_ready():
                response += channel.recv(4096)
                output_tail = response.split(expected_output, 1)[-1]
                if expected_output in response and expected_prompt in output_tail:
                    break
            time.sleep(0.05)

        self.assertIn(expected_output, response)
        self.assertIn(expected_prompt, response.split(expected_output, 1)[-1])

        channel.close()
        server.stop(timeout=2.0)

        self.assertGreaterEqual(len(self.event_store), 1)
        self.assertIsNone(repo_mod._GLOBAL_REPOSITORY)

        # Fresh isolated pipeline/store must start completely empty
        fresh_store = InMemoryEventStore()
        fresh_pipeline = DetectionPipeline(event_store=fresh_store, repository=None)
        self.assertEqual(len(fresh_store), 0)
        self.assertIsNone(fresh_pipeline.repository)


if __name__ == "__main__":
    unittest.main()
