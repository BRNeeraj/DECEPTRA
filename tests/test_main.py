"""
Unit and integration tests for DECEPTRA FastAPI Application and Lifecycle.

Tests API endpoints and lifespan management without opening real SSH network listeners
or establishing live SSH connections. Uses controlled fake HoneypotServer instances to
verify:
- Application factory creation and app.state configuration.
- Startup and clean shutdown lifecycle orchestration.
- Already-running server handling (avoids duplicate start, verifies readiness, stops on shutdown).
- Shutdown failure propagation (exceptions from stop() are not silently swallowed).
- Clean single-call startup failure cleanup (no duplicate stop() invocations).
- GET /health responsiveness.
- GET /api/status structured response payload (status, lifecycle state, port, sessions).
"""

from __future__ import annotations

import unittest
from typing import Optional

from fastapi.testclient import TestClient

from app import __version__
from app.honeypot.config import HoneypotConfig
from app.honeypot.server import ServerState
from app.main import create_app


class FakeHoneypotServer:
    """Controlled fake HoneypotServer for FastAPI integration testing without opening sockets."""

    def __init__(
        self,
        config: Optional[HoneypotConfig] = None,
        is_running: bool = False,
        state: ServerState = ServerState.STOPPED,
        bound_port: Optional[int] = None,
        active_sessions: int = 0,
        active_workers: int = 0,
        generation_id: int = 0,
        start_fails: bool = False,
        ready_fails: bool = False,
        stop_fails: bool = False,
    ) -> None:
        self.config: HoneypotConfig = config if config is not None else HoneypotConfig()
        self._is_running: bool = is_running
        self._state: ServerState = state
        self._bound_port: Optional[int] = bound_port
        self._active_sessions: int = active_sessions
        self._active_workers: int = active_workers
        self._generation_id: int = generation_id

        # Behavior control flags
        self.start_fails: bool = start_fails
        self.ready_fails: bool = ready_fails
        self.stop_fails: bool = stop_fails

        # Invocation tracking spies
        self.start_called_count: int = 0
        self.wait_until_ready_called_count: int = 0
        self.stop_called_count: int = 0

    @property
    def is_running(self) -> bool:
        return self._is_running

    @property
    def state(self) -> ServerState:
        return self._state

    @property
    def bound_port(self) -> Optional[int]:
        return self._bound_port

    @property
    def active_sessions(self) -> int:
        return self._active_sessions

    @property
    def active_workers(self) -> int:
        return self._active_workers

    @property
    def generation_id(self) -> int:
        return self._generation_id

    def start(self) -> None:
        self.start_called_count += 1
        if self.start_fails:
            raise RuntimeError("Simulated fake start failure")
        self._is_running = True
        self._state = ServerState.RUNNING
        self._generation_id += 1
        self._bound_port = 2222 if self._bound_port is None else self._bound_port

    def wait_until_ready(self, timeout: float = 5.0) -> bool:
        self.wait_until_ready_called_count += 1
        if self.ready_fails:
            return False
        return True

    def stop(self, timeout: float = 5.0) -> None:
        self.stop_called_count += 1
        if self.stop_fails:
            raise RuntimeError("Simulated fake stop failure")
        self._is_running = False
        self._state = ServerState.STOPPED
        self._bound_port = None


class TestFastAPIApplication(unittest.TestCase):
    """Test suite for DECEPTRA FastAPI application lifecycle and endpoints."""

    # --------------------------------------------------------------------------
    # 1. Health Endpoint
    # --------------------------------------------------------------------------

    def test_health_endpoint(self) -> None:
        """Verify GET /health returns 200 OK with expected status indicator."""
        server = FakeHoneypotServer()
        app = create_app(honeypot_server=server)

        with TestClient(app) as client:
            response = client.get("/health")
            self.assertEqual(response.status_code, 200)
            data = response.json()
            self.assertEqual(data, {"status": "ok"})

    # --------------------------------------------------------------------------
    # 2. Status Endpoint
    # --------------------------------------------------------------------------

    def test_status_endpoint_structure_and_values(self) -> None:
        """Verify GET /api/status returns complete structured status information."""
        server = FakeHoneypotServer(
            active_sessions=2,
            active_workers=2,
        )
        app = create_app(honeypot_server=server)

        with TestClient(app) as client:
            response = client.get("/api/status")
            self.assertEqual(response.status_code, 200)
            data = response.json()

            # Top-level application metadata
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["app"], "DECEPTRA")
            self.assertEqual(data["version"], __version__)

            # Honeypot lifecycle properties
            self.assertEqual(data["honeypot_state"], ServerState.RUNNING.value)
            self.assertTrue(data["honeypot_running"])
            self.assertEqual(data["ssh_port"], 2222)
            self.assertEqual(data["active_sessions"], 2)
            self.assertEqual(data["active_workers"], 2)
            self.assertEqual(data["generation_id"], 1)

            # Nested honeypot detail block
            honeypot_info = data["honeypot"]
            self.assertIsNotNone(honeypot_info)
            self.assertEqual(honeypot_info["state"], ServerState.RUNNING.value)
            self.assertTrue(honeypot_info["is_running"])
            self.assertEqual(honeypot_info["bind_host"], "127.0.0.1")
            self.assertEqual(honeypot_info["port"], 2222)
            self.assertEqual(honeypot_info["active_sessions"], 2)
            self.assertEqual(honeypot_info["active_workers"], 2)
            self.assertEqual(honeypot_info["generation_id"], 1)

    def test_status_endpoint_when_server_is_stopped(self) -> None:
        """Verify GET /api/status reports non-running state when server is stopped."""
        server = FakeHoneypotServer()
        app = create_app(honeypot_server=server)

        client = TestClient(app, raise_server_exceptions=False)
        # Query without entering lifespan context (server stopped)
        response = client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "ok")
        self.assertFalse(data["honeypot_running"])
        self.assertEqual(data["honeypot_state"], ServerState.STOPPED.value)
        self.assertIsNone(data["ssh_port"])

    # --------------------------------------------------------------------------
    # 3. Lifespan Startup & Shutdown Management
    # --------------------------------------------------------------------------

    def test_lifespan_starts_and_stops_honeypot(self) -> None:
        """Verify honeypot starts during lifespan startup and stops on shutdown."""
        server = FakeHoneypotServer()
        app = create_app(honeypot_server=server)

        # Before lifespan: honeypot is stopped
        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        self.assertEqual(server.start_called_count, 0)
        self.assertEqual(server.stop_called_count, 0)

        with TestClient(app):
            # Inside lifespan: honeypot is running
            self.assertTrue(server.is_running)
            self.assertEqual(server.state, ServerState.RUNNING)
            self.assertEqual(server.start_called_count, 1)
            self.assertEqual(server.wait_until_ready_called_count, 1)
            self.assertEqual(server.stop_called_count, 0)

        # After lifespan exits: honeypot is cleanly stopped
        self.assertFalse(server.is_running)
        self.assertEqual(server.state, ServerState.STOPPED)
        self.assertEqual(server.stop_called_count, 1)

    # --------------------------------------------------------------------------
    # 4. Already-Running Server Handling
    # --------------------------------------------------------------------------

    def test_already_running_server_lifecycle(self) -> None:
        """Verify an already-running server is not started again, is checked for readiness, and stops on shutdown."""
        pre_running_server = FakeHoneypotServer(
            is_running=True,
            state=ServerState.RUNNING,
            bound_port=2222,
            generation_id=1,
        )
        app = create_app(honeypot_server=pre_running_server)

        # Verify no duplicate server created
        self.assertIs(app.state.honeypot_server, pre_running_server)
        self.assertIs(app.state.server, pre_running_server)

        with TestClient(app) as client:
            # Does NOT attempt to start the already-running server again
            self.assertEqual(pre_running_server.start_called_count, 0)
            # Verifies readiness before considering startup successful
            self.assertEqual(pre_running_server.wait_until_ready_called_count, 1)
            # Server remains running during app execution
            self.assertTrue(pre_running_server.is_running)

            status_resp = client.get("/api/status")
            self.assertEqual(status_resp.status_code, 200)
            self.assertTrue(status_resp.json()["honeypot_running"])

        # Shutdown behavior: stops server and does not leave it running unintentionally
        self.assertEqual(pre_running_server.stop_called_count, 1)
        self.assertFalse(pre_running_server.is_running)
        self.assertEqual(pre_running_server.state, ServerState.STOPPED)

    # --------------------------------------------------------------------------
    # 5. Shutdown Failure Handling
    # --------------------------------------------------------------------------

    def test_shutdown_failure_is_not_silently_swallowed(self) -> None:
        """Verify an exception raised by server.stop() during shutdown is not silently swallowed."""
        failing_server = FakeHoneypotServer(stop_fails=True)
        app = create_app(honeypot_server=failing_server)

        with self.assertRaises(RuntimeError) as ctx:
            with TestClient(app):
                pass

        self.assertIn("Simulated fake stop failure", str(ctx.exception))
        self.assertEqual(failing_server.stop_called_count, 1)

    # --------------------------------------------------------------------------
    # 6. Startup Cleanup & Failure Handling (No Duplicate Cleanup Calls)
    # --------------------------------------------------------------------------

    def test_startup_failure_cleans_up_without_duplicate_stop(self) -> None:
        """Verify startup failure triggers exactly one cleanup stop call and raises RuntimeError."""
        failing_server = FakeHoneypotServer(start_fails=True)
        app = create_app(honeypot_server=failing_server)

        with self.assertRaises(RuntimeError) as ctx:
            with TestClient(app):
                pass

        self.assertIn("Honeypot server startup failed", str(ctx.exception))
        # Exactly one stop call performed by exception handler (no duplicate cleanup)
        self.assertEqual(failing_server.stop_called_count, 1)
        self.assertFalse(failing_server.is_running)

    def test_readiness_failure_cleans_up_without_duplicate_stop(self) -> None:
        """Verify readiness timeout triggers exactly one cleanup stop call and raises RuntimeError."""
        unready_server = FakeHoneypotServer(ready_fails=True)
        app = create_app(honeypot_server=unready_server, lifespan_timeout=0.1)

        with self.assertRaises(RuntimeError) as ctx:
            with TestClient(app):
                pass

        self.assertIn("failed to reach ready state", str(ctx.exception))
        # Exactly one stop call performed by exception handler (no duplicate cleanup)
        self.assertEqual(unready_server.stop_called_count, 1)
        self.assertFalse(unready_server.is_running)

    # --------------------------------------------------------------------------
    # 7. Injected Server & App State Storage
    # --------------------------------------------------------------------------

    def test_injected_server_stored_in_app_state(self) -> None:
        """Verify injected HoneypotServer instance is stored in app.state."""
        server = FakeHoneypotServer()
        app = create_app(honeypot_server=server)

        self.assertIs(app.state.honeypot_server, server)
        self.assertIs(app.state.server, server)

    def test_no_duplicate_server_instances_created(self) -> None:
        """Verify factory reuses the single injected server instance throughout the lifecycle."""
        server = FakeHoneypotServer()
        app = create_app(honeypot_server=server)

        with TestClient(app):
            self.assertIs(app.state.honeypot_server, server)

        self.assertIs(app.state.honeypot_server, server)


if __name__ == "__main__":
    unittest.main()
