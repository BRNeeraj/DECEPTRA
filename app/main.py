"""
DECEPTRA FastAPI Application and Lifecycle Manager.

Integrates the HoneypotServer lifecycle with FastAPI using modern lifespan
management. Exposes health check and read-only status endpoints for operational
monitoring.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Optional

from fastapi import FastAPI, Request

from app import __version__
from app.dashboard import dashboard_router
from app.honeypot.config import HoneypotConfig
from app.honeypot.server import HoneypotServer, ServerState
from app.storage.repository import SQLiteEventRepository

logger = logging.getLogger(__name__)


def create_app(
    honeypot_server: Optional[HoneypotServer] = None,
    config: Optional[HoneypotConfig] = None,
    lifespan_timeout: float = 5.0,
    repository: Optional[SQLiteEventRepository] = None,
) -> FastAPI:
    """
    Application factory for the DECEPTRA FastAPI service.

    Args:
        honeypot_server: Optional pre-configured HoneypotServer instance (e.g. for testing).
        config: Optional HoneypotConfig instance used if honeypot_server is None.
        lifespan_timeout: Maximum seconds to wait for server readiness and clean shutdown.
        repository: Optional pre-configured SQLiteEventRepository (e.g. for testing).

    Returns:
        Configured FastAPI application instance.
    """
    # Check environment variable for port override if neither config nor server provided
    if config is None and honeypot_server is None:
        port_env = os.environ.get("DECEPTRA_SSH_PORT")
        if port_env is not None and port_env.isdigit():
            config = HoneypotConfig(bind_port=int(port_env))

    # Single HoneypotServer instance per application
    server_instance = (
        honeypot_server if honeypot_server is not None else HoneypotServer(config=config)
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        """Manage application and honeypot server lifecycle."""
        server: HoneypotServer = app.state.honeypot_server

        # 1. Startup phase: Start honeypot if not already running and verify readiness
        try:
            if not server.is_running:
                server.start()
            if not server.wait_until_ready(timeout=lifespan_timeout):
                raise RuntimeError(
                    f"Honeypot server failed to reach ready state within {lifespan_timeout}s"
                )
            logger.info(
                "Honeypot server ready on %s:%s",
                server.config.bind_host,
                server.bound_port,
            )
        except Exception as exc:
            try:
                server.stop(timeout=lifespan_timeout)
            except Exception:
                pass
            logger.error("Honeypot server startup failed: %s", exc)
            raise RuntimeError(f"Honeypot server startup failed: {exc}") from exc

        try:
            yield
        finally:
            # 2. Shutdown phase: Stop honeypot cleanly (exceptions propagate)
            if server is not None:
                logger.info("Stopping honeypot server during application shutdown...")
                server.stop(timeout=lifespan_timeout)
                logger.info("Honeypot server stopped.")

    app = FastAPI(
        title="DECEPTRA",
        description="Explainable Multi-Layer Prompt-Injection Defence for an AI-Powered SSH Honeypot",
        version=__version__,
        lifespan=lifespan,
    )

    # Store server instance in app.state for routes, middleware, and tests
    app.state.honeypot_server = server_instance
    app.state.server = server_instance
    app.state.repository = repository

    # Register dashboard routes
    app.include_router(dashboard_router)

    # --------------------------------------------------------------------------
    # Read-Only Endpoints
    # --------------------------------------------------------------------------

    @app.get("/health", summary="Health Check")
    async def health_check() -> dict[str, str]:
        """Return a simple health response indicating that the FastAPI application is responsive."""
        return {"status": "ok"}

    @app.get("/api/status", summary="Service & Honeypot Status")
    async def get_status(request: Request) -> dict[str, object]:
        """
        Return structured status information using the HoneypotServer properties:
        - Application status
        - Honeypot lifecycle state
        - Whether the honeypot is running
        - Bound SSH port, active sessions, and active workers
        """
        server: Optional[HoneypotServer] = getattr(request.app.state, "honeypot_server", None)

        if server is None:
            return {
                "status": "ok",
                "app": "DECEPTRA",
                "version": __version__,
                "honeypot_state": None,
                "honeypot_running": False,
                "ssh_port": None,
                "active_sessions": 0,
                "active_workers": 0,
                "generation_id": 0,
                "honeypot": None,
            }

        state_val = (
            server.state.value if isinstance(server.state, ServerState) else str(server.state)
        )
        bound_port = server.bound_port

        return {
            "status": "ok",
            "app": "DECEPTRA",
            "version": __version__,
            "honeypot_state": state_val,
            "honeypot_running": server.is_running,
            "ssh_port": bound_port,
            "active_sessions": server.active_sessions,
            "active_workers": server.active_workers,
            "generation_id": server.generation_id,
            "honeypot": {
                "state": state_val,
                "is_running": server.is_running,
                "bind_host": server.config.bind_host,
                "port": bound_port,
                "active_sessions": server.active_sessions,
                "active_workers": server.active_workers,
                "generation_id": server.generation_id,
            },
        }

    return app


# Default application instance for ASGI servers (e.g. uvicorn app.main:app)
app = create_app()
