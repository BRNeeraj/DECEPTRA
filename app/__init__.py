"""
DECEPTRA: Explainable Multi-Layer Prompt-Injection Defence for an AI-Powered SSH Honeypot.

Core application package containing honeypot services, emulation layer,
firewall, detection engine, API endpoints, and storage.
"""

__version__ = "0.1.0"

from app.main import create_app, app

__all__ = ["__version__", "create_app", "app"]
