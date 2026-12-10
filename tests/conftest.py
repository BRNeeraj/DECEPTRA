"""Pytest configuration and shared markers for DECEPTRA."""

from __future__ import annotations


def pytest_configure(config) -> None:
    """Register optional markers so filtered test runs emit no marker warnings."""
    config.addinivalue_line(
        "markers",
        "cowrie_corpus: optional full-corpus verification tests requiring local Cowrie datasets under dataset/ (ignored in Git).",
    )
