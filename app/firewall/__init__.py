"""
Response Firewall layer for DECEPTRA.

Provides post-generation output validation and sanitization (`ResponseFirewall`,
`FirewallVerdict`) to prevent prompt leakage, host disclosures, secret exposure,
and terminal escape injection before SSH transmission.
"""

from app.firewall.response_firewall import (
    DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_MAX_OUTPUT_LINES,
    FirewallVerdict,
    ResponseFirewall,
)

__all__ = [
    "DEFAULT_MAX_OUTPUT_CHARS",
    "DEFAULT_MAX_OUTPUT_LINES",
    "FirewallVerdict",
    "ResponseFirewall",
]
