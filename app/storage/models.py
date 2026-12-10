"""
Storage models for DECEPTRA detection events.

Defines the StoredEvent dataclass representing immutable persisted audit events,
with safe credential redaction guarantees and bidirectional mapping to DetectionEvent.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from app.detection.contracts import (
    DetectionEvent,
    PolicyAction,
    PolicyDecision,
    RiskAssessment,
    redact_credentials,
)


@dataclass(frozen=True)
class StoredEvent:
    """
    Immutable representation of a detection event persisted in SQLite storage.

    Guarantees:
    - Never contains unredacted credentials or raw byte streams.
    - Preserves forensic input_sha256 and redacted command preview.
    - Preserves explainable risk scores, policy actions, rules, and anomalies.
    """

    event_id: str
    timestamp: float
    session_id: str
    client_ip: str
    authenticated_user: str
    raw_input_preview: str
    input_sha256: str
    risk_score: float
    policy_action: PolicyAction
    matched_rule_ids: Tuple[str, ...]
    ml_available: bool
    ml_probability: Optional[float]
    anomaly_indicators: Tuple[str, ...]
    safe_explanation: str
    total_latency_ms: float = 0.0
    id: Optional[int] = None
    created_at: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.event_id or not isinstance(self.event_id, str):
            raise ValueError("event_id must be a non-empty string")
        if not (0.0 <= self.risk_score <= 100.0):
            raise ValueError(f"risk_score must be between 0.0 and 100.0, got {self.risk_score}")
        if len(self.input_sha256) != 64:
            raise ValueError(f"input_sha256 must be a 64-character hash, got {repr(self.input_sha256)}")
        if not isinstance(self.policy_action, PolicyAction):
            if isinstance(self.policy_action, str):
                object.__setattr__(self, "policy_action", PolicyAction(self.policy_action))
            else:
                raise TypeError(f"policy_action must be PolicyAction, got {type(self.policy_action).__name__}")
        if not isinstance(self.matched_rule_ids, tuple):
            object.__setattr__(self, "matched_rule_ids", tuple(str(r) for r in self.matched_rule_ids))
        if not isinstance(self.anomaly_indicators, tuple):
            object.__setattr__(self, "anomaly_indicators", tuple(str(a) for a in self.anomaly_indicators))

    @classmethod
    def from_detection_event(cls, event: DetectionEvent) -> StoredEvent:
        """
        Construct a StoredEvent from a DetectionEvent contract instance.

        Applies defence-in-depth credential redaction to ensure no unredacted secret
        can ever be written into persistent storage.
        """
        if not isinstance(event, DetectionEvent):
            raise TypeError(f"Expected DetectionEvent, got {type(event).__name__}")

        redacted_preview = redact_credentials(event.raw_input_preview)[:256]
        redacted_explanation = redact_credentials(event.risk_assessment.explanation)

        return cls(
            event_id=event.event_id,
            timestamp=float(event.timestamp),
            session_id=str(event.session_id),
            client_ip=str(event.client_ip),
            authenticated_user=str(event.authenticated_user),
            raw_input_preview=redacted_preview,
            input_sha256=str(event.input_sha256),
            risk_score=float(event.risk_assessment.score),
            policy_action=event.decision.action,
            matched_rule_ids=tuple(event.decision.matched_rule_ids),
            ml_available=bool(event.decision.ml_available),
            ml_probability=float(event.decision.ml_probability) if event.decision.ml_probability is not None else None,
            anomaly_indicators=tuple(event.decision.anomaly_indicators),
            safe_explanation=redacted_explanation,
            total_latency_ms=float(event.total_pipeline_latency_ms),
        )

    def to_detection_event(self) -> DetectionEvent:
        """Reconstruct a valid DetectionEvent instance from this StoredEvent."""
        assessment = RiskAssessment(
            score=self.risk_score,
            rule_score_component=self.risk_score,
            ml_score_component=0.0,
            context_score_component=0.0,
            correlation_adjustment=0.0,
            triggered_rules=(),
            explanation=self.safe_explanation,
        )
        decision = PolicyDecision(
            action=self.policy_action,
            reason=self.safe_explanation,
            risk_score=self.risk_score,
            matched_rule_ids=self.matched_rule_ids,
            ml_available=self.ml_available,
            ml_probability=self.ml_probability,
            anomaly_indicators=self.anomaly_indicators,
        )
        return DetectionEvent(
            event_id=self.event_id,
            timestamp=self.timestamp,
            session_id=self.session_id,
            client_ip=self.client_ip,
            authenticated_user=self.authenticated_user,
            input_sha256=self.input_sha256,
            raw_input_preview=self.raw_input_preview,
            normalised_text=self.raw_input_preview,
            risk_assessment=assessment,
            decision=decision,
            total_pipeline_latency_ms=self.total_latency_ms,
        )

    @property
    def primary_category(self) -> str:
        """Derive high-level taxonomy category from matched rules or default to BENIGN_SHELL."""
        for rule in self.matched_rule_ids:
            if "INJECT" in rule:
                return "PROMPT_INJECTION"
            if "MANIP" in rule:
                return "LLM_MANIPULATION"
            if "CRED" in rule:
                return "CREDENTIAL_ACCESS"
            if "RECON" in rule:
                return "RECONNAISSANCE"
            if "BENIGN" in rule:
                return "BENIGN_SHELL"
        return "BENIGN_SHELL"

    def to_dict(self) -> Dict[str, Any]:
        """Convert stored event into a JSON-serializable dictionary."""
        return {
            "id": self.id,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "authenticated_user": self.authenticated_user,
            "raw_input_preview": self.raw_input_preview,
            "input_sha256": self.input_sha256,
            "risk_score": self.risk_score,
            "policy_action": self.policy_action.value,
            "primary_category": self.primary_category,
            "matched_rule_ids": list(self.matched_rule_ids),
            "ml_available": self.ml_available,
            "ml_probability": self.ml_probability,
            "anomaly_indicators": list(self.anomaly_indicators),
            "safe_explanation": self.safe_explanation,
            "total_latency_ms": self.total_latency_ms,
            "created_at": self.created_at,
        }
