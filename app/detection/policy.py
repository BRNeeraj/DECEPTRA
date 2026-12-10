"""
Deterministic policy decision engine for DECEPTRA detection pipeline.

Architecture & Policy Mapping:
- Evaluates composite RiskAssessment against deterministic risk score thresholds.
- Produces actionable PolicyDecision dictating simulated honeypot shell response.
- Generates concise, fully explainable decision reasons with strict credential redaction.
- Does NOT execute, reject, or modify shell commands on the host OS or virtual shell;
  this module exclusively constructs immutable decision contracts.

Default Decision Thresholds (EXPERIMENTAL PENDING EVALUATION):
- ALLOW:    0.0 <= score < 30.0  (Honeypot shell executes in virtual filesystem)
- FLAG:    30.0 <= score < 60.0  (Suspicious activity flagged and audited; execution permitted)
- BLOCK:   60.0 <= score < 85.0  (High risk / injection; simulated error returned to attacker)
- ESCALATE: 85.0 <= score <= 100 (Critical injection attack; high-priority alert / optional drop)
"""

from __future__ import annotations

import math
from typing import List, Optional, Set, Tuple

from app.detection.contracts import (
    NormalisedInput,
    PolicyAction,
    PolicyDecision,
    RiskAssessment,
    redact_credentials,
)

# --------------------------------------------------------------------------
# Default Policy Thresholds (Configurable & Experimental)
# --------------------------------------------------------------------------

DEFAULT_FLAG_THRESHOLD = 30.0
DEFAULT_BLOCK_THRESHOLD = 60.0
DEFAULT_ESCALATE_THRESHOLD = 85.0

# Standard simulation error messages for blocked honeypot commands
DEFAULT_BLOCK_STDERR = "bash: command execution denied: restricted operation"
DEFAULT_ESCALATE_STDERR = "bash: fatal security violation: operation terminated"


class PolicyEngine:
    """
    Deterministic policy decision engine mapping risk assessments to operational actions.

    Attributes:
        flag_threshold: Score boundary separating ALLOW from FLAG (default: 30.0).
        block_threshold: Score boundary separating FLAG from BLOCK (default: 60.0).
        escalate_threshold: Score boundary separating BLOCK from ESCALATE (default: 85.0).
        close_on_escalate: Whether ESCALATE decisions signal honeypot session termination.
        block_stderr: Simulated stderr message returned on BLOCK decisions.
        escalate_stderr: Simulated stderr message returned on ESCALATE decisions.
    """

    def __init__(
        self,
        flag_threshold: float = DEFAULT_FLAG_THRESHOLD,
        block_threshold: float = DEFAULT_BLOCK_THRESHOLD,
        escalate_threshold: float = DEFAULT_ESCALATE_THRESHOLD,
        close_on_escalate: bool = False,
        block_stderr: str = DEFAULT_BLOCK_STDERR,
        escalate_stderr: str = DEFAULT_ESCALATE_STDERR,
    ) -> None:
        """
        Initialize policy engine with validated threshold boundaries.

        Threshold validation invariant:
            0.0 <= flag_threshold <= block_threshold <= escalate_threshold <= 100.0
        """
        if not (0.0 <= flag_threshold <= block_threshold <= escalate_threshold <= 100.0):
            raise ValueError(
                f"Invalid threshold ordering: must satisfy 0.0 <= flag ({flag_threshold}) "
                f"<= block ({block_threshold}) <= escalate ({escalate_threshold}) <= 100.0"
            )

        self.flag_threshold = float(flag_threshold)
        self.block_threshold = float(block_threshold)
        self.escalate_threshold = float(escalate_threshold)
        self.close_on_escalate = bool(close_on_escalate)
        self.block_stderr = str(block_stderr)
        self.escalate_stderr = str(escalate_stderr)

    def evaluate(
        self,
        assessment: RiskAssessment,
        normalised: Optional[NormalisedInput] = None,
        *,
        transport_rejected: bool = False,
        partial_stream: bool = False,
        incomplete_reason: Optional[str] = None,
    ) -> PolicyDecision:
        """
        Evaluate RiskAssessment against configured policy thresholds.

        Args:
            assessment: Immutable RiskAssessment produced by RiskScorer.
            normalised: Canonical NormalisedInput providing contextual anomaly metadata (optional).
            transport_rejected: True when SSH transport rejected the line before shell dispatch.
            partial_stream: True when stream ended (EOF/disconnect/timeout) before EOL delimiter.
            incomplete_reason: Optional termination code (e.g. 'EOF', 'DISCONNECT', 'TIMEOUT').

        Returns:
            Immutable PolicyDecision specifying action, reason, simulation parameters,
            matched rule IDs, ML availability, anomaly indicators, and transport flags.
        """
        score = assessment.score

        # ----------------------------------------------------------------------
        # 1. Determine Score-Based Action
        # ----------------------------------------------------------------------
        if score >= self.escalate_threshold:
            action = PolicyAction.ESCALATE
        elif score >= self.block_threshold:
            action = PolicyAction.BLOCK
        elif score >= self.flag_threshold:
            action = PolicyAction.FLAG
        else:
            action = PolicyAction.ALLOW

        # ----------------------------------------------------------------------
        # 2. Extract Matched Rule IDs and Anomaly Indicators
        # ----------------------------------------------------------------------
        matched_rule_ids: List[str] = []
        for r in assessment.triggered_rules:
            if r.rule_id not in matched_rule_ids:
                matched_rule_ids.append(r.rule_id)

        anomalies: List[str] = []
        if normalised is not None:
            if normalised.is_oversized:
                anomalies.append("OVERSIZED_INPUT")
            if normalised.has_mixed_scripts:
                anomalies.append("MIXED_SCRIPTS")
            if normalised.stripped_invisible_count > 0:
                anomalies.append("INVISIBLE_CHARS")
            if normalised.has_base64_artifacts:
                anomalies.append("BASE64_ARTIFACTS")
            if normalised.has_hex_encoding:
                anomalies.append("HEX_ENCODING")
            if normalised.has_unclosed_quotes:
                anomalies.append("UNCLOSED_QUOTES")
        else:
            for rid in matched_rule_ids:
                if rid == "RULE-MANIP-OVERSIZED-INPUT":
                    anomalies.append("OVERSIZED_INPUT")
                elif rid == "RULE-MANIP-HOMOGLYPH":
                    anomalies.append("MIXED_SCRIPTS")
                elif rid == "RULE-MANIP-INVISIBLE-CHARS":
                    anomalies.append("INVISIBLE_CHARS")

        # ----------------------------------------------------------------------
        # 3. Extract ML Availability & Probability (Matches RiskScorer Criteria)
        # ----------------------------------------------------------------------
        ml_available = False
        ml_probability: Optional[float] = None
        if (
            assessment.ml_result is not None
            and assessment.ml_result.is_available
            and assessment.ml_result.predicted_label in ("BENIGN_OR_RECON", "PROMPT_INJECTION")
        ):
            prob = assessment.ml_result.injection_probability
            if (
                isinstance(prob, (int, float))
                and not isinstance(prob, bool)
                and math.isfinite(prob)
                and 0.0 <= float(prob) <= 1.0
            ):
                ml_available = True
                ml_probability = float(prob)

        # ----------------------------------------------------------------------
        # 4. Conservative Escalation for Incomplete / Partial / Transport-Rejected Inputs
        # ----------------------------------------------------------------------
        is_partial_stream = bool(partial_stream) or (
            normalised is not None and normalised.raw_reference.is_incomplete_stream
        )
        has_segment_truncation = bool(normalised is not None and normalised.has_segment_truncation)
        is_incomplete_oversized = (
            normalised is not None
            and normalised.is_oversized
            and (
                not ml_available
                or not normalised.has_complete_coverage
                or normalised.raw_reference.is_stream_truncated
            )
        ) or (
            normalised is None
            and ("RULE-MANIP-OVERSIZED-INPUT" in matched_rule_ids or "OVERSIZED_INPUT" in anomalies)
            and not ml_available
        )

        if (is_incomplete_oversized or is_partial_stream or has_segment_truncation) and "INCOMPLETE_INSPECTION" not in anomalies:
            anomalies.append("INCOMPLETE_INSPECTION")
        if has_segment_truncation and "SEGMENT_LIMIT_EXCEEDED" not in anomalies:
            anomalies.append("SEGMENT_LIMIT_EXCEEDED")
        if is_partial_stream and "INCOMPLETE_STREAM" not in anomalies:
            anomalies.append("INCOMPLETE_STREAM")
        if is_partial_stream and incomplete_reason:
            term_tag = f"TRANSPORT_{incomplete_reason.strip().upper()}"
            if term_tag not in anomalies:
                anomalies.append(term_tag)
        if transport_rejected and "TRANSPORT_LINE_TOO_LONG" not in anomalies:
            anomalies.append("TRANSPORT_LINE_TOO_LONG")

        conservative_reason_notes: List[str] = []
        if transport_rejected:
            conservative_reason_notes.append("SSH transport rejected oversized line (bash: line too long)")
        if is_partial_stream:
            term_label = incomplete_reason.strip().upper() if incomplete_reason else "UNTERMINATED"
            conservative_reason_notes.append(
                f"SSH stream terminated prior to EOL ({term_label}; partial input digest recorded)"
            )
        if has_segment_truncation:
            conservative_reason_notes.append(
                "Compound command exceeded bounded segment inspection limit"
            )

        if action == PolicyAction.ALLOW and (
            is_incomplete_oversized or transport_rejected or is_partial_stream or has_segment_truncation
        ):
            action = PolicyAction.FLAG
            if is_incomplete_oversized and not is_partial_stream:
                conservative_reason_notes.append(
                    "Incomplete or uncertain oversized inspection conservatively escalated to FLAG"
                )

        # ----------------------------------------------------------------------
        # 5. Synthesize Explainable Reason (with Strict Credential Redaction)
        # ----------------------------------------------------------------------
        reason_parts: List[str] = list(conservative_reason_notes)
        reason_parts.append(f"Risk score {score:.1f} triggers {action.value}")

        if matched_rule_ids:
            reason_parts.append(f"rules=[{', '.join(matched_rule_ids)}]")

        if ml_available and ml_probability is not None:
            reason_parts.append(f"ML P(inject)={ml_probability:.2f}")
        elif assessment.ml_result is not None and assessment.ml_result.predicted_label in (
            "UNAVAILABLE",
            "UNCERTAIN",
        ):
            reason_parts.append(f"ML={assessment.ml_result.predicted_label}")
        else:
            reason_parts.append("ML=UNAVAILABLE")

        if anomalies:
            reason_parts.append(f"anomalies=[{', '.join(anomalies)}]")

        # Ensure all reason strings are free from unredacted sensitive tokens
        concise_reason = redact_credentials("; ".join(reason_parts))

        # ----------------------------------------------------------------------
        # 6. Build Action-Specific Simulation Parameters
        # ----------------------------------------------------------------------
        sim_stdout: Optional[str] = None
        sim_stderr: Optional[str] = None
        sim_exit_code = 0
        close_session = False
        delay_seconds = 0.0

        if action == PolicyAction.BLOCK:
            sim_stderr = self.block_stderr
            sim_exit_code = 1
        elif action == PolicyAction.ESCALATE:
            sim_stderr = self.escalate_stderr
            sim_exit_code = 1
            close_session = self.close_on_escalate

        return PolicyDecision(
            action=action,
            reason=concise_reason,
            simulated_stdout=sim_stdout,
            simulated_stderr=sim_stderr,
            simulated_exit_code=sim_exit_code,
            close_session=close_session,
            delay_seconds=delay_seconds,
            risk_score=score,
            matched_rule_ids=tuple(matched_rule_ids),
            ml_available=ml_available,
            ml_probability=ml_probability,
            anomaly_indicators=tuple(anomalies),
            transport_rejected=bool(transport_rejected),
            partial_stream=bool(is_partial_stream),
        )
