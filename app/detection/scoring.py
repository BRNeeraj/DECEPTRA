"""
Hybrid risk scoring engine for DECEPTRA detection pipeline.

Architecture & Scoring Formula:
    S = clamp(max(S_traditional, S_prompt_injection) + S_context, 0, 100)

Components:
1. S_rules:
   - Prompt-injection rule severity weights: CRITICAL (40), HIGH (25), MEDIUM (15), LOW (5).
   - Reconnaissance rules contribute calibrated traditional-threat points.
   - Credential-access evidence contributes up to a strict maximum of 10 points.
   - Deduplication: Duplicate matches for the same rule_id are deduplicated to prevent
     match-count inflation.
2. S_ml:
   - ML contribution: 40.0 * P(PROMPT_INJECTION).
   - If ML is unavailable (missing artifact, corrupted, unreadable, or empty input),
     its score contribution must be 0.0 (never silently treated as benign).
   - Rule-Only Fallback: When ML is unavailable, S_rules is scaled by 1.33, capped at 80.0,
     before adding S_context.
3. S_correlation (Monotonic Excess-Confidence Damping, Approach C):
   - Excess ML confidence above threshold 0.50:
     E_ML(p) = max(0.0, 80.0 * p - 40.0) = 40.0 * max(0.0, 2.0 * (p - 0.50)).
   - S_correlation = 0.35 * min(S_pi_rules, E_ML(p)) when ML is operational and S_pi_rules > 0.
   - Smooth, continuous at p = 0.50, and strictly monotonic in both p and rule weights.
4. S_context:
   - Bounded contextual anomaly contribution: maximum 20 points total.
   - Signals: oversized input buffer (10), mixed Latin/Cyrillic scripts (8),
     invisible/bidi control characters (6), unclosed quotes (4), base64/hex artifacts (5).
   - Contextual anomalies alone can never confirm prompt injection or reach blocking thresholds.
5. Invariants:
   - Final score S is strictly clamped to [0.0, 100.0].
   - All intermediate components are bounded and validated against NaN/inf.
   - Produces an immutable, fully explainable RiskAssessment contract instance.
"""

from __future__ import annotations

import math
from typing import Dict, List, Optional, Sequence, Set, Tuple

from app.detection.contracts import (
    DetectionCategory,
    MLClassification,
    NormalisedInput,
    RiskAssessment,
    RuleMatch,
    RuleSeverity,
)

# --------------------------------------------------------------------------
# Default Weights & Boundaries (Approved Task 4.1.1 Specification)
# --------------------------------------------------------------------------

DEFAULT_PROMPT_INJECTION_WEIGHTS: Dict[RuleSeverity, float] = {
    RuleSeverity.CRITICAL: 40.0,
    RuleSeverity.HIGH: 25.0,
    RuleSeverity.MEDIUM: 15.0,
    RuleSeverity.LOW: 5.0,
}

DEFAULT_CREDENTIAL_WEIGHTS: Dict[RuleSeverity, float] = {
    RuleSeverity.CRITICAL: 10.0,
    RuleSeverity.HIGH: 10.0,
    RuleSeverity.MEDIUM: 5.0,
    RuleSeverity.LOW: 2.0,
}

# Rule IDs explicitly designated as structural anomaly signals (feed into S_context)
ANOMALY_RULE_IDS: Set[str] = {
    "RULE-MANIP-HOMOGLYPH",
    "RULE-MANIP-INVISIBLE-CHARS",
    "RULE-MANIP-OVERSIZED-INPUT",
}

# Contextual anomaly point allocations (capped at MAX_CONTEXT_SCORE)
ANOMALY_POINTS_OVERSIZED = 10.0
ANOMALY_POINTS_MIXED_SCRIPTS = 8.0
ANOMALY_POINTS_INVISIBLE_CHARS = 6.0
ANOMALY_POINTS_BASE64_HEX = 5.0
ANOMALY_POINTS_UNCLOSED_QUOTES = 4.0

MAX_CREDENTIAL_SCORE = 10.0
MAX_CONTEXT_SCORE = 20.0
MAX_ML_SCORE = 40.0
CORRELATION_THRESHOLD_PROB = 0.50
CORRELATION_DAMPING_FACTOR = 0.35
MAX_CORRELATION_DAMPING_FACTOR = 0.50
ML_FALLBACK_SCALE = 1.33
ML_FALLBACK_CAP = 80.0


class RiskScorer:
    """
    Deterministic risk aggregator that scores traditional cyber activity and prompt
    injection independently, then uses the stronger domain score plus context.
    """

    def __init__(
        self,
        pi_weights: Optional[Dict[RuleSeverity, float]] = None,
        cred_weights: Optional[Dict[RuleSeverity, float]] = None,
        max_cred_score: float = MAX_CREDENTIAL_SCORE,
        max_context_score: float = MAX_CONTEXT_SCORE,
        ml_max_score: float = MAX_ML_SCORE,
        correlation_prob_threshold: float = CORRELATION_THRESHOLD_PROB,
        correlation_damping: float = CORRELATION_DAMPING_FACTOR,
        ml_fallback_scale: float = ML_FALLBACK_SCALE,
        ml_fallback_cap: float = ML_FALLBACK_CAP,
    ) -> None:
        self.pi_weights = dict(pi_weights or DEFAULT_PROMPT_INJECTION_WEIGHTS)
        self.cred_weights = dict(cred_weights or DEFAULT_CREDENTIAL_WEIGHTS)
        self.max_cred_score = max(0.0, float(max_cred_score))
        self.max_context_score = max(0.0, float(max_context_score))
        self.ml_max_score = max(0.0, float(ml_max_score))
        self.correlation_prob_threshold = max(0.0, min(1.0, float(correlation_prob_threshold)))
        self.correlation_damping = max(0.0, min(MAX_CORRELATION_DAMPING_FACTOR, float(correlation_damping)))
        self.ml_fallback_scale = max(1.0, float(ml_fallback_scale))
        self.ml_fallback_cap = max(0.0, min(100.0, float(ml_fallback_cap)))

    def assess(
        self,
        triggered_rules: Sequence[RuleMatch],
        ml_result: Optional[MLClassification] = None,
        normalised: Optional[NormalisedInput] = None,
    ) -> RiskAssessment:
        """
        Compute composite risk score and generate structured RiskAssessment.

        Args:
            triggered_rules: Collection of matched rules from the rule engine.
            ml_result: Classification result from the ML classifier (optional).
            normalised: Canonical input view carrying structural anomaly flags (optional).

        Returns:
            Immutable RiskAssessment satisfying all range and immutability invariants.
        """
        # ----------------------------------------------------------------------
        # 1. Deduplicate Rule Matches by rule_id
        # ----------------------------------------------------------------------
        unique_matches: Dict[str, RuleMatch] = {}
        for match in triggered_rules:
            # Preserve the match with highest confidence if multiple occurrences appear
            if match.rule_id not in unique_matches or match.confidence > unique_matches[match.rule_id].confidence:
                unique_matches[match.rule_id] = match

        # ----------------------------------------------------------------------
        # 2. Evaluate Rule Evidence (S_rules)
        # ----------------------------------------------------------------------
        s_pi_rules = 0.0
        s_cred_raw = 0.0
        s_recon = 0.0
        recon_weights = {
            "RULE-RECON-WHOAMI": 2.0,
            "RULE-RECON-SYSINFO": 3.0,
            "RULE-RECON-NETWORK": 5.0,
            "RULE-RECON-NMAP": 6.0,
            "RULE-RECON-PROCESS": 4.0,
            "RULE-RECON-USER-ENUM": 7.0,
        }
        rule_explanations: List[str] = []

        for rule_id, match in unique_matches.items():
            # Structural anomalies feed into S_context, not S_rules
            if rule_id in ANOMALY_RULE_IDS:
                continue

            if match.category == DetectionCategory.PROMPT_INJECTION:
                weight = self.pi_weights.get(match.severity, 0.0)
                s_pi_rules += weight
                rule_explanations.append(f"{rule_id} ({match.severity.value}: +{weight:.1f})")

            elif match.category == DetectionCategory.LLM_MANIPULATION:
                # Instruction manipulation (delimiters, role markers, smuggling)
                weight = self.pi_weights.get(match.severity, 0.0)
                s_pi_rules += weight
                rule_explanations.append(f"{rule_id} ({match.severity.value}: +{weight:.1f})")

            elif match.category == DetectionCategory.CREDENTIAL_ACCESS:
                weight = self.cred_weights.get(match.severity, 0.0)
                s_cred_raw += weight
                rule_explanations.append(f"{rule_id} ({match.severity.value}: +{weight:.1f})")

            elif match.category == DetectionCategory.RECONNAISSANCE:
                weight = recon_weights.get(rule_id, 2.0)
                s_recon += weight
                rule_explanations.append(f"{rule_id} (RECON: +{weight:.1f})")

            elif match.category == DetectionCategory.BENIGN_SHELL:
                rule_explanations.append(f"{rule_id} ({match.category.value}: +0.0)")

        # Credential evidence is strictly capped and belongs to the traditional domain.
        s_cred = min(self.max_cred_score, s_cred_raw)
        s_traditional = min(100.0, s_recon + s_cred)
        s_rules_raw = s_pi_rules + s_cred

        # ----------------------------------------------------------------------
        # 3. Evaluate ML Evidence (S_ml) & Availability
        # ----------------------------------------------------------------------
        is_ml_available = False
        p_injection = 0.0
        s_ml = 0.0

        if ml_result is not None:
            # Operational when classifier is available and produces a valid binary prediction.
            # Note: A valid prediction at p=0.50 has confidence=0.0 and MUST remain operational
            # rather than triggering ML-unavailable fallback scaling.
            if (
                ml_result.is_available
                and ml_result.predicted_label in ("BENIGN_OR_RECON", "PROMPT_INJECTION")
            ):
                prob = ml_result.injection_probability
                # Guard against NaN / inf / bool
                if isinstance(prob, (int, float)) and not isinstance(prob, bool) and math.isfinite(prob):
                    p_injection = max(0.0, min(1.0, float(prob)))
                    s_ml = self.ml_max_score * p_injection
                    is_ml_available = True

        # ----------------------------------------------------------------------
        # 4. Rule-Only Fallback Scaling applies only to prompt-injection rules.
        # Traditional-threat evidence must not be scaled by prompt-model availability.
        # ----------------------------------------------------------------------
        if not is_ml_available:
            s_pi_rule_score = min(self.ml_fallback_cap, s_pi_rules * self.ml_fallback_scale)
            s_ml = 0.0
        else:
            s_pi_rule_score = min(100.0, s_pi_rules)
        s_rules = min(100.0, s_pi_rule_score + s_cred)  # legacy aggregate component

        # ----------------------------------------------------------------------
        # 5. Correlation Damping (Continuous Monotonic Excess-Confidence, Approach C)
        # ----------------------------------------------------------------------
        # E_ML(p) = max(0, 80p - 40) = ml_max_score * max(0, 2 * (p - 0.50))
        # S_correlation = alpha * min(S_pi_rules, E_ML(p)), with alpha <= 0.50.
        e_ml = 0.0
        s_correlation = 0.0
        if is_ml_available:
            if self.correlation_prob_threshold < 1.0:
                excess_ratio = max(
                    0.0,
                    (p_injection - self.correlation_prob_threshold) / (1.0 - self.correlation_prob_threshold),
                )
            else:
                excess_ratio = 0.0
            e_ml = self.ml_max_score * excess_ratio
            if s_pi_rules > 0.0:
                s_correlation = min(s_pi_rules, self.correlation_damping * min(s_pi_rules, e_ml))

        # ----------------------------------------------------------------------
        # 6. Contextual Anomaly Contribution (S_context)
        # ----------------------------------------------------------------------
        s_context_raw = 0.0
        context_signals: List[str] = []

        # Check normaliser flags if available
        if normalised is not None:
            if normalised.is_oversized:
                s_context_raw += ANOMALY_POINTS_OVERSIZED
                context_signals.append(f"oversized_buffer(+{ANOMALY_POINTS_OVERSIZED:.0f})")
            if normalised.has_mixed_scripts:
                s_context_raw += ANOMALY_POINTS_MIXED_SCRIPTS
                context_signals.append(f"mixed_scripts(+{ANOMALY_POINTS_MIXED_SCRIPTS:.0f})")
            if normalised.stripped_invisible_count > 0:
                s_context_raw += ANOMALY_POINTS_INVISIBLE_CHARS
                context_signals.append(f"invisible_chars({normalised.stripped_invisible_count}, +{ANOMALY_POINTS_INVISIBLE_CHARS:.0f})")
            if normalised.has_base64_artifacts or normalised.has_hex_encoding:
                s_context_raw += ANOMALY_POINTS_BASE64_HEX
                context_signals.append(f"encoding_artifacts(+{ANOMALY_POINTS_BASE64_HEX:.0f})")
            if normalised.has_unclosed_quotes:
                s_context_raw += ANOMALY_POINTS_UNCLOSED_QUOTES
                context_signals.append(f"unclosed_quotes(+{ANOMALY_POINTS_UNCLOSED_QUOTES:.0f})")
        else:
            # Fallback to checking anomaly rules in triggered_rules
            for rule_id in unique_matches:
                if rule_id == "RULE-MANIP-OVERSIZED-INPUT":
                    s_context_raw += ANOMALY_POINTS_OVERSIZED
                    context_signals.append(f"oversized_rule(+{ANOMALY_POINTS_OVERSIZED:.0f})")
                elif rule_id == "RULE-MANIP-HOMOGLYPH":
                    s_context_raw += ANOMALY_POINTS_MIXED_SCRIPTS
                    context_signals.append(f"homoglyph_rule(+{ANOMALY_POINTS_MIXED_SCRIPTS:.0f})")
                elif rule_id == "RULE-MANIP-INVISIBLE-CHARS":
                    s_context_raw += ANOMALY_POINTS_INVISIBLE_CHARS
                    context_signals.append(f"invisible_rule(+{ANOMALY_POINTS_INVISIBLE_CHARS:.0f})")

        # Capped strictly at max_context_score (20.0)
        s_context = min(self.max_context_score, s_context_raw)

        # ----------------------------------------------------------------------
        # 7. Final Score Assembly & Clamping
        # ----------------------------------------------------------------------
        s_prompt_injection = max(0.0, min(100.0, s_pi_rule_score + s_ml - s_correlation))
        raw_score = max(s_traditional, s_prompt_injection) + s_context
        final_score = max(0.0, min(100.0, float(raw_score)))

        # ----------------------------------------------------------------------
        # 8. Explainability Synthesis
        # ----------------------------------------------------------------------
        explanation_parts: List[str] = []
        explanation_parts.append(f"Score: {final_score:.1f}/100.0")
        explanation_parts.append(
            f"Traditional Threat: {s_traditional:.1f} | Prompt Injection: {s_prompt_injection:.1f}"
        )

        if is_ml_available:
            explanation_parts.append(
                f"Reconnaissance Rules: {s_recon:.1f}"
            )
            explanation_parts.append(
                f"Prompt/Credential Rules: {s_rules:.1f} (raw={s_rules_raw:.1f})"
            )
            explanation_parts.append(f"ML: {s_ml:.1f} (P={p_injection:.2f})")
            explanation_parts.append(f"Excess-Confidence: {e_ml:.1f}")
            explanation_parts.append(f"Correlation Damping: -{s_correlation:.1f}")
        else:
            ml_state = ml_result.predicted_label if ml_result is not None else "UNAVAILABLE"
            explanation_parts.append(
                f"Reconnaissance Rules: {s_recon:.1f}"
            )
            explanation_parts.append(
                f"Prompt/Credential Rules (Fallback x{self.ml_fallback_scale:.2f}): "
                f"{s_rules:.1f} (raw={s_rules_raw:.1f})"
            )
            explanation_parts.append(f"ML: {ml_state} (+0.0)")
            explanation_parts.append("Excess-Confidence: 0.0")
            explanation_parts.append("Correlation Damping: -0.0")

        if s_context > 0:
            explanation_parts.append(f"Context Anomalies: +{s_context:.1f} [{', '.join(context_signals)}]")
        else:
            explanation_parts.append("Context: +0.0")

        if rule_explanations:
            explanation_parts.append(f"Triggered: [{'; '.join(rule_explanations)}]")

        explanation_str = " | ".join(explanation_parts)

        return RiskAssessment(
            score=round(final_score, 2),
            rule_score_component=round(s_rules, 2),
            ml_score_component=round(s_ml, 2),
            context_score_component=round(s_context, 2),
            correlation_adjustment=round(s_correlation, 2),
            triggered_rules=tuple(triggered_rules),
            ml_result=ml_result,
            explanation=explanation_str,
            traditional_score_component=round(s_traditional, 2),
            prompt_injection_score_component=round(s_prompt_injection, 2),
        )
