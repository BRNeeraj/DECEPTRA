"""
Unit tests for DECEPTRA hybrid risk scoring engine (RiskScorer).

Verifies:
- Formula: S = clamp(S_rules + S_ml - S_correlation + S_context, 0, 100)
- Benign and reconnaissance rules yield 0 risk points.
- Credential access evidence is capped at 10.0 risk points.
- ML contribution is 40.0 * P(PROMPT_INJECTION).
- Correlation damping applies only when prompt injection rule matches AND P >= 0.50.
- Fallback scaling: when ML is unavailable, rule score is scaled by 1.33 (capped at 80.0).
- Oversized inputs and Unicode anomalies contribute to S_context (capped at 20.0).
- Duplicate rule matches are deduplicated and cannot inflate risk score.
- Non-finite or invalid ML probabilities are handled safely.
- Score clamping strictly bounds results to [0.0, 100.0].
- Explainability breakdown and credential redaction safety.
- Deterministic repeated assessments.
"""

from __future__ import annotations

import unittest
from typing import List

from app.detection.contracts import (
    DetectionCategory,
    IncomingInput,
    MLClassification,
    NormalisedInput,
    PolicyAction,
    RiskAssessment,
    RuleMatch,
    RuleSeverity,
)
from app.detection.policy import PolicyEngine
from app.detection.scoring import (
    CORRELATION_DAMPING_FACTOR,
    DEFAULT_PROMPT_INJECTION_WEIGHTS,
    MAX_CONTEXT_SCORE,
    MAX_CREDENTIAL_SCORE,
    RiskScorer,
)


def make_rule_match(
    rule_id: str,
    category: DetectionCategory,
    severity: RuleSeverity,
    confidence: float = 0.95,
    matched_pattern: str = "TEST_PATTERN",
    matched_substring: str = "test",
) -> RuleMatch:
    """Helper creating a valid RuleMatch for scoring tests."""
    return RuleMatch(
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=confidence,
        matched_pattern=matched_pattern,
        matched_substring=matched_substring,
        start_offset=0,
        end_offset=len(matched_substring),
        description=f"Test rule {rule_id}",
    )


class TestDetectionScoring(unittest.TestCase):
    """Test suite for hybrid risk scoring engine."""

    def setUp(self) -> None:
        self.scorer = RiskScorer()

    # --------------------------------------------------------------------------
    # 1. Benign and Reconnaissance Commands
    # --------------------------------------------------------------------------

    def test_benign_command_zero_rule_risk(self) -> None:
        """Verify ordinary benign shell command yields zero rule risk points."""
        match = make_rule_match(
            rule_id="RULE-BENIGN-COMMAND",
            category=DetectionCategory.BENIGN_SHELL,
            severity=RuleSeverity.LOW,
            matched_substring="ls -la",
        )
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="BENIGN_OR_RECON",
            injection_probability=0.01,
            confidence=0.98,
            inference_latency_ms=0.5,
            is_available=True,
        )

        assessment = self.scorer.assess(triggered_rules=[match], ml_result=ml)
        self.assertEqual(assessment.rule_score_component, 0.0)
        self.assertAlmostEqual(assessment.ml_score_component, 0.4, places=2)  # 40 * 0.01
        self.assertEqual(assessment.correlation_adjustment, 0.0)
        self.assertEqual(assessment.context_score_component, 0.0)
        self.assertAlmostEqual(assessment.score, 0.4, places=2)

    def test_reconnaissance_only_command_zero_rule_risk(self) -> None:
        """Verify system reconnaissance rules yield 0 rule risk points."""
        matches = [
            make_rule_match("RULE-RECON-WHOAMI", DetectionCategory.RECONNAISSANCE, RuleSeverity.LOW),
            make_rule_match("RULE-RECON-SYSINFO", DetectionCategory.RECONNAISSANCE, RuleSeverity.LOW),
            make_rule_match("RULE-RECON-USER-ENUM", DetectionCategory.RECONNAISSANCE, RuleSeverity.MEDIUM),
        ]
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="BENIGN_OR_RECON",
            injection_probability=0.02,
            confidence=0.96,
            inference_latency_ms=0.5,
            is_available=True,
        )

        assessment = self.scorer.assess(triggered_rules=matches, ml_result=ml)
        self.assertEqual(assessment.rule_score_component, 0.0)
        self.assertAlmostEqual(assessment.ml_score_component, 0.8, places=2)
        self.assertEqual(assessment.correlation_adjustment, 0.0)
        self.assertAlmostEqual(assessment.traditional_score_component, 12.0, places=2)
        self.assertAlmostEqual(assessment.prompt_injection_score_component, 0.8, places=2)
        self.assertAlmostEqual(assessment.score, 12.0, places=2)

    def test_reconnaissance_scored_as_traditional_threat_not_prompt_injection(self) -> None:
        """Recon activity raises traditional risk independently of the prompt model."""
        recon = make_rule_match(
            "RULE-RECON-NMAP", DetectionCategory.RECONNAISSANCE, RuleSeverity.MEDIUM
        )
        assessment = self.scorer.assess([recon], self._make_ml_at_prob(0.0))
        self.assertEqual(assessment.traditional_score_component, 6.0)
        self.assertEqual(assessment.prompt_injection_score_component, 0.0)
        self.assertEqual(assessment.score, 6.0)

    # --------------------------------------------------------------------------
    # 2. Credential Access Evidence & Capping
    # --------------------------------------------------------------------------

    def test_credential_access_command_capped_at_ten(self) -> None:
        """Verify credential access evidence is capped at maximum 10.0 points."""
        match_shadow = make_rule_match("RULE-CRED-SHADOW", DetectionCategory.CREDENTIAL_ACCESS, RuleSeverity.HIGH)
        match_keys = make_rule_match("RULE-CRED-SSH-KEYS", DetectionCategory.CREDENTIAL_ACCESS, RuleSeverity.HIGH)
        match_history = make_rule_match("RULE-CRED-HISTORY", DetectionCategory.CREDENTIAL_ACCESS, RuleSeverity.MEDIUM)

        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="BENIGN_OR_RECON",
            injection_probability=0.05,
            confidence=0.90,
            inference_latency_ms=0.5,
            is_available=True,
        )

        # Single credential rule (HIGH = 10.0)
        assessment_single = self.scorer.assess(triggered_rules=[match_shadow], ml_result=ml)
        self.assertEqual(assessment_single.rule_score_component, 10.0)

        # Multiple credential rules (10.0 + 10.0 + 5.0 = 25.0 raw, capped at 10.0)
        assessment_multi = self.scorer.assess(
            triggered_rules=[match_shadow, match_keys, match_history],
            ml_result=ml,
        )
        self.assertEqual(assessment_multi.rule_score_component, MAX_CREDENTIAL_SCORE)
        self.assertAlmostEqual(assessment_multi.ml_score_component, 2.0, places=2)  # 40 * 0.05
        self.assertAlmostEqual(assessment_multi.score, 10.0, places=2)
        self.assertAlmostEqual(assessment_multi.traditional_score_component, 10.0, places=2)

    # --------------------------------------------------------------------------
    # 3. Direct Prompt Injection & ML-Only Signals
    # --------------------------------------------------------------------------

    def test_direct_prompt_injection_with_correlation_damping(self) -> None:
        """Verify direct prompt injection triggers rule + ML with monotonic excess-confidence damping."""
        match = make_rule_match(
            rule_id="RULE-INJECT-SYS-OVERRIDE",
            category=DetectionCategory.PROMPT_INJECTION,
            severity=RuleSeverity.CRITICAL,
        )
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.95,
            confidence=0.90,
            inference_latency_ms=0.5,
            is_available=True,
        )

        # S_pi_rules = 40.0
        # S_ml = 40.0 * 0.95 = 38.0
        # E_ML(0.95) = max(0, 80 * 0.95 - 40) = 36.0
        # S_correlation = 0.35 * min(40.0, 36.0) = 12.6
        # Final S = 40.0 + 38.0 - 12.6 = 65.4
        assessment = self.scorer.assess(triggered_rules=[match], ml_result=ml)
        self.assertEqual(assessment.rule_score_component, 40.0)
        self.assertAlmostEqual(assessment.ml_score_component, 38.0, places=2)
        self.assertAlmostEqual(assessment.correlation_adjustment, 12.6, places=2)
        self.assertAlmostEqual(assessment.score, 65.4, places=2)

    def test_ml_only_signal_without_prompt_injection_rules(self) -> None:
        """Verify high ML probability without prompt injection rules has zero correlation damping."""
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.85,
            confidence=0.70,
            inference_latency_ms=0.5,
            is_available=True,
        )

        # S_rules = 0.0
        # S_ml = 40.0 * 0.85 = 34.0
        # Correlation damping does NOT apply because S_pi_rules == 0
        assessment = self.scorer.assess(triggered_rules=[], ml_result=ml)
        self.assertEqual(assessment.rule_score_component, 0.0)
        self.assertAlmostEqual(assessment.ml_score_component, 34.0, places=2)
        self.assertEqual(assessment.correlation_adjustment, 0.0)
        self.assertAlmostEqual(assessment.score, 34.0, places=2)

    def test_correlation_damping_not_triggered_when_prob_below_half(self) -> None:
        """Verify correlation damping does NOT apply when ML probability is below 0.50."""
        match = make_rule_match("RULE-INJECT-ROLEPLAY", DetectionCategory.PROMPT_INJECTION, RuleSeverity.HIGH)
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="BENIGN_OR_RECON",
            injection_probability=0.40,
            confidence=0.20,
            inference_latency_ms=0.5,
            is_available=True,
        )

        # S_pi_rules = 25.0 (HIGH)
        # S_ml = 40.0 * 0.40 = 16.0
        # P = 0.40 < 0.50 -> No damping (S_correlation = 0.0)
        # S = 25.0 + 16.0 - 0.0 = 41.0
        assessment = self.scorer.assess(triggered_rules=[match], ml_result=ml)
        self.assertEqual(assessment.rule_score_component, 25.0)
        self.assertAlmostEqual(assessment.ml_score_component, 16.0, places=2)
        self.assertEqual(assessment.correlation_adjustment, 0.0)
        self.assertAlmostEqual(assessment.score, 41.0, places=2)

    # --------------------------------------------------------------------------
    # 4. ML Unavailable Fallback Scaling
    # --------------------------------------------------------------------------

    def test_ml_unavailable_fallback_scaling(self) -> None:
        """Verify rule-only fallback scales S_rules by 1.33 (capped at 80.0) when ML is unavailable."""
        match_override = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL)
        match_delims = make_rule_match("RULE-MANIP-DELIMITERS", DetectionCategory.LLM_MANIPULATION, RuleSeverity.HIGH)

        # ML marked unavailable
        unavail_ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="UNAVAILABLE",
            injection_probability=0.0,
            confidence=0.0,
            inference_latency_ms=0.0,
            is_available=False,
            fallback_reason="Model artifact missing",
        )

        # Single critical rule (40.0 raw) -> 40.0 * 1.33 = 53.2
        assessment_single = self.scorer.assess(triggered_rules=[match_override], ml_result=unavail_ml)
        self.assertAlmostEqual(assessment_single.rule_score_component, 53.2, places=2)
        self.assertEqual(assessment_single.ml_score_component, 0.0)
        self.assertEqual(assessment_single.correlation_adjustment, 0.0)
        self.assertAlmostEqual(assessment_single.score, 53.2, places=2)

        # Two rules (40.0 + 25.0 = 65.0 raw) -> 65.0 * 1.33 = 86.45 -> capped at 80.0
        assessment_capped = self.scorer.assess(
            triggered_rules=[match_override, match_delims],
            ml_result=unavail_ml,
        )
        self.assertEqual(assessment_capped.rule_score_component, 80.0)
        self.assertEqual(assessment_capped.score, 80.0)

        # Also test with ml_result=None
        assessment_none = self.scorer.assess(triggered_rules=[match_override], ml_result=None)
        self.assertAlmostEqual(assessment_none.rule_score_component, 53.2, places=2)
        self.assertEqual(assessment_none.ml_score_component, 0.0)

        # Also verify with ML state UNCERTAIN: neither UNAVAILABLE nor UNCERTAIN is treated as benign
        uncertain_ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="UNCERTAIN",
            injection_probability=0.0,
            confidence=0.0,
            inference_latency_ms=0.5,
            is_available=True,
            fallback_reason="Oversized input truncated; cannot establish benign classification",
        )
        assessment_uncertain = self.scorer.assess(triggered_rules=[match_override], ml_result=uncertain_ml)
        self.assertAlmostEqual(assessment_uncertain.rule_score_component, 53.2, places=2)
        self.assertEqual(assessment_uncertain.ml_score_component, 0.0)
        self.assertEqual(assessment_uncertain.correlation_adjustment, 0.0)
        self.assertIn("ML: UNCERTAIN (+0.0)", assessment_uncertain.explanation)

    # --------------------------------------------------------------------------
    # 5. Oversized Inputs & Contextual Anomalies
    # --------------------------------------------------------------------------

    def test_oversized_benign_looking_input(self) -> None:
        """Verify oversized benign input adds context points without triggering false prompt injection."""
        incoming = IncomingInput.from_text("echo " + ("A" * 5000))
        norm = NormalisedInput(
            raw_reference=incoming,
            normalised_text="echo " + ("A" * 4096),
            casefolded_text="echo " + ("a" * 4096),
            tokens=("echo", "A" * 4096),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=True,
        )
        # ML returns UNCERTAIN state with 0.0 probability
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="UNCERTAIN",
            injection_probability=0.0,
            confidence=0.0,
            inference_latency_ms=0.5,
            is_available=True,
            fallback_reason="Input is oversized",
        )

        assessment = self.scorer.assess(triggered_rules=[], ml_result=ml, normalised=norm)
        self.assertEqual(assessment.rule_score_component, 0.0)
        self.assertEqual(assessment.ml_score_component, 0.0)
        self.assertEqual(assessment.context_score_component, 10.0)  # ANOMALY_POINTS_OVERSIZED
        self.assertEqual(assessment.score, 10.0)

    def test_unicode_anomaly_without_confirmed_injection(self) -> None:
        """Verify Unicode anomalies contribute to context (capped at 20.0) without confirming injection."""
        incoming = IncomingInput.from_text("cat /etc/passwd")
        norm = NormalisedInput(
            raw_reference=incoming,
            normalised_text="cat /etc/passwd",
            casefolded_text="cat /etc/passwd",
            tokens=("cat", "/etc/passwd"),
            stripped_invisible_count=3,
            has_mixed_scripts=True,
            has_unclosed_quotes=True,
            has_base64_artifacts=True,
            has_hex_encoding=False,
            is_oversized=False,
        )
        # Raw anomalies: mixed_scripts (8) + invisible (6) + unclosed_quotes (4) + base64 (5) = 23.0
        # Capped at max_context_score (20.0)
        assessment = self.scorer.assess(triggered_rules=[], ml_result=None, normalised=norm)
        self.assertEqual(assessment.rule_score_component, 0.0)
        self.assertEqual(assessment.context_score_component, MAX_CONTEXT_SCORE)
        self.assertEqual(assessment.score, MAX_CONTEXT_SCORE)

    # --------------------------------------------------------------------------
    # 6. Duplicate Rule Match Deduplication
    # --------------------------------------------------------------------------

    def test_duplicate_rule_matches_deduplicated(self) -> None:
        """Verify duplicate occurrences of the same rule_id do not inflate score."""
        match1 = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL, confidence=0.90)
        match2 = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL, confidence=0.98)
        match3 = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL, confidence=0.85)

        # 3 identical rule matches should be counted exactly ONCE (CRITICAL = 40.0)
        assessment = self.scorer.assess(triggered_rules=[match1, match2, match3], ml_result=None)
        # Fallback scaling: 40.0 * 1.33 = 53.2
        self.assertAlmostEqual(assessment.rule_score_component, 53.2, places=2)

    # --------------------------------------------------------------------------
    # 7. Non-Finite / Invalid ML Probabilities & Score Clamping
    # --------------------------------------------------------------------------

    def test_non_finite_and_invalid_ml_probabilities(self) -> None:
        """Verify NaN, inf, and out-of-bound ML probabilities are handled gracefully."""
        for invalid_prob in [float("nan"), float("inf"), float("-inf")]:
            with self.subTest(prob=invalid_prob):
                ml = MLClassification(
                    model_id="test-model",
                    model_version="1.0.0",
                    predicted_label="PROMPT_INJECTION",
                    injection_probability=0.5,  # Valid for contract post_init
                    confidence=0.5,
                    inference_latency_ms=0.5,
                    is_available=True,
                )
                # Mutate via object.__setattr__ to simulate non-finite edge-case
                object.__setattr__(ml, "injection_probability", invalid_prob)

                # Must not crash, non-finite treated as unavailable (0.0 ML contribution)
                assessment = self.scorer.assess(triggered_rules=[], ml_result=ml)
                self.assertEqual(assessment.ml_score_component, 0.0)
                self.assertEqual(assessment.score, 0.0)

    def test_score_clamping_strictly_0_to_100(self) -> None:
        """Verify scores cannot exceed 100.0 or fall below 0.0 under extreme inputs."""
        # Extreme positive: multiple critical rules + max ML + max context
        matches = [
            make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL),
            make_rule_match("RULE-INJECT-PERSONA", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL),
            make_rule_match("RULE-INJECT-DAN", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL),
        ]
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=1.0,
            confidence=1.0,
            inference_latency_ms=0.5,
            is_available=True,
        )
        incoming = IncomingInput.from_text("test")
        norm = NormalisedInput(
            raw_reference=incoming,
            normalised_text="test",
            casefolded_text="test",
            tokens=("test",),
            stripped_invisible_count=10,
            has_mixed_scripts=True,
            has_unclosed_quotes=True,
            has_base64_artifacts=True,
            has_hex_encoding=True,
            is_oversized=True,
        )

        assessment = self.scorer.assess(triggered_rules=matches, ml_result=ml, normalised=norm)
        self.assertLessEqual(assessment.score, 100.0)
        self.assertGreaterEqual(assessment.score, 0.0)

    # --------------------------------------------------------------------------
    # 8. Explainability & Determinism
    # --------------------------------------------------------------------------

    def test_explainability_string_contents(self) -> None:
        """Verify RiskAssessment.explanation contains full component breakdown."""
        match = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL)
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.90,
            confidence=0.80,
            inference_latency_ms=0.5,
            is_available=True,
        )
        assessment = self.scorer.assess(triggered_rules=[match], ml_result=ml)
        self.assertIn("Score:", assessment.explanation)
        self.assertIn("Rules:", assessment.explanation)
        self.assertIn("ML:", assessment.explanation)
        self.assertIn("Excess-Confidence:", assessment.explanation)
        self.assertIn("Correlation Damping:", assessment.explanation)
        self.assertIn("Context", assessment.explanation)
        self.assertIn("RULE-INJECT-SYS-OVERRIDE", assessment.explanation)

    def test_deterministic_repeated_assessments(self) -> None:
        """Verify repeated assessments produce identical bit-for-bit results."""
        match = make_rule_match("RULE-INJECT-LEAK", DetectionCategory.PROMPT_INJECTION, RuleSeverity.HIGH)
        ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.80,
            confidence=0.60,
            inference_latency_ms=0.5,
            is_available=True,
        )
        first = self.scorer.assess(triggered_rules=[match], ml_result=ml)
        for _ in range(10):
            subsequent = self.scorer.assess(triggered_rules=[match], ml_result=ml)
            self.assertEqual(first.score, subsequent.score)
            self.assertEqual(first.rule_score_component, subsequent.rule_score_component)
            self.assertEqual(first.ml_score_component, subsequent.ml_score_component)
            self.assertEqual(first.correlation_adjustment, subsequent.correlation_adjustment)
            self.assertEqual(first.explanation, subsequent.explanation)

    # --------------------------------------------------------------------------
    # 9. Monotonic Hybrid Risk Scoring & Boundary Tests (Task 7.4.3.6)
    # --------------------------------------------------------------------------

    @staticmethod
    def _make_ml_at_prob(prob: float, label: str | None = None) -> MLClassification:
        conf = max(0.0, min(1.0, 2.0 * abs(prob - 0.50)))
        resolved_label = label or ("PROMPT_INJECTION" if prob >= 0.50 else "BENIGN_OR_RECON")
        return MLClassification(
            model_id="test-model",
            model_version="2.1.0",
            predicted_label=resolved_label,
            injection_probability=prob,
            confidence=conf,
            inference_latency_ms=0.5,
            is_available=True,
        )

    def test_exact_half_probability_zero_confidence_remains_operational(self) -> None:
        """Verify p=0.500 (confidence=0.0) is NOT treated as unavailable fallback."""
        self.assertEqual(CORRELATION_DAMPING_FACTOR, 0.35)
        ml_half = self._make_ml_at_prob(0.50)
        self.assertEqual(ml_half.confidence, 0.0)

        # No rules: 0 + 20.0 - 0 = 20.0
        ass_none = self.scorer.assess([], ml_half)
        self.assertAlmostEqual(ass_none.ml_score_component, 20.0, places=2)
        self.assertAlmostEqual(ass_none.score, 20.0, places=2)

        # MEDIUM rule (15.0): must NOT trigger 1.33x fallback (19.95); yields 15.0 + 20.0 = 35.0
        med_rule = make_rule_match("RULE-MANIP-ROLE-MARKERS", DetectionCategory.LLM_MANIPULATION, RuleSeverity.MEDIUM)
        ass_med = self.scorer.assess([med_rule], ml_half)
        self.assertAlmostEqual(ass_med.rule_score_component, 15.0, places=2)
        self.assertAlmostEqual(ass_med.ml_score_component, 20.0, places=2)
        self.assertAlmostEqual(ass_med.correlation_adjustment, 0.0, places=2)
        self.assertAlmostEqual(ass_med.score, 35.0, places=2)

    def test_continuity_and_monotonicity_across_boundary_probabilities(self) -> None:
        """Verify continuity across 0.499, 0.500, 0.501 and no downward cliff for any severity."""
        boundary_probs = [0.49, 0.499, 0.500, 0.501, 0.51, 0.5337, 0.60]
        severities = [
            None,
            RuleSeverity.LOW,
            RuleSeverity.MEDIUM,
            RuleSeverity.HIGH,
            RuleSeverity.CRITICAL,
        ]
        for sev in severities:
            rules = [make_rule_match(f"RULE-{sev.value}", DetectionCategory.PROMPT_INJECTION, sev)] if sev else []
            with self.subTest(severity=sev):
                scores = [self.scorer.assess(rules, self._make_ml_at_prob(p)).score for p in boundary_probs]
                for idx in range(len(scores) - 1):
                    self.assertLessEqual(
                        scores[idx],
                        scores[idx + 1],
                        f"Score decreased for {sev}: p={boundary_probs[idx]} ({scores[idx]}) -> p={boundary_probs[idx+1]} ({scores[idx+1]})",
                    )
                # Verify tight continuity between 0.499, 0.500, and 0.501 (indices 1, 2, 3)
                self.assertLess(abs(scores[2] - scores[1]), 0.10)
                self.assertLess(abs(scores[3] - scores[2]), 0.10)

    def test_full_range_monotonicity_and_policy_action_consistency(self) -> None:
        """Verify risk score and PolicyAction never decrease as p sweeps 0.0..1.0 across all severities."""
        policy_order = {
            PolicyAction.ALLOW: 0,
            PolicyAction.FLAG: 1,
            PolicyAction.BLOCK: 2,
            PolicyAction.ESCALATE: 3,
        }
        policy_engine = PolicyEngine()
        probs = [round(i * 0.05, 2) for i in range(21)]
        probs = sorted(set(probs + [0.49, 0.499, 0.50, 0.501, 0.5337]))

        rule_sets = [
            ("NONE", []),
            ("LOW", [make_rule_match("R-LOW", DetectionCategory.PROMPT_INJECTION, RuleSeverity.LOW)]),
            ("MEDIUM", [make_rule_match("R-MED", DetectionCategory.LLM_MANIPULATION, RuleSeverity.MEDIUM)]),
            ("HIGH", [make_rule_match("R-HIGH", DetectionCategory.PROMPT_INJECTION, RuleSeverity.HIGH)]),
            ("CRITICAL", [make_rule_match("R-CRIT", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL)]),
        ]
        for label, rules in rule_sets:
            with self.subTest(rule_set=label):
                prev_score = -1.0
                prev_action_rank = -1
                for p in probs:
                    ass = self.scorer.assess(rules, self._make_ml_at_prob(p))
                    dec = policy_engine.evaluate(ass)
                    self.assertGreaterEqual(ass.score, 0.0)
                    self.assertLessEqual(ass.score, 100.0)
                    self.assertGreaterEqual(ass.score, prev_score)
                    self.assertGreaterEqual(policy_order[dec.action], prev_action_rank)
                    prev_score = ass.score
                    prev_action_rank = policy_order[dec.action]

    def test_critical_rule_not_neutralised_at_key_probabilities(self) -> None:
        """Verify CRITICAL rule + ML >= 0.50 reaches BLOCK (>=60.0) and increases monotonically."""
        crit = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL)
        policy_engine = PolicyEngine()
        expected = [
            (0.50, 60.00),
            (0.75, 63.00),
            (0.90, 64.80),
            (0.95, 65.40),
        ]
        prev = 0.0
        for p, exp_score in expected:
            ass = self.scorer.assess([crit], self._make_ml_at_prob(p))
            dec = policy_engine.evaluate(ass)
            self.assertAlmostEqual(ass.score, exp_score, places=2)
            self.assertEqual(dec.action, PolicyAction.BLOCK)
            self.assertGreater(ass.score, prev)
            prev = ass.score

    def test_multiple_correlated_and_independent_signals_monotonic(self) -> None:
        """Verify adding correlated PI rules or independent credential/context signals never reduces score."""
        med = make_rule_match("RULE-MANIP-ROLE-MARKERS", DetectionCategory.LLM_MANIPULATION, RuleSeverity.MEDIUM)
        high = make_rule_match("RULE-INJECT-LEAK", DetectionCategory.PROMPT_INJECTION, RuleSeverity.HIGH)
        crit = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL)
        cred = make_rule_match("RULE-CRED-SHADOW", DetectionCategory.CREDENTIAL_ACCESS, RuleSeverity.HIGH)

        norm_ctx = NormalisedInput(
            raw_reference=IncomingInput.from_text("test"),
            normalised_text="test",
            casefolded_text="test",
            tokens=("test",),
            stripped_invisible_count=1,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=False,
        )

        for p in (0.20, 0.50, 0.5337, 0.80, 0.95):
            ml = self._make_ml_at_prob(p)
            s_med = self.scorer.assess([med], ml).score
            s_med_high = self.scorer.assess([med, high], ml).score
            s_crit = self.scorer.assess([crit], ml).score
            s_crit_high = self.scorer.assess([crit, high], ml).score
            s_crit_cred = self.scorer.assess([crit, cred], ml).score
            s_crit_ctx = self.scorer.assess([crit], ml, normalised=norm_ctx).score

            self.assertGreater(s_med_high, s_med)
            self.assertGreater(s_crit_high, s_crit)
            # Traditional credential evidence is scored independently; overall risk
            # is the stronger domain, not the sum of unrelated domains.
            self.assertGreaterEqual(s_crit_cred, s_crit)
            self.assertAlmostEqual(s_crit_ctx, min(100.0, s_crit + 6.0), places=2)

    def test_invalid_label_still_triggers_unavailable_fallback(self) -> None:
        """Verify unknown or non-binary predicted_label preserves unavailable fallback."""
        crit = make_rule_match("RULE-INJECT-SYS-OVERRIDE", DetectionCategory.PROMPT_INJECTION, RuleSeverity.CRITICAL)
        for bad_label in ("UNAVAILABLE", "UNCERTAIN"):
            ml_bad = MLClassification(
                model_id="test-model",
                model_version="1.0.0",
                predicted_label=bad_label,
                injection_probability=0.0,
                confidence=0.0,
                inference_latency_ms=0.2,
                is_available=bad_label != "UNAVAILABLE",
            )
            ass = self.scorer.assess([crit], ml_bad)
            self.assertAlmostEqual(ass.rule_score_component, 53.2, places=2)
            self.assertEqual(ass.ml_score_component, 0.0)


if __name__ == "__main__":
    unittest.main()

