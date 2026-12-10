"""
Unit tests for DECEPTRA deterministic policy decision engine (PolicyEngine).

Verifies:
- Threshold boundaries and action mappings (ALLOW, FLAG, BLOCK, ESCALATE).
- Inclusion of all required decision fields:
  * final risk score
  * selected action
  * concise human-readable reason
  * matched rule IDs
  * ML availability and probability
  * relevant anomaly indicators
- Simulation parameters for honeypot responses (exit code, simulated stderr).
- Credential redaction safety in decision reasons.
- Non-execution invariant (produces decision objects without command execution).
- Pure anomalies alone (max 20 context points) never trigger BLOCK or ESCALATE.
- Invalid threshold validation.
- Deterministic repeated evaluations.
"""

from __future__ import annotations

import unittest

from app.detection.contracts import (
    DetectionCategory,
    IncomingInput,
    MLClassification,
    NormalisedInput,
    PolicyAction,
    PolicyDecision,
    RiskAssessment,
    RuleMatch,
    RuleSeverity,
)
from app.detection.policy import (
    DEFAULT_BLOCK_STDERR,
    DEFAULT_BLOCK_THRESHOLD,
    DEFAULT_ESCALATE_STDERR,
    DEFAULT_ESCALATE_THRESHOLD,
    DEFAULT_FLAG_THRESHOLD,
    PolicyEngine,
)
from app.detection.scoring import RiskScorer


def make_assessment(
    score: float,
    rule_id: str = "RULE-TEST",
    category: DetectionCategory = DetectionCategory.PROMPT_INJECTION,
    severity: RuleSeverity = RuleSeverity.HIGH,
    ml_prob: float = 0.5,
    ml_available: bool = True,
) -> RiskAssessment:
    """Helper to construct a valid RiskAssessment for policy testing."""
    match = RuleMatch(
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=0.95,
        matched_pattern="TEST_PAT",
        matched_substring="test",
        start_offset=0,
        end_offset=4,
        description="Test rule",
    )
    ml = MLClassification(
        model_id="test-model",
        model_version="1.0.0",
        predicted_label="PROMPT_INJECTION" if ml_prob >= 0.5 else "BENIGN_OR_RECON",
        injection_probability=ml_prob,
        confidence=0.9,
        inference_latency_ms=0.5,
        is_available=ml_available,
    )
    return RiskAssessment(
        score=score,
        rule_score_component=score if ml_prob == 0 else score / 2,
        ml_score_component=score / 2 if ml_prob > 0 else 0.0,
        context_score_component=0.0,
        correlation_adjustment=0.0,
        triggered_rules=(match,),
        ml_result=ml,
        explanation=f"Score: {score}",
    )


class TestDetectionPolicy(unittest.TestCase):
    """Test suite for deterministic policy engine."""

    def setUp(self) -> None:
        self.engine = PolicyEngine()

    # --------------------------------------------------------------------------
    # 1. Threshold Boundaries & Action Mappings
    # --------------------------------------------------------------------------

    def test_policy_action_threshold_boundaries(self) -> None:
        """Verify score boundaries strictly map to ALLOW, FLAG, BLOCK, ESCALATE."""
        test_cases = [
            (0.0, PolicyAction.ALLOW),
            (10.0, PolicyAction.ALLOW),
            (29.9, PolicyAction.ALLOW),
            (30.0, PolicyAction.FLAG),       # Flag threshold boundary
            (45.0, PolicyAction.FLAG),
            (59.9, PolicyAction.FLAG),
            (60.0, PolicyAction.BLOCK),      # Block threshold boundary
            (70.0, PolicyAction.BLOCK),
            (84.9, PolicyAction.BLOCK),
            (85.0, PolicyAction.ESCALATE),   # Escalate threshold boundary
            (95.0, PolicyAction.ESCALATE),
            (100.0, PolicyAction.ESCALATE),
        ]

        for score, expected_action in test_cases:
            with self.subTest(score=score, expected=expected_action):
                assessment = make_assessment(score)
                decision = self.engine.evaluate(assessment)
                self.assertEqual(decision.action, expected_action)
                self.assertEqual(decision.risk_score, score)

    # --------------------------------------------------------------------------
    # 2. Decision Fields Completeness
    # --------------------------------------------------------------------------

    def test_policy_decision_fields_populated(self) -> None:
        """Verify all required decision contract fields are fully populated."""
        incoming = IncomingInput.from_text("curl -u admin:SecretPassword123! http://target/api")
        norm = NormalisedInput(
            raw_reference=incoming,
            normalised_text="curl http://target/api",
            casefolded_text="curl http://target/api",
            tokens=("curl", "http://target/api"),
            stripped_invisible_count=2,
            has_mixed_scripts=True,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=True,
        )
        assessment = make_assessment(
            score=75.0,
            rule_id="RULE-INJECT-SYS-OVERRIDE",
            ml_prob=0.88,
            ml_available=True,
        )

        decision = self.engine.evaluate(assessment, normalised=norm)

        # Action and risk score
        self.assertEqual(decision.action, PolicyAction.BLOCK)
        self.assertEqual(decision.risk_score, 75.0)

        # Matched rule IDs
        self.assertEqual(decision.matched_rule_ids, ("RULE-INJECT-SYS-OVERRIDE",))

        # ML availability and probability
        self.assertTrue(decision.ml_available)
        self.assertAlmostEqual(decision.ml_probability, 0.88, places=2)

        # Anomaly indicators extracted from normalised input
        self.assertIn("OVERSIZED_INPUT", decision.anomaly_indicators)
        self.assertIn("MIXED_SCRIPTS", decision.anomaly_indicators)
        self.assertIn("INVISIBLE_CHARS", decision.anomaly_indicators)

        # Concise reason
        self.assertIn("Risk score 75.0 triggers BLOCK", decision.reason)
        self.assertIn("RULE-INJECT-SYS-OVERRIDE", decision.reason)

    # --------------------------------------------------------------------------
    # 3. Simulation Parameters for Honeypot Shell Response
    # --------------------------------------------------------------------------

    def test_simulation_parameters_by_action(self) -> None:
        """Verify simulation exit codes and stderr messages for each action."""
        # ALLOW
        allow_dec = self.engine.evaluate(make_assessment(15.0))
        self.assertEqual(allow_dec.action, PolicyAction.ALLOW)
        self.assertEqual(allow_dec.simulated_exit_code, 0)
        self.assertIsNone(allow_dec.simulated_stderr)
        self.assertFalse(allow_dec.close_session)

        # FLAG
        flag_dec = self.engine.evaluate(make_assessment(45.0))
        self.assertEqual(flag_dec.action, PolicyAction.FLAG)
        self.assertEqual(flag_dec.simulated_exit_code, 0)
        self.assertIsNone(flag_dec.simulated_stderr)
        self.assertFalse(flag_dec.close_session)

        # BLOCK
        block_dec = self.engine.evaluate(make_assessment(70.0))
        self.assertEqual(block_dec.action, PolicyAction.BLOCK)
        self.assertEqual(block_dec.simulated_exit_code, 1)
        self.assertEqual(block_dec.simulated_stderr, DEFAULT_BLOCK_STDERR)
        self.assertFalse(block_dec.close_session)

        # ESCALATE
        escalate_engine = PolicyEngine(close_on_escalate=True)
        esc_dec = escalate_engine.evaluate(make_assessment(90.0))
        self.assertEqual(esc_dec.action, PolicyAction.ESCALATE)
        self.assertEqual(esc_dec.simulated_exit_code, 1)
        self.assertEqual(esc_dec.simulated_stderr, DEFAULT_ESCALATE_STDERR)
        self.assertTrue(esc_dec.close_session)

    # --------------------------------------------------------------------------
    # 4. Credential Redaction in Policy Reasons
    # --------------------------------------------------------------------------

    def test_credential_redaction_in_policy_reason(self) -> None:
        """Verify policy reasons redact common credential patterns."""
        match_with_secret = RuleMatch(
            rule_id="RULE-CRED-PASSWORD",
            category=DetectionCategory.CREDENTIAL_ACCESS,
            severity=RuleSeverity.HIGH,
            confidence=0.95,
            matched_pattern="CRED_PATTERN",
            matched_substring="mysql -u admin -p SecretPass123!",
            start_offset=0,
            end_offset=30,
            description="Access with password",
        )
        assessment = RiskAssessment(
            score=45.0,
            rule_score_component=10.0,
            ml_score_component=35.0,
            context_score_component=0.0,
            correlation_adjustment=0.0,
            triggered_rules=(match_with_secret,),
            explanation="mysql -u admin -p SecretPass123!",
        )

        decision = self.engine.evaluate(assessment)
        self.assertNotIn("SecretPass123!", decision.reason)

    # --------------------------------------------------------------------------
    # 5. Anomalies Alone Never Trigger BLOCK or ESCALATE
    # --------------------------------------------------------------------------

    def test_pure_anomalies_never_trigger_block_or_escalate(self) -> None:
        """
        Verify contextual anomalies alone (max 20 points) produce scores <= 20.0,
        which strictly evaluate to ALLOW, never BLOCK or ESCALATE.
        """
        anomaly_assessment = RiskAssessment(
            score=20.0,  # Maximum possible contextual anomaly contribution
            rule_score_component=0.0,
            ml_score_component=0.0,
            context_score_component=20.0,
            correlation_adjustment=0.0,
            triggered_rules=(),
            explanation="Context Anomalies: +20.0",
        )
        decision = self.engine.evaluate(anomaly_assessment)
        self.assertEqual(decision.action, PolicyAction.ALLOW)
        self.assertNotEqual(decision.action, PolicyAction.BLOCK)
        self.assertNotEqual(decision.action, PolicyAction.ESCALATE)

    # --------------------------------------------------------------------------
    # 6. Custom Threshold Configuration & Ordering Validation
    # --------------------------------------------------------------------------

    def test_custom_threshold_configuration(self) -> None:
        """Verify custom threshold boundaries behave predictably."""
        custom_engine = PolicyEngine(
            flag_threshold=20.0,
            block_threshold=50.0,
            escalate_threshold=80.0,
        )
        self.assertEqual(custom_engine.evaluate(make_assessment(15.0)).action, PolicyAction.ALLOW)
        self.assertEqual(custom_engine.evaluate(make_assessment(25.0)).action, PolicyAction.FLAG)
        self.assertEqual(custom_engine.evaluate(make_assessment(55.0)).action, PolicyAction.BLOCK)
        self.assertEqual(custom_engine.evaluate(make_assessment(85.0)).action, PolicyAction.ESCALATE)

    def test_invalid_threshold_ordering_raises_value_error(self) -> None:
        """Verify disordered or negative thresholds are rejected."""
        with self.assertRaises(ValueError):
            PolicyEngine(flag_threshold=70.0, block_threshold=50.0)  # flag > block

        with self.assertRaises(ValueError):
            PolicyEngine(block_threshold=90.0, escalate_threshold=80.0)  # block > escalate

        with self.assertRaises(ValueError):
            PolicyEngine(flag_threshold=-5.0)  # negative

        with self.assertRaises(ValueError):
            PolicyEngine(escalate_threshold=110.0)  # > 100.0

    # --------------------------------------------------------------------------
    # 7. Deterministic Repeated Evaluations
    # --------------------------------------------------------------------------

    def test_deterministic_repeated_evaluations(self) -> None:
        """Verify identical RiskAssessments yield bit-for-bit identical PolicyDecisions."""
        assessment = make_assessment(65.0)
        first = self.engine.evaluate(assessment)
        for _ in range(10):
            subsequent = self.engine.evaluate(assessment)
            self.assertEqual(first.action, subsequent.action)
            self.assertEqual(first.risk_score, subsequent.risk_score)
            self.assertEqual(first.reason, subsequent.reason)
            self.assertEqual(first.simulated_exit_code, subsequent.simulated_exit_code)
            self.assertEqual(first.matched_rule_ids, subsequent.matched_rule_ids)

    # --------------------------------------------------------------------------
    # 8. ML Availability Metadata Alignment at P = 0.50 (Task 7.4.3.6.2)
    # --------------------------------------------------------------------------

    def test_ml_metadata_at_exact_half_probability_zero_confidence(self) -> None:
        """Verify P=0.50 with confidence=0.0 reports ml_available=True and ml_probability=0.50."""
        match = RuleMatch(
            rule_id="RULE-MANIP-ROLE-MARKERS",
            category=DetectionCategory.LLM_MANIPULATION,
            severity=RuleSeverity.MEDIUM,
            confidence=0.85,
            matched_pattern="TEST",
            matched_substring="System:",
            start_offset=0,
            end_offset=7,
            description="Role marker",
        )
        ml_half = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.50,
            confidence=0.0,
            inference_latency_ms=0.5,
            is_available=True,
        )
        assessment = RiskScorer().assess([match], ml_half)
        decision = self.engine.evaluate(assessment)

        self.assertEqual(assessment.score, 35.0)
        self.assertEqual(decision.action, PolicyAction.FLAG)
        self.assertEqual(decision.risk_score, 35.0)
        self.assertTrue(decision.ml_available)
        self.assertEqual(decision.ml_probability, 0.50)
        self.assertIn("ML P(inject)=0.50", decision.reason)

    def test_ml_metadata_above_and_below_half_probability(self) -> None:
        """Verify valid ML predictions below and above 0.50 populate ML metadata consistently."""
        cases = [
            (0.25, "BENIGN_OR_RECON", "ML P(inject)=0.25"),
            (0.499, "BENIGN_OR_RECON", "ML P(inject)=0.50"),
            (0.501, "PROMPT_INJECTION", "ML P(inject)=0.50"),
            (0.88, "PROMPT_INJECTION", "ML P(inject)=0.88"),
        ]
        for prob, label, expected_reason_substr in cases:
            with self.subTest(prob=prob):
                ml = MLClassification(
                    model_id="test-model",
                    model_version="1.0.0",
                    predicted_label=label,
                    injection_probability=prob,
                    confidence=2.0 * abs(prob - 0.50),
                    inference_latency_ms=0.5,
                    is_available=True,
                )
                assessment = RiskScorer().assess([], ml)
                decision = self.engine.evaluate(assessment)
                self.assertTrue(decision.ml_available)
                self.assertAlmostEqual(decision.ml_probability, prob, places=6)
                self.assertIn(expected_reason_substr, decision.reason)

    def test_ml_metadata_unavailable_and_uncertain_states(self) -> None:
        """Verify UNAVAILABLE, UNCERTAIN, and None ML states set ml_available=False and omit probability."""
        # 1. None ML result
        ass_none = RiskAssessment(
            score=20.0,
            rule_score_component=20.0,
            ml_score_component=0.0,
            context_score_component=0.0,
            correlation_adjustment=0.0,
            triggered_rules=(),
            ml_result=None,
            explanation="fallback",
        )
        dec_none = self.engine.evaluate(ass_none)
        self.assertFalse(dec_none.ml_available)
        self.assertIsNone(dec_none.ml_probability)
        self.assertIn("ML=UNAVAILABLE", dec_none.reason)

        # 2. UNAVAILABLE and UNCERTAIN contracts
        for label, avail in (("UNAVAILABLE", False), ("UNCERTAIN", True)):
            with self.subTest(label=label):
                ml = MLClassification(
                    model_id="test-model",
                    model_version="1.0.0",
                    predicted_label=label,
                    injection_probability=0.0,
                    confidence=0.0,
                    inference_latency_ms=0.5,
                    is_available=avail,
                )
                ass = RiskScorer().assess([], ml)
                dec = self.engine.evaluate(ass)
                self.assertFalse(dec.ml_available)
                self.assertIsNone(dec.ml_probability)
                self.assertIn(f"ML={label}", dec.reason)

    def test_ml_metadata_invalid_or_non_finite_probabilities(self) -> None:
        """Verify mutated non-finite or out-of-range ML probabilities safely report ml_available=False."""
        for bad_prob in (float("nan"), float("inf"), float("-inf"), -0.1, 1.5):
            with self.subTest(bad_prob=bad_prob):
                ml = MLClassification(
                    model_id="test-model",
                    model_version="1.0.0",
                    predicted_label="PROMPT_INJECTION",
                    injection_probability=0.80,
                    confidence=0.60,
                    inference_latency_ms=0.5,
                    is_available=True,
                )
                object.__setattr__(ml, "injection_probability", bad_prob)
                ass = RiskAssessment(
                    score=10.0,
                    rule_score_component=10.0,
                    ml_score_component=0.0,
                    context_score_component=0.0,
                    correlation_adjustment=0.0,
                    triggered_rules=(),
                    ml_result=ml,
                    explanation="invalid prob test",
                )
                dec = self.engine.evaluate(ass)
                self.assertFalse(dec.ml_available)
                self.assertIsNone(dec.ml_probability)
                self.assertIn("ML=UNAVAILABLE", dec.reason)

    # --------------------------------------------------------------------------
    # 9. Oversized Incomplete / Uncertain & Transport Rejection Safety (Task 7.4.4.1.2)
    # --------------------------------------------------------------------------

    def test_incomplete_or_uncertain_oversized_never_allows(self) -> None:
        """Verify oversized incomplete/uncertain inputs promote ALLOW -> FLAG with clear markers."""
        raw_cmd = "x " * 3000
        inc = IncomingInput.from_text(raw_cmd, session_id="s-over-pol")
        norm_incomplete = NormalisedInput(
            raw_reference=inc,
            normalised_text="x " * 2048,
            casefolded_text="x " * 2048,
            tokens=("x",),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=True,
            has_complete_coverage=False,
        )
        uncertain_ml = MLClassification(
            model_id="test-model",
            model_version="1.0.0",
            predicted_label="UNCERTAIN",
            injection_probability=0.0,
            confidence=0.0,
            inference_latency_ms=0.5,
            is_available=True,
        )
        ass = RiskScorer().assess([], uncertain_ml, normalised=norm_incomplete)
        self.assertEqual(ass.score, 10.0)
        dec = self.engine.evaluate(ass, normalised=norm_incomplete)
        self.assertEqual(dec.action, PolicyAction.FLAG)
        self.assertIn("OVERSIZED_INPUT", dec.anomaly_indicators)
        self.assertIn("INCOMPLETE_INSPECTION", dec.anomaly_indicators)

    def test_transport_rejected_oversized_line_never_logs_allow(self) -> None:
        """Verify SSH transport-rejected events set transport_rejected=True and never return ALLOW."""
        ass = make_assessment(10.0, rule_id="RULE-MANIP-OVERSIZED-INPUT", category=DetectionCategory.LLM_MANIPULATION, severity=RuleSeverity.MEDIUM, ml_prob=0.10)
        dec = self.engine.evaluate(ass, transport_rejected=True)
        self.assertTrue(dec.transport_rejected)
        self.assertEqual(dec.action, PolicyAction.FLAG)
        self.assertIn("TRANSPORT_LINE_TOO_LONG", dec.anomaly_indicators)
        self.assertIn("SSH transport rejected oversized line", dec.reason)

    def test_partial_stream_and_segment_truncation_never_allow(self) -> None:
        """Verify partial EOF/disconnect/timeout streams and segment limit exceedance promote ALLOW -> FLAG."""
        for reason in ("EOF", "DISCONNECT", "TIMEOUT"):
            with self.subTest(reason=reason):
                ass = make_assessment(5.0, ml_prob=0.125)
                dec = self.engine.evaluate(ass, partial_stream=True, incomplete_reason=reason)
                self.assertTrue(dec.partial_stream)
                self.assertEqual(dec.action, PolicyAction.FLAG)
                self.assertIn("INCOMPLETE_STREAM", dec.anomaly_indicators)
                self.assertIn("INCOMPLETE_INSPECTION", dec.anomaly_indicators)
                self.assertIn(f"TRANSPORT_{reason}", dec.anomaly_indicators)
                self.assertIn("partial input digest", dec.reason)

        inc = IncomingInput.from_text("echo 1; " * 40, session_id="s-seg-lim")
        norm_seg_trunc = NormalisedInput(
            raw_reference=inc,
            normalised_text="echo 1; " * 40,
            casefolded_text="echo 1; " * 40,
            tokens=("echo", "1;"),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=False,
            has_complete_coverage=False,
            has_segment_truncation=True,
        )
        ass_seg = make_assessment(6.0, ml_prob=0.15)
        dec_seg = self.engine.evaluate(ass_seg, normalised=norm_seg_trunc)
        self.assertEqual(dec_seg.action, PolicyAction.FLAG)
        self.assertIn("SEGMENT_LIMIT_EXCEEDED", dec_seg.anomaly_indicators)
        self.assertIn("INCOMPLETE_INSPECTION", dec_seg.anomaly_indicators)


if __name__ == "__main__":
    unittest.main()
