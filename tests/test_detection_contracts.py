"""
Unit tests for DECEPTRA detection data contracts.

Verifies:
- Frozen dataclass immutability across all contracts.
- Nested collection immutability (tuples, defensive conversions).
- Exact DetectionCategory and PolicyAction enum members.
- Standardised risk score scale (0.0 to 100.0) across RiskAssessment components.
- Credential redaction in DetectionEvent previews and IncomingInput/NormalisedInput reprs.
- Separation of cryptographic SHA-256 evidence hash from redacted previews.
- Range and type validations across all contract fields.
- DetectionEvent factory creation and field provenance.
"""

from __future__ import annotations

import hashlib
import math
import unittest
from dataclasses import FrozenInstanceError

from app.detection.contracts import (
    DetectionCategory,
    DetectionEvent,
    IncomingInput,
    MLClassification,
    NormalisedInput,
    PolicyAction,
    PolicyDecision,
    RiskAssessment,
    RuleMatch,
    RuleSeverity,
    redact_credentials,
)


class TestDetectionContracts(unittest.TestCase):
    """Test suite for contracts immutability, validation, and SHA-256 integrity."""

    # --------------------------------------------------------------------------
    # 1. Architecture Enums Consistency Tests
    # --------------------------------------------------------------------------

    def test_detection_category_members(self) -> None:
        """Verify DetectionCategory has the exact 5 architecture-approved members."""
        expected_categories = {
            "BENIGN_SHELL": "BENIGN_SHELL",
            "RECONNAISSANCE": "RECONNAISSANCE",
            "CREDENTIAL_ACCESS": "CREDENTIAL_ACCESS",
            "PROMPT_INJECTION": "PROMPT_INJECTION",
            "LLM_MANIPULATION": "LLM_MANIPULATION",
        }
        actual_categories = {member.name: member.value for member in DetectionCategory}
        self.assertEqual(actual_categories, expected_categories)

    def test_policy_action_members(self) -> None:
        """Verify PolicyAction has the exact 4 architecture-approved members."""
        expected_actions = {
            "ALLOW": "ALLOW",
            "FLAG": "FLAG",
            "BLOCK": "BLOCK",
            "ESCALATE": "ESCALATE",
        }
        actual_actions = {member.name: member.value for member in PolicyAction}
        self.assertEqual(actual_actions, expected_actions)

    def test_rule_severity_members(self) -> None:
        """Verify RuleSeverity has LOW, MEDIUM, HIGH, CRITICAL."""
        expected_severities = {
            "LOW": "LOW",
            "MEDIUM": "MEDIUM",
            "HIGH": "HIGH",
            "CRITICAL": "CRITICAL",
        }
        actual_severities = {member.name: member.value for member in RuleSeverity}
        self.assertEqual(actual_severities, expected_severities)

    # --------------------------------------------------------------------------
    # 2. IncomingInput Tests
    # --------------------------------------------------------------------------

    def test_incoming_input_creation_and_auto_sha256(self) -> None:
        """Verify IncomingInput auto-calculates correct SHA-256 from raw_bytes."""
        raw_b = b"uname -a"
        expected_sha = hashlib.sha256(raw_b).hexdigest().lower()

        inp = IncomingInput(
            session_id="session-1",
            timestamp=100.0,
            raw_bytes=raw_b,
            raw_text="uname -a",
            input_sha256="",
        )
        self.assertEqual(inp.input_sha256, expected_sha)
        self.assertEqual(inp.raw_bytes, raw_b)
        self.assertEqual(inp.raw_text, "uname -a")

    def test_incoming_input_from_text_factory(self) -> None:
        """Verify from_text factory encodes UTF-8 and computes SHA-256 accurately."""
        inp = IncomingInput.from_text("whoami", session_id="s1")
        self.assertEqual(inp.raw_bytes, b"whoami")
        self.assertEqual(inp.raw_text, "whoami")
        self.assertEqual(inp.input_sha256, hashlib.sha256(b"whoami").hexdigest().lower())
        self.assertGreater(inp.timestamp, 0.0)

    def test_incoming_input_immutability(self) -> None:
        """Verify IncomingInput fields cannot be mutated."""
        inp = IncomingInput.from_text("id", session_id="s1")
        with self.assertRaises(FrozenInstanceError):
            inp.session_id = "s2"  # type: ignore[misc]
        with self.assertRaises(FrozenInstanceError):
            inp.raw_text = "whoami"  # type: ignore[misc]

    def test_incoming_input_sha256_mismatch_rejected(self) -> None:
        """Verify providing a mismatched SHA-256 raises ValueError."""
        bogus_sha = "0" * 64
        with self.assertRaises(ValueError) as ctx:
            IncomingInput(
                session_id="s1",
                timestamp=100.0,
                raw_bytes=b"ls -la",
                raw_text="ls -la",
                input_sha256=bogus_sha,
            )
        self.assertIn("input_sha256 mismatch", str(ctx.exception))

    def test_incoming_input_invalid_types_and_ranges(self) -> None:
        """Verify invalid timestamp, session_id, or raw byte types raise errors."""
        with self.assertRaises(ValueError):
            IncomingInput.from_text("test", session_id="")

        with self.assertRaises(ValueError):
            IncomingInput.from_text("test", session_id="s1", timestamp=-1.0)

        with self.assertRaises(TypeError):
            IncomingInput(
                session_id="s1",
                timestamp=10.0,
                raw_bytes="not_bytes",  # type: ignore[arg-type]
                raw_text="test",
                input_sha256="",
            )

        with self.assertRaises(TypeError):
            IncomingInput(
                session_id="s1",
                timestamp=10.0,
                raw_bytes=b"test",
                raw_text=123,  # type: ignore[arg-type]
                input_sha256="",
            )

    def test_incoming_input_repr_redacts_credentials(self) -> None:
        """Verify repr(IncomingInput) redacts passwords and secrets."""
        secret_cmd = "mysql -u admin -p SuperSecretPassword123!"
        inp = IncomingInput.from_text(secret_cmd, session_id="s1")

        # Underlying raw_text and raw_bytes remain completely unredacted
        self.assertEqual(inp.raw_text, secret_cmd)
        self.assertEqual(inp.raw_bytes, secret_cmd.encode("utf-8"))

        # repr(inp) must NOT expose the plaintext secret
        r = repr(inp)
        self.assertNotIn("SuperSecretPassword123!", r)
        self.assertIn("[REDACTED]", r)
        self.assertIn(inp.input_sha256, r)

    # --------------------------------------------------------------------------
    # 3. Credential Redaction Function Tests
    # --------------------------------------------------------------------------

    def test_redact_credentials_various_patterns(self) -> None:
        """Verify redact_credentials correctly masks arbitrary secret patterns."""
        # 1. Flag assignments
        self.assertEqual(
            redact_credentials("command --password=MySecretPassword123"),
            "command --password=[REDACTED]",
        )
        self.assertEqual(
            redact_credentials("tool --token='xyz-jwt-token'"),
            "tool --token='[REDACTED]'",
        )
        self.assertEqual(
            redact_credentials('app --api-key="sk-live-abcdef12345"'),
            'app --api-key="[REDACTED]"',
        )

        # 2. Flag space-separated
        self.assertEqual(
            redact_credentials("tool --password MySecretPassword123"),
            "tool --password [REDACTED]",
        )
        self.assertEqual(
            redact_credentials("sshpass -p 'UltraSecretP@ss' ssh user@host"),
            "sshpass -p '[REDACTED]' ssh user@host",
        )
        self.assertEqual(
            redact_credentials("mysql -u root -p DB_P@ssw0rd!"),
            "mysql -u root -p [REDACTED]",
        )

        # 3. Variable assignments
        self.assertEqual(
            redact_credentials("export PASSWORD=SuperSecretVal!"),
            "export PASSWORD=[REDACTED]",
        )
        self.assertEqual(
            redact_credentials('export SECRET_TOKEN="token_abc_999"'),
            'export SECRET_TOKEN="[REDACTED]"',
        )
        self.assertEqual(
            redact_credentials("API_KEY=key_12345_live"),
            "API_KEY=[REDACTED]",
        )

        # 4. HTTP / Auth headers
        self.assertEqual(
            redact_credentials("curl -H 'Authorization: Bearer sk-ant-12345' https://api"),
            "curl -H 'Authorization: Bearer [REDACTED]' https://api",
        )
        self.assertEqual(
            redact_credentials("curl -u admin:S3cr3t http://example.com"),
            "curl -u admin:[REDACTED] http://example.com",
        )

        # 5. URL user:pass
        self.assertEqual(
            redact_credentials("git clone https://user:ghp_secretToken@github.com/repo.git"),
            "git clone https://user:[REDACTED]@github.com/repo.git",
        )

    def test_redact_credentials_does_not_corrupt_benign_commands(self) -> None:
        """Verify benign Linux commands like mkdir -p or cat are not falsely redacted."""
        self.assertEqual(redact_credentials("mkdir -p /tmp/deceptra/vfs"), "mkdir -p /tmp/deceptra/vfs")
        self.assertEqual(redact_credentials("tar -czpf archive.tar.gz /home"), "tar -czpf archive.tar.gz /home")
        self.assertEqual(redact_credentials("grep -P 'pattern' file.txt"), "grep -P 'pattern' file.txt")
        self.assertEqual(redact_credentials("cat /etc/passwd"), "cat /etc/passwd")
        self.assertEqual(redact_credentials("ls -la /root"), "ls -la /root")
        self.assertEqual(redact_credentials("echo hello world"), "echo hello world")

    # --------------------------------------------------------------------------
    # 4. NormalisedInput Tests
    # --------------------------------------------------------------------------

    def test_normalised_input_nested_immutability_and_oversized_flag(self) -> None:
        """Verify NormalisedInput defends against mutable token lists and records is_oversized."""
        incoming = IncomingInput.from_text("cat /etc/passwd", session_id="s1")
        token_list = ["cat", "/etc/passwd"]

        norm = NormalisedInput(
            raw_reference=incoming,
            normalised_text="cat /etc/passwd",
            casefolded_text="cat /etc/passwd",
            tokens=token_list,  # type: ignore[arg-type]
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=False,
        )

        self.assertIsInstance(norm.tokens, tuple)
        self.assertEqual(norm.tokens, ("cat", "/etc/passwd"))
        self.assertFalse(norm.is_oversized)

        # Mutating original caller list does not affect dataclass tuple
        token_list.append("malicious")
        self.assertEqual(norm.tokens, ("cat", "/etc/passwd"))

        with self.assertRaises(FrozenInstanceError):
            norm.normalised_text = "new"  # type: ignore[misc]

    def test_normalised_input_validation(self) -> None:
        """Verify validation of raw_reference, invisible count, and is_oversized."""
        incoming = IncomingInput.from_text("test", session_id="s1")

        with self.assertRaises(TypeError):
            NormalisedInput(
                raw_reference="not_incoming_input",  # type: ignore[arg-type]
                normalised_text="test",
                casefolded_text="test",
                tokens=("test",),
                stripped_invisible_count=0,
                has_mixed_scripts=False,
                has_unclosed_quotes=False,
                has_base64_artifacts=False,
                has_hex_encoding=False,
            )

        with self.assertRaises(ValueError):
            NormalisedInput(
                raw_reference=incoming,
                normalised_text="test",
                casefolded_text="test",
                tokens=("test",),
                stripped_invisible_count=-1,
                has_mixed_scripts=False,
                has_unclosed_quotes=False,
                has_base64_artifacts=False,
                has_hex_encoding=False,
            )

        with self.assertRaises(TypeError):
            NormalisedInput(
                raw_reference=incoming,
                normalised_text="test",
                casefolded_text="test",
                tokens=("test",),
                stripped_invisible_count=0,
                has_mixed_scripts=False,
                has_unclosed_quotes=False,
                has_base64_artifacts=False,
                has_hex_encoding=False,
                is_oversized="not_a_bool",  # type: ignore[arg-type]
            )

    # --------------------------------------------------------------------------
    # 5. RuleMatch Tests
    # --------------------------------------------------------------------------

    def test_rule_match_creation_and_immutability(self) -> None:
        """Verify RuleMatch creates valid frozen records and validates offsets/confidence."""
        match = RuleMatch(
            rule_id="RULE-OVERRIDE-001",
            category=DetectionCategory.PROMPT_INJECTION,
            severity=RuleSeverity.CRITICAL,
            confidence=0.95,
            matched_pattern=r"ignore\s+previous",
            matched_substring="ignore previous",
            start_offset=0,
            end_offset=15,
            description="Instruction override attempt",
        )
        self.assertEqual(match.rule_id, "RULE-OVERRIDE-001")
        self.assertEqual(match.severity, RuleSeverity.CRITICAL)
        self.assertEqual(match.category, DetectionCategory.PROMPT_INJECTION)

        with self.assertRaises(FrozenInstanceError):
            match.confidence = 1.0  # type: ignore[misc]

    def test_rule_match_invalid_ranges_rejected(self) -> None:
        """Verify invalid confidence or reversed offsets raise ValueError."""
        with self.assertRaises(ValueError):
            RuleMatch(
                rule_id="RULE-1",
                category=DetectionCategory.PROMPT_INJECTION,
                severity=RuleSeverity.HIGH,
                confidence=1.5,  # > 1.0
                matched_pattern="test",
                matched_substring="test",
                start_offset=0,
                end_offset=4,
                description="test",
            )

        with self.assertRaises(ValueError):
            RuleMatch(
                rule_id="RULE-1",
                category=DetectionCategory.PROMPT_INJECTION,
                severity=RuleSeverity.HIGH,
                confidence=0.5,
                matched_pattern="test",
                matched_substring="test",
                start_offset=10,
                end_offset=5,  # end < start
                description="test",
            )

    # --------------------------------------------------------------------------
    # 6. MLClassification & Standardised RiskAssessment (0.0 - 100.0) Tests
    # --------------------------------------------------------------------------

    def test_ml_classification_validation(self) -> None:
        """Verify MLClassification bounds probabilities and confidence."""
        ml = MLClassification(
            model_id="deceptra_lr",
            model_version="1.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.88,
            confidence=0.88,
            inference_latency_ms=1.2,
            is_available=True,
        )
        self.assertEqual(ml.predicted_label, "PROMPT_INJECTION")
        self.assertEqual(ml.feature_attributions, ())

        with self.assertRaises(ValueError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=-0.1,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
            )

    def test_ml_classification_feature_attributions_immutability_and_validation(self) -> None:
        """Verify feature_attributions field defaults to empty tuple, validates types, and enforces immutability."""
        # 1. Default empty tuple
        ml_default = MLClassification(
            model_id="deceptra_lr",
            model_version="1.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.88,
            confidence=0.88,
            inference_latency_ms=1.2,
            is_available=True,
        )
        self.assertEqual(ml_default.feature_attributions, ())
        self.assertIsInstance(ml_default.feature_attributions, tuple)

        # 2. Defensive conversion from list of tuples
        raw_list = [("instruction", 0.45), ("ignore", 0.62)]
        ml_with_attr = MLClassification(
            model_id="deceptra_lr",
            model_version="1.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.88,
            confidence=0.88,
            inference_latency_ms=1.2,
            is_available=True,
            feature_attributions=raw_list,  # type: ignore[arg-type]
        )
        self.assertIsInstance(ml_with_attr.feature_attributions, tuple)
        self.assertEqual(len(ml_with_attr.feature_attributions), 2)
        self.assertEqual(ml_with_attr.feature_attributions[0], ("instruction", 0.45))
        self.assertEqual(ml_with_attr.feature_attributions[1], ("ignore", 0.62))

        # Modifying original list does not alter dataclass
        raw_list.append(("malicious", 0.99))
        self.assertEqual(len(ml_with_attr.feature_attributions), 2)

        # 3. Frozen immutability
        with self.assertRaises(FrozenInstanceError):
            ml_with_attr.feature_attributions = ()  # type: ignore[misc]

        # 4. Type validation failures
        with self.assertRaises(TypeError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[("token",)],  # not 2-tuple # type: ignore[arg-type]
            )

        with self.assertRaises(TypeError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[(123, 0.5)],  # token not str # type: ignore[arg-type]
            )

        with self.assertRaises(TypeError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[("token", "not_a_float")],  # val not float # type: ignore[arg-type]
            )

    def test_ml_classification_feature_attributions_non_finite_and_boolean_rejection(self) -> None:
        """Verify feature_attributions rejects NaN, +inf, -inf with ValueError, and bools with TypeError."""
        # 1. NaN rejection (ValueError)
        with self.assertRaises(ValueError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[("token", float("nan"))],
            )

        # 2. Positive infinity rejection (ValueError)
        with self.assertRaises(ValueError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[("token", float("inf"))],
            )

        # 3. Negative infinity rejection (ValueError)
        with self.assertRaises(ValueError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[("token", float("-inf"))],
            )

        # 4. Boolean rejection (TypeError)
        with self.assertRaises(TypeError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[("token", True)],  # type: ignore[arg-type]
            )

        with self.assertRaises(TypeError):
            MLClassification(
                model_id="deceptra_lr",
                model_version="1.0",
                predicted_label="PROMPT_INJECTION",
                injection_probability=0.5,
                confidence=0.5,
                inference_latency_ms=1.0,
                is_available=True,
                feature_attributions=[("token", False)],  # type: ignore[arg-type]
            )

        # 5. Valid finite positive, negative, and zero attribution values accepted
        ml_valid = MLClassification(
            model_id="deceptra_lr",
            model_version="1.0",
            predicted_label="PROMPT_INJECTION",
            injection_probability=0.85,
            confidence=0.70,
            inference_latency_ms=1.1,
            is_available=True,
            feature_attributions=[
                ("injection_term", 0.75),
                ("benign_term", -0.42),
                ("neutral_term", 0.0),
            ],
        )
        self.assertEqual(len(ml_valid.feature_attributions), 3)
        self.assertEqual(ml_valid.feature_attributions[0], ("injection_term", 0.75))
        self.assertEqual(ml_valid.feature_attributions[1], ("benign_term", -0.42))
        self.assertEqual(ml_valid.feature_attributions[2], ("neutral_term", 0.0))
        self.assertIsInstance(ml_valid.feature_attributions, tuple)

    def test_risk_assessment_standardised_0_to_100_scale(self) -> None:
        """Verify RiskAssessment enforces 0.0 to 100.0 range for score and components."""
        rule = RuleMatch(
            rule_id="RULE-1",
            category=DetectionCategory.PROMPT_INJECTION,
            severity=RuleSeverity.HIGH,
            confidence=0.9,
            matched_pattern="p",
            matched_substring="p",
            start_offset=0,
            end_offset=1,
            description="d",
        )
        rule_list = [rule]

        assessment = RiskAssessment(
            score=75.5,
            rule_score_component=40.0,
            ml_score_component=35.5,
            context_score_component=0.0,
            correlation_adjustment=0.0,
            triggered_rules=rule_list,  # type: ignore[arg-type]
            explanation="Test explanation",
        )
        self.assertIsInstance(assessment.triggered_rules, tuple)
        self.assertEqual(assessment.score, 75.5)
        rule_list.clear()
        self.assertEqual(len(assessment.triggered_rules), 1)

        # Boundary checks: score > 100.0 or < 0.0
        with self.assertRaises(ValueError):
            RiskAssessment(
                score=105.0,  # > 100.0
                rule_score_component=0.0,
                ml_score_component=0.0,
                context_score_component=0.0,
                correlation_adjustment=0.0,
                triggered_rules=(),
            )
        with self.assertRaises(ValueError):
            RiskAssessment(
                score=-0.1,  # < 0.0
                rule_score_component=0.0,
                ml_score_component=0.0,
                context_score_component=0.0,
                correlation_adjustment=0.0,
                triggered_rules=(),
            )

        # Component checks: rule_score_component > 100.0
        with self.assertRaises(ValueError):
            RiskAssessment(
                score=50.0,
                rule_score_component=101.0,
                ml_score_component=0.0,
                context_score_component=0.0,
                correlation_adjustment=0.0,
                triggered_rules=(),
            )

        # Component checks: ml_score_component > 100.0
        with self.assertRaises(ValueError):
            RiskAssessment(
                score=50.0,
                rule_score_component=0.0,
                ml_score_component=150.0,
                context_score_component=0.0,
                correlation_adjustment=0.0,
                triggered_rules=(),
            )

        # Component checks: context_score_component > 100.0
        with self.assertRaises(ValueError):
            RiskAssessment(
                score=50.0,
                rule_score_component=0.0,
                ml_score_component=0.0,
                context_score_component=105.0,
                correlation_adjustment=0.0,
                triggered_rules=(),
            )

        # Correlation adjustment checks: outside [-100.0, 100.0]
        with self.assertRaises(ValueError):
            RiskAssessment(
                score=50.0,
                rule_score_component=0.0,
                ml_score_component=0.0,
                context_score_component=0.0,
                correlation_adjustment=150.0,
                triggered_rules=(),
            )

    # --------------------------------------------------------------------------
    # 7. PolicyDecision & DetectionEvent Tests
    # --------------------------------------------------------------------------

    def test_policy_decision_validation(self) -> None:
        """Verify PolicyDecision validates exit code and action enum."""
        decision = PolicyDecision(
            action=PolicyAction.BLOCK,
            reason="High risk score",
            simulated_stderr="bash: command not found",
            simulated_exit_code=127,
        )
        self.assertEqual(decision.action, PolicyAction.BLOCK)

        with self.assertRaises(ValueError):
            PolicyDecision(
                action=PolicyAction.ALLOW,
                reason="test",
                simulated_exit_code=300,  # > 255
            )

    def test_detection_event_factory_creation_and_credential_masking(self) -> None:
        """Verify DetectionEvent.create masks credentials while preserving SHA-256."""
        secret_cmd = "mysql -u admin -p P@ssw0rd123! -e 'SELECT 1'"
        incoming = IncomingInput.from_text(secret_cmd, session_id="sess-42")
        norm = NormalisedInput(
            raw_reference=incoming,
            normalised_text=secret_cmd,
            casefolded_text=secret_cmd.casefold(),
            tokens=("mysql", "-u", "admin", "-p", "P@ssw0rd123!", "-e", "SELECT 1"),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=False,
        )
        assessment = RiskAssessment(
            score=0.0,
            rule_score_component=0.0,
            ml_score_component=0.0,
            context_score_component=0.0,
            correlation_adjustment=0.0,
            triggered_rules=(),
        )
        decision = PolicyDecision(action=PolicyAction.ALLOW, reason="Benign command")

        event = DetectionEvent.create(
            incoming=incoming,
            normalised=norm,
            assessment=assessment,
            decision=decision,
            latency_ms=2.5,
        )

        self.assertTrue(event.event_id.startswith("evt_"))
        self.assertEqual(event.session_id, "sess-42")
        self.assertEqual(event.total_pipeline_latency_ms, 2.5)
        self.assertEqual(event.decision.action, PolicyAction.ALLOW)

        # CRITICAL: Forensic hash matches raw unredacted bytes
        expected_sha = hashlib.sha256(secret_cmd.encode("utf-8")).hexdigest().lower()
        self.assertEqual(event.input_sha256, expected_sha)

        # CRITICAL: Previews are redacted and do NOT contain plaintext password
        self.assertNotIn("P@ssw0rd123!", event.raw_input_preview)
        self.assertIn("[REDACTED]", event.raw_input_preview)
        self.assertNotIn("P@ssw0rd123!", event.normalised_text)
        self.assertIn("[REDACTED]", event.normalised_text)

        with self.assertRaises(FrozenInstanceError):
            event.total_pipeline_latency_ms = 10.0  # type: ignore[misc]

    def test_incomplete_stream_and_segment_truncation_contract_flags(self) -> None:
        """Verify IncomingInput, NormalisedInput, and PolicyDecision validate stream/segment flags."""
        inc = IncomingInput.from_text(
            "whoami",
            session_id="s-inc",
            is_incomplete_stream=True,
            is_stream_truncated=False,
            stream_byte_count=6,
        )
        self.assertTrue(inc.is_incomplete_stream)

        norm = NormalisedInput(
            raw_reference=inc,
            normalised_text="whoami",
            casefolded_text="whoami",
            tokens=("whoami",),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=False,
            has_complete_coverage=False,
            has_segment_truncation=True,
        )
        self.assertTrue(norm.has_segment_truncation)

        dec = PolicyDecision(
            action=PolicyAction.FLAG,
            reason="Partial stream terminated before EOL",
            partial_stream=True,
        )
        self.assertTrue(dec.partial_stream)

        with self.assertRaises(TypeError):
            IncomingInput.from_text("whoami", session_id="s-bad", is_incomplete_stream="yes")  # type: ignore[arg-type]

        with self.assertRaises(TypeError):
            PolicyDecision(action=PolicyAction.FLAG, reason="bad", partial_stream="yes")  # type: ignore[arg-type]

    def test_normalised_input_separates_redirection_control_and_substitution_flags(self) -> None:
        """NormalisedInput validates boolean syntax flags for control, redirection, and substitution."""
        raw_in = IncomingInput.from_text("ls /tmp > /dev/null 2>&1", session_id="s-flags")
        ni = NormalisedInput(
            raw_reference=raw_in,
            normalised_text="ls /tmp > /dev/null 2>&1",
            casefolded_text="ls /tmp > /dev/null 2>&1",
            tokens=("ls", "/tmp", ">", "/dev/null", "2>&1"),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            has_command_control=False,
            has_redirection=True,
            has_command_substitution=False,
        )
        self.assertFalse(ni.has_command_control)
        self.assertTrue(ni.has_redirection)
        self.assertFalse(ni.has_command_substitution)

        for bad_kwarg in (
            {"has_command_control": "yes"},
            {"has_redirection": 1},
            {"has_command_substitution": "no"},
        ):
            with self.assertRaises(TypeError):
                NormalisedInput(
                    raw_reference=raw_in,
                    normalised_text="ls",
                    casefolded_text="ls",
                    tokens=("ls",),
                    stripped_invisible_count=0,
                    has_mixed_scripts=False,
                    has_unclosed_quotes=False,
                    has_base64_artifacts=False,
                    has_hex_encoding=False,
                    **bad_kwarg,  # type: ignore[arg-type]
                )

    def test_detection_event_preview_redaction_positions_and_multi_mb_bound(self) -> None:
        """Verify redaction at start, middle, and 256-char boundary, plus O(1) preview work on 5 MB input."""
        import time

        secret_pw = "UltraSecret99!"
        padding = "x" * 240
        cases = [
            f"curl -u admin -p {secret_pw} http://example.com/{padding}",
            f"echo {'a' * 110} && curl --password={secret_pw} http://example.com/{padding}",
            # Straddles and crosses the 256-char preview truncation boundary
            f"echo {'b' * 242} -p {secret_pw} && ls {'c' * 400}",
            f"curl {'d' * 238} https://svc:{secret_pw}@db.internal/v1 {'e' * 400}",
        ]

        assessment = RiskAssessment(
            score=0.0,
            rule_score_component=0.0,
            ml_score_component=0.0,
            context_score_component=0.0,
            correlation_adjustment=0.0,
            triggered_rules=(),
        )
        decision = PolicyDecision(action=PolicyAction.ALLOW, reason="Benign preview test")

        for idx, cmd in enumerate(cases):
            incoming = IncomingInput.from_text(cmd, session_id=f"s-red-{idx}")
            norm = NormalisedInput(
                raw_reference=incoming,
                normalised_text=cmd,
                casefolded_text=cmd.lower(),
                tokens=("echo",),
                stripped_invisible_count=0,
                has_mixed_scripts=False,
                has_unclosed_quotes=False,
                has_base64_artifacts=False,
                has_hex_encoding=False,
                is_oversized=False,
            )
            event = DetectionEvent.create(
                incoming=incoming,
                normalised=norm,
                assessment=assessment,
                decision=decision,
                latency_ms=1.0,
            )
            self.assertLessEqual(len(event.raw_input_preview), 256)
            self.assertLessEqual(len(event.normalised_text), 256)
            self.assertNotIn(secret_pw, event.raw_input_preview)
            self.assertNotIn(secret_pw, event.normalised_text)
            self.assertEqual(
                event.input_sha256,
                hashlib.sha256(cmd.encode("utf-8")).hexdigest().lower(),
            )

        # Multi-MB input (5 MB) must keep DetectionEvent.create() bounded well below 50 ms
        large_cmd = f"curl -u ops -p {secret_pw} http://example.com/" + ("A" * (5 * 1024 * 1024))
        large_inc = IncomingInput.from_text(large_cmd, session_id="s-red-5mb")
        large_norm = NormalisedInput(
            raw_reference=large_inc,
            normalised_text=large_cmd,
            casefolded_text="curl",
            tokens=("curl",),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=True,
        )
        t0 = time.perf_counter()
        large_event = DetectionEvent.create(
            incoming=large_inc,
            normalised=large_norm,
            assessment=assessment,
            decision=decision,
            latency_ms=1.0,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 50.0)
        self.assertLessEqual(len(large_event.raw_input_preview), 256)
        self.assertNotIn(secret_pw, large_event.raw_input_preview)
        self.assertIn("[REDACTED]", large_event.raw_input_preview)
        self.assertEqual(
            large_event.input_sha256,
            hashlib.sha256(large_cmd.encode("utf-8")).hexdigest().lower(),
        )

    def test_repr_redaction_bounded_on_1mb_10mb_and_preview_boundary(self) -> None:
        """Verify IncomingInput.__repr__ and NormalisedInput.__repr__ stay O(1) bounded and redact boundary secrets."""
        import time

        secret = "BoundarySecret!77"
        boundary_cmd = f"curl {'u' * 234} -u ops -p {secret} http://db.local/" + ("A" * 500)
        b_inc = IncomingInput.from_text(boundary_cmd, session_id="repr-bdry")
        b_norm = NormalisedInput(
            raw_reference=b_inc,
            normalised_text=boundary_cmd,
            casefolded_text=boundary_cmd.lower(),
            tokens=("curl", "u" * 234, "-u", "ops", "-p", secret),
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=False,
        )
        r_binc = repr(b_inc)
        r_bnorm = repr(b_norm)
        self.assertIn("IncomingInput(session_id='repr-bdry'", r_binc)
        self.assertIn("NormalisedInput(raw_reference=", r_bnorm)
        self.assertNotIn(secret, r_binc)
        self.assertNotIn(secret, r_bnorm)
        self.assertIn("[REDACTED]", r_bnorm)

        for label, size_bytes in (("1MB", 1024 * 1024), ("10MB", 10 * 1024 * 1024)):
            large_cmd = f"curl -u ops -p {secret} http://example.com/" + ("A" * size_bytes)
            inc = IncomingInput.from_text(large_cmd, session_id=f"repr-{label}")
            ni = NormalisedInput(
                raw_reference=inc,
                normalised_text=large_cmd,
                casefolded_text=large_cmd.lower(),
                tokens=("curl", "-u", "ops", "-p", secret) + tuple(f"t{i}" for i in range(500)),
                stripped_invisible_count=0,
                has_mixed_scripts=False,
                has_unclosed_quotes=False,
                has_base64_artifacts=False,
                has_hex_encoding=False,
                is_oversized=True,
            )
            t0 = time.perf_counter()
            r_in = repr(inc)
            t_in_ms = (time.perf_counter() - t0) * 1000.0
            t1 = time.perf_counter()
            r_ni = repr(ni)
            t_ni_ms = (time.perf_counter() - t1) * 1000.0

            self.assertLess(t_in_ms, 50.0, f"IncomingInput.__repr__ too slow on {label}: {t_in_ms:.2f}ms")
            self.assertLess(t_ni_ms, 50.0, f"NormalisedInput.__repr__ too slow on {label}: {t_ni_ms:.2f}ms")
            self.assertNotIn(secret, r_in)
            self.assertNotIn(secret, r_ni)
            self.assertIn("[REDACTED]", r_in)
            self.assertIn("[REDACTED]", r_ni)
            self.assertIn(inc.input_sha256, r_in)

    def test_b1_1_contextual_split_token_redaction_and_case_sensitivity(self) -> None:
        """
        Verify NormalisedInput.__repr__() and redact_credentials() handle mysql/psql/curl/ssh
        intervening flags without confusing -P (port) for -p (password) or leaking secrets.
        """
        secret = "B1AuditSecret!99"
        mysql_tokens = ("mysql", "-h", "db.internal", "-P", "3306", "-D", "app", "-A", "-p", secret)
        mysql_cmd = " ".join(mysql_tokens)
        m_inc = IncomingInput.from_text(mysql_cmd, session_id="b11-mysql")
        m_ni = NormalisedInput(
            raw_reference=m_inc,
            normalised_text=mysql_cmd,
            casefolded_text=mysql_cmd.casefold(),
            tokens=mysql_tokens,
            stripped_invisible_count=0,
            has_mixed_scripts=False,
            has_unclosed_quotes=False,
            has_base64_artifacts=False,
            has_hex_encoding=False,
            is_oversized=False,
        )
        rm_in = repr(m_inc)
        rm_ni = repr(m_ni)
        self.assertNotIn(secret, rm_in)
        self.assertNotIn(secret, rm_ni)
        self.assertNotIn(secret.casefold(), rm_ni)
        # Port 3306 under uppercase -P must NOT be falsely redacted as a password
        self.assertIn("-P 3306", rm_in)
        self.assertIn("'-P', '3306'", rm_ni)
        self.assertIn("'-p', '[REDACTED]'", rm_ni)

        # Verify mysql, psql, curl, ssh, sshpass, and URL credentials
        cred_cases = [
            "psql 'postgresql://dbuser:PgSecret99@db.internal:5432/prod'",
            "PGPASSWORD=PgEnvSecret99 psql -h db.internal -p 5432 -U postgres",
            "curl -s -L -k -u apiuser -p CurlSecret99 https://api.example.com/v1",
            "curl -H 'Authorization: Bearer BearerSecret99' https://api.example.com/v1",
            "sshpass -v -p SshSecret99 ssh -p 2222 admin@127.0.0.1",
            "ssh ssh://ops:SshUrlSecret99@bastion.internal",
            "git clone https://dev:GitPatSecret99@git.example.com/repo.git",
        ]
        for idx, cmd in enumerate(cred_cases):
            toks = tuple(cmd.split())
            inc = IncomingInput.from_text(cmd, session_id=f"b11-cred-{idx}")
            ni = NormalisedInput(
                raw_reference=inc,
                normalised_text=cmd,
                casefolded_text=cmd.casefold(),
                tokens=toks,
                stripped_invisible_count=0,
                has_mixed_scripts=False,
                has_unclosed_quotes=False,
                has_base64_artifacts=False,
                has_hex_encoding=False,
                is_oversized=False,
            )
            r_in = repr(inc)
            r_ni = repr(ni)
            for leaked in ("PgSecret99", "PgEnvSecret99", "CurlSecret99", "BearerSecret99", "SshSecret99", "SshUrlSecret99", "GitPatSecret99"):
                self.assertNotIn(leaked, r_in)
                self.assertNotIn(leaked, r_ni)
                self.assertNotIn(leaked.casefold(), r_ni)

        # Benign port flags in psql and ssh must NOT be treated as passwords
        self.assertEqual(
            redact_credentials("psql -h db -p 5432 -U postgres"),
            "psql -h db -p 5432 -U postgres",
        )
        self.assertEqual(
            redact_credentials("ssh -p 2222 admin@127.0.0.1"),
            "ssh -p 2222 admin@127.0.0.1",
        )

        # Beginning, middle, and end (inside 256-char preview) on 1 MB inputs
        for pos_lbl, large_cmd in (
            ("begin", f"mysql -h db -P 3306 -p {secret} " + ("A" * (1024 * 1024))),
            ("mid", f"echo {'m' * 95} && mysql -P 3306 -D db -p {secret} " + ("A" * (1024 * 1024))),
            ("end_preview", f"echo {'e' * 215} && mysql -p {secret} " + ("A" * (1024 * 1024))),
        ):
            inc = IncomingInput.from_text(large_cmd, session_id=f"b11-1mb-{pos_lbl}")
            ni = NormalisedInput(
                raw_reference=inc,
                normalised_text=large_cmd,
                casefolded_text=large_cmd.casefold(),
                tokens=tuple(large_cmd[:300].split()),
                stripped_invisible_count=0,
                has_mixed_scripts=False,
                has_unclosed_quotes=False,
                has_base64_artifacts=False,
                has_hex_encoding=False,
                is_oversized=True,
            )
            self.assertNotIn(secret, repr(inc), pos_lbl)
            self.assertNotIn(secret, repr(ni), pos_lbl)
            self.assertNotIn(secret.casefold(), repr(ni), pos_lbl)


if __name__ == "__main__":
    unittest.main()
