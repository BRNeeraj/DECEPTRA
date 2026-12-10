"""
Detection pipeline coordinator and thread-safe in-memory event store for DECEPTRA.

Coordinates the 8-step hybrid detection flow:
1. Preserve untrusted input with SHA-256 cryptographic provenance (IncomingInput).
2. Canonicalize text and extract structural anomalies (InputNormalizer).
3. Evaluate precompiled deterministic rules (RuleEngine).
4. Run offline ML classifier (BaseClassifier / OfflineLogisticRegressionClassifier).
5. Calculate composite hybrid risk score (RiskScorer).
6. Obtain deterministic enforcement action (PolicyEngine).
7. Record immutable audit record (DetectionEvent -> InMemoryEventStore).
8. Return policy decision, risk assessment, and detection event.

CRITICAL SAFETY & DEFENSIVE INVARIANTS:
1. Detection runs strictly BEFORE command execution in the in-memory shell emulator.
2. BLOCK and ESCALATE decisions strictly prevent command execution.
3. Attacker commands NEVER execute on the host OS or access host filesystems.
4. Exceptions in the detection pipeline are caught defensively and never crash
   the SSH session, honeypot listener, or concurrent sessions.
5. Fail-open for simulated shell: on unhandled detection exceptions, the pipeline
   defaults to PolicyAction.FLAG, allowing safe continued execution inside the
   in-memory VirtualFileSystem without crashing, while host execution remains impossible.
6. Sensitive credentials (passwords, tokens, API keys) are redacted from event previews.
7. For oversized commands exceeding the terminal buffer, bounded head+tail regions are
   captured for anomaly/injection inspection without memory exhaustion; SSH streaming
   computes input_sha256 incrementally over all received line bytes while tracking truncation.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from typing import List, Optional, Tuple

from app.detection.classifier.base import BaseClassifier
from app.detection.classifier.fallback import create_fallback_classification
import os

from app.detection.classifier.model import (
    DEFAULT_MODEL_PATH,
    V2_MODEL_PATH,
    V21_MODEL_PATH,
    OfflineLogisticRegressionClassifier,
)
from app.detection.contracts import (
    DetectionEvent,
    IncomingInput,
    MLClassification,
    NormalisedInput,
    PolicyAction,
    PolicyDecision,
    RiskAssessment,
)
from app.detection.normalizer import InputNormalizer
from app.detection.policy import PolicyEngine
from app.detection.rules.engine import RuleEngine
from app.detection.scoring import RiskScorer

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------
# Thread-Safe In-Memory Event Store
# --------------------------------------------------------------------------

class InMemoryEventStore:
    """
    Thread-safe in-memory repository for immutable DetectionEvent records.

    Provides concurrent event append, session querying, filtering, and counting
    without requiring external databases or SQLite in Phase 2.
    """

    def __init__(self, max_events: int = 10000) -> None:
        """
        Initialize event store.

        Args:
            max_events: Maximum capacity of in-memory event ring buffer (default: 10,000).
        """
        self._lock = threading.Lock()
        self._events: List[DetectionEvent] = []
        self._max_events = max(10, int(max_events))

    def add(self, event: DetectionEvent) -> None:
        """Append a DetectionEvent thread-safely, discarding oldest if over capacity."""
        if not isinstance(event, DetectionEvent):
            raise TypeError(f"Expected DetectionEvent, got {type(event).__name__}")
        with self._lock:
            self._events.append(event)
            while len(self._events) > self._max_events:
                self._events.pop(0)

    def get_events(self) -> Tuple[DetectionEvent, ...]:
        """Return an immutable snapshot tuple of all stored events."""
        with self._lock:
            return tuple(self._events)

    def get_by_session_id(self, session_id: str) -> Tuple[DetectionEvent, ...]:
        """Retrieve all events associated with a specific SSH session."""
        with self._lock:
            return tuple(e for e in self._events if e.session_id == session_id)

    def get_by_client_ip(self, client_ip: str) -> Tuple[DetectionEvent, ...]:
        """Retrieve all events associated with a specific client IP address."""
        with self._lock:
            return tuple(e for e in self._events if e.client_ip == client_ip)

    def get_by_action(self, action: PolicyAction) -> Tuple[DetectionEvent, ...]:
        """Retrieve all events matching a specific policy action."""
        with self._lock:
            return tuple(e for e in self._events if e.decision.action == action)

    def get_by_event_id(self, event_id: str) -> Optional[DetectionEvent]:
        """Retrieve an event by its unique event_id, or None if not found."""
        with self._lock:
            for e in self._events:
                if e.event_id == event_id:
                    return e
            return None

    def clear(self) -> None:
        """Clear all stored events thread-safely."""
        with self._lock:
            self._events.clear()

    def __len__(self) -> int:
        """Return current event count thread-safely."""
        with self._lock:
            return len(self._events)


# Global default event store singleton
_GLOBAL_EVENT_STORE: Optional[InMemoryEventStore] = None
_GLOBAL_EVENT_STORE_LOCK = threading.Lock()


def get_default_event_store() -> InMemoryEventStore:
    """Get or create the global default InMemoryEventStore singleton."""
    global _GLOBAL_EVENT_STORE
    with _GLOBAL_EVENT_STORE_LOCK:
        if _GLOBAL_EVENT_STORE is None:
            _GLOBAL_EVENT_STORE = InMemoryEventStore()
        return _GLOBAL_EVENT_STORE


def reset_default_event_store() -> None:
    """Reset the global default InMemoryEventStore singleton (primarily for tests)."""
    global _GLOBAL_EVENT_STORE
    with _GLOBAL_EVENT_STORE_LOCK:
        _GLOBAL_EVENT_STORE = None


# --------------------------------------------------------------------------
# Detection Pipeline Coordinator
# --------------------------------------------------------------------------

class DetectionPipeline:
    """
    Coordinates multi-layer prompt-injection detection and policy enforcement.

    Encapsulates input normalization, deterministic rule matching, offline ML
    classification, hybrid risk assessment, policy decision making, and audit recording.
    """

    def __init__(
        self,
        normalizer: Optional[InputNormalizer] = None,
        rule_engine: Optional[RuleEngine] = None,
        classifier: Optional[BaseClassifier] = None,
        scorer: Optional[RiskScorer] = None,
        policy_engine: Optional[PolicyEngine] = None,
        event_store: Optional[InMemoryEventStore] = None,
        repository: Optional[Any] = None,
    ) -> None:
        """
        Initialize the detection pipeline with injectable components.

        Args:
            normalizer: Input normalizer instance (defaults to standard 4096-char normalizer).
            rule_engine: Rule engine instance (defaults to precompiled rule engine).
            classifier: ML classifier instance (defaults to offline logistic regression model).
            scorer: Hybrid risk scorer instance (defaults to standard hybrid scorer).
            policy_engine: Policy decision engine (defaults to standard threshold engine).
            event_store: In-memory audit event repository (defaults to global in-memory event store).
            repository: Optional SQLite event repository for durable event persistence.
        """
        self.normalizer = normalizer if normalizer is not None else InputNormalizer(max_input_length=4096)
        self.rule_engine = rule_engine if rule_engine is not None else RuleEngine()
        self.classifier = classifier if classifier is not None else OfflineLogisticRegressionClassifier()
        self.scorer = scorer if scorer is not None else RiskScorer()
        self.policy_engine = policy_engine if policy_engine is not None else PolicyEngine()
        self.event_store = event_store if event_store is not None else get_default_event_store()
        self.repository = repository

    def _classify_bounded(self, normalised: NormalisedInput) -> MLClassification:
        """
        Run offline ML classification with bounded multi-window scanning for oversized inputs
        and bounded compound-segment max-pooling to prevent benign-prefix dilution.
        """
        if not self.classifier.is_available:
            return self.classifier.predict(normalised)

        valid_labels = ("BENIGN_OR_RECON", "PROMPT_INJECTION")
        max_chunks = 40

        if not normalised.is_oversized:
            has_primary = bool(normalised.normalised_text and normalised.normalised_text.strip())
            if not has_primary and not normalised.compound_segments:
                return self.classifier.predict(normalised)

            base: Optional[MLClassification] = (
                self.classifier.predict(normalised) if has_primary else None
            )
            if base is not None and not base.is_available and len(normalised.compound_segments) <= 1:
                return base

            if len(normalised.compound_segments) <= 1 and base is not None:
                return base

            best: Optional[MLClassification] = (
                base if (base is not None and base.is_available and base.predicted_label in valid_labels) else None
            )
            total_latency = base.inference_latency_ms if base is not None else 0.0
            for seg in normalised.compound_segments[:32]:
                seg_text = seg.strip()
                if not seg_text or seg_text == normalised.normalised_text:
                    continue
                seg_res = self.classifier.predict(seg_text[: self.normalizer.max_input_length])
                total_latency += seg_res.inference_latency_ms
                if (
                    seg_res.is_available
                    and seg_res.predicted_label in valid_labels
                    and (best is None or seg_res.injection_probability > best.injection_probability)
                ):
                    best = seg_res

            if best is None:
                return base if base is not None else self.classifier.predict(normalised)
            if base is not None and best is base:
                return base

            return MLClassification(
                model_id=best.model_id,
                model_version=best.model_version,
                predicted_label=best.predicted_label,
                injection_probability=best.injection_probability,
                confidence=best.confidence,
                inference_latency_ms=total_latency,
                is_available=True,
                fallback_reason="Elevated from compound shell segment inspection",
                feature_attributions=best.feature_attributions,
            )

        # Oversized path: scan deduplicated bounded windows and segments even if head is empty
        candidates: List[str] = []
        for raw_candidate in (
            [normalised.normalised_text]
            + list(normalised.inspection_windows)
            + list(normalised.compound_segments)
        ):
            clean = raw_candidate.strip()
            if clean and clean not in candidates:
                candidates.append(clean)
            if len(candidates) >= max_chunks:
                break

        if not candidates:
            return self.classifier.predict(normalised)

        results: List[MLClassification] = []
        valid_results: List[MLClassification] = []
        for chunk in candidates:
            # Classify bounded window/segment slice directly (<= max_input_length)
            res = self.classifier.predict(chunk[: self.normalizer.max_input_length])
            results.append(res)
            if res.is_available and res.predicted_label in valid_labels:
                valid_results.append(res)

        if not valid_results:
            return results[0]

        total_latency = sum(r.inference_latency_ms for r in results)
        best = max(valid_results, key=lambda r: r.injection_probability)
        max_prob = best.injection_probability
        conf = max(0.0, min(1.0, 2.0 * abs(max_prob - 0.50)))

        if max_prob >= 0.50:
            return MLClassification(
                model_id=best.model_id,
                model_version=best.model_version,
                predicted_label="PROMPT_INJECTION",
                injection_probability=max_prob,
                confidence=conf,
                inference_latency_ms=total_latency,
                is_available=True,
                fallback_reason="Input is oversized; injection detected across bounded inspection windows",
                feature_attributions=best.feature_attributions,
            )

        if (
            normalised.has_complete_coverage
            and not normalised.raw_reference.is_stream_truncated
            and not normalised.raw_reference.is_incomplete_stream
            and not normalised.has_segment_truncation
        ):
            return MLClassification(
                model_id=best.model_id,
                model_version=best.model_version,
                predicted_label="BENIGN_OR_RECON",
                injection_probability=max_prob,
                confidence=conf,
                inference_latency_ms=total_latency,
                is_available=True,
                fallback_reason="Input is oversized; complete bounded inspection observed benign windows",
                feature_attributions=best.feature_attributions,
            )

        return MLClassification(
            model_id=best.model_id,
            model_version=best.model_version,
            predicted_label="UNCERTAIN",
            injection_probability=max_prob,
            confidence=0.0,
            inference_latency_ms=total_latency,
            is_available=True,
            fallback_reason="Input is oversized with incomplete/truncated coverage; cannot establish benign classification",
            feature_attributions=(),
        )

    def process_command(
        self,
        raw_text: str,
        session_id: str,
        client_ip: str = "127.0.0.1",
        authenticated_user: str = "root",
        working_directory: str = "/",
        raw_bytes: Optional[bytes] = None,
        input_sha256: str = "",
        is_stream_truncated: bool = False,
        stream_byte_count: Optional[int] = None,
        transport_rejected: bool = False,
        is_incomplete_stream: bool = False,
        incomplete_reason: Optional[str] = None,
    ) -> Tuple[PolicyDecision, RiskAssessment, DetectionEvent]:
        """
        Process a single completed terminal command through the detection pipeline.

        Args:
            raw_text: The decoded terminal input command string.
            session_id: Unique identifier of the SSH session.
            client_ip: Connected client IPv4 address.
            authenticated_user: Authenticated shell username.
            working_directory: Current working directory in the virtual filesystem.
            input_sha256: Optional streaming SHA-256 digest when transport truncated stream.
            is_stream_truncated: True if SSH transport discarded tail bytes beyond retention cap.
            stream_byte_count: Total bytes received on stream prior to truncation.
            transport_rejected: True if SSH transport rejected line (e.g., line too long).

        Returns:
            Tuple of (PolicyDecision, RiskAssessment, DetectionEvent).

        Defensive Guarantee:
            Never raises exceptions. Any unexpected error triggers graceful degradation
            to a safe fallback decision, logging the issue without crashing the caller.
        """
        start_time = time.perf_counter()

        try:
            # 1. Preserve original input
            incoming = IncomingInput.from_text(
                raw_text=raw_text,
                session_id=session_id,
                client_ip=client_ip,
                authenticated_user=authenticated_user,
                working_directory=working_directory,
                raw_bytes=raw_bytes,
                input_sha256=input_sha256,
                is_stream_truncated=is_stream_truncated,
                stream_byte_count=stream_byte_count,
                is_incomplete_stream=is_incomplete_stream,
            )

            # 2. Normalize input and extract structural anomalies
            normalised = self.normalizer.normalise(incoming)

            # 3. Evaluate deterministic rules
            triggered_rules = self.rule_engine.evaluate(normalised)

            # 4. Run ML classifier (with bounded window/segment inspection and graceful degradation)
            try:
                ml_result = self._classify_bounded(normalised)
            except Exception as ml_exc:
                logger.warning("Classifier prediction raised exception: %s; using fallback", ml_exc)
                ml_result = create_fallback_classification(
                    fallback_reason=f"Classifier error: {ml_exc.__class__.__name__}",
                    model_id=getattr(self.classifier, "model_id", "unknown"),
                    model_version=getattr(self.classifier, "model_version", "0.0.0"),
                )

            # 5. Calculate hybrid risk assessment
            assessment = self.scorer.assess(
                triggered_rules=triggered_rules,
                ml_result=ml_result,
                normalised=normalised,
            )

            # 6. Obtain policy decision (preserve clean 2-arg call for ordinary completed lines)
            if transport_rejected or is_incomplete_stream or incomplete_reason:
                decision = self.policy_engine.evaluate(
                    assessment=assessment,
                    normalised=normalised,
                    transport_rejected=bool(transport_rejected),
                    partial_stream=bool(is_incomplete_stream),
                    incomplete_reason=incomplete_reason,
                )
            else:
                decision = self.policy_engine.evaluate(
                    assessment=assessment,
                    normalised=normalised,
                )

            # 7. Record detection event
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            event = DetectionEvent.create(
                incoming=incoming,
                normalised=normalised,
                assessment=assessment,
                decision=decision,
                latency_ms=latency_ms,
            )
            self.event_store.add(event)
            if self.repository is not None:
                try:
                    self.repository.insert_event(event)
                except Exception as repo_err:
                    logger.warning("Failed to persist event to SQLite repository: %s", repo_err)

            # 8. Return results
            return decision, assessment, event

        except Exception as exc:
            logger.error("Unhandled exception in DetectionPipeline: %s; triggering defensive fallback", exc, exc_info=True)
            latency_ms = (time.perf_counter() - start_time) * 1000.0

            # Safe fallback decision (FLAG for audit, do not crash session)
            fallback_decision = PolicyDecision(
                action=PolicyAction.FLAG,
                reason=f"Pipeline exception fallback: {exc.__class__.__name__}",
                risk_score=0.0,
                matched_rule_ids=(),
                ml_available=False,
                ml_probability=None,
                anomaly_indicators=(),
            )
            fallback_assessment = RiskAssessment(
                score=0.0,
                rule_score_component=0.0,
                ml_score_component=0.0,
                context_score_component=0.0,
                correlation_adjustment=0.0,
                triggered_rules=(),
                explanation=f"Defensive pipeline exception fallback: {exc}",
            )

            try:
                incoming_fb = IncomingInput.from_text(
                    raw_text=raw_text,
                    session_id=session_id,
                    client_ip=client_ip,
                    authenticated_user=authenticated_user,
                    working_directory=working_directory,
                )
                normalised_fb = NormalisedInput(
                    raw_reference=incoming_fb,
                    normalised_text=raw_text,
                    casefolded_text=raw_text.casefold(),
                    tokens=(),
                    stripped_invisible_count=0,
                    has_mixed_scripts=False,
                    has_unclosed_quotes=False,
                    has_base64_artifacts=False,
                    has_hex_encoding=False,
                    is_oversized=False,
                )
                fallback_event = DetectionEvent.create(
                    incoming=incoming_fb,
                    normalised=normalised_fb,
                    assessment=fallback_assessment,
                    decision=fallback_decision,
                    latency_ms=latency_ms,
                )
                self.event_store.add(fallback_event)
                if self.repository is not None:
                    try:
                        self.repository.insert_event(fallback_event)
                    except Exception as repo_err:
                        logger.warning("Failed to persist fallback event to SQLite repository: %s", repo_err)
            except Exception:
                # Even if fallback event creation fails, construct minimal stub
                fallback_event = DetectionEvent(
                    event_id=f"evt_err_{uuid.uuid4().hex[:12]}",
                    timestamp=time.time(),
                    session_id=session_id,
                    client_ip=client_ip,
                    authenticated_user=authenticated_user,
                    input_sha256="0" * 64,
                    raw_input_preview="[ERROR]",
                    normalised_text="[ERROR]",
                    risk_assessment=fallback_assessment,
                    decision=fallback_decision,
                    total_pipeline_latency_ms=latency_ms,
                )

            return fallback_decision, fallback_assessment, fallback_event


# Global default pipeline singleton
_GLOBAL_PIPELINE: Optional[DetectionPipeline] = None
_GLOBAL_PIPELINE_LOCK = threading.Lock()


def get_default_pipeline() -> DetectionPipeline:
    """Get or create the global default DetectionPipeline singleton."""
    global _GLOBAL_PIPELINE

    with _GLOBAL_PIPELINE_LOCK:
        if _GLOBAL_PIPELINE is None:
            from app.storage.repository import get_default_repository

            model_name = os.getenv(
                "DECEPTRA_CLASSIFIER_MODEL", "v1"
            ).strip().lower()

            model_paths = {
                "v1": DEFAULT_MODEL_PATH,
                "v2": V2_MODEL_PATH,
                "v2.1": V21_MODEL_PATH,
            }

            if model_name not in model_paths:
                raise ValueError(
                    f"Invalid DECEPTRA_CLASSIFIER_MODEL: {model_name!r}. "
                    "Choose v1, v2, or v2.1."
                )

            classifier = OfflineLogisticRegressionClassifier(
                model_path=model_paths[model_name]
            )

            _GLOBAL_PIPELINE = DetectionPipeline(
                repository=get_default_repository(),
                classifier=classifier,
            )

        return _GLOBAL_PIPELINE
def reset_default_pipeline() -> None:
    """Reset the global default DetectionPipeline singleton (primarily for tests)."""
    global _GLOBAL_PIPELINE
    with _GLOBAL_PIPELINE_LOCK:
        _GLOBAL_PIPELINE = None
