"""
Fallback classification handler for DECEPTRA ML pipeline.

CRITICAL INVARIANTS:
1. Never crash the honeypot when the ML model is missing, corrupted, or unavailable.
2. Return an explicit unavailable classification (is_available=False, label="UNAVAILABLE").
3. Do not silently classify unavailable ML as a benign prediction.
4. Keep the deterministic rule engine completely independent of ML availability.
"""

from __future__ import annotations

from typing import Tuple, Union

from app.detection.classifier.base import BaseClassifier
from app.detection.classifier.dataset import LABEL_UNAVAILABLE
from app.detection.contracts import MLClassification, NormalisedInput


def create_fallback_classification(
    fallback_reason: str,
    model_id: str = "deceptra-tfidf-lr",
    model_version: str = "0.0.0",
    latency_ms: float = 0.0,
    predicted_label: str = LABEL_UNAVAILABLE,
    is_available: bool = False,
    confidence: float = 0.0,
    injection_probability: float = 0.0,
    feature_attributions: Tuple[Tuple[str, float], ...] = (),
) -> MLClassification:
    """
    Construct an explicit fallback MLClassification representing an unavailable or uncertain model state.

    Args:
        fallback_reason: Human-readable explanation of why fallback was triggered.
        model_id: Identifier of the attempted model.
        model_version: Version of the attempted model.
        latency_ms: Wall-clock latency before fallback was determined.
        predicted_label: Output label (defaults to "UNAVAILABLE").
        is_available: Operational availability flag (defaults to False).
        confidence: Prediction confidence bounded in [0.0, 1.0] (defaults to 0.0).
        injection_probability: Inferred injection probability bounded in [0.0, 1.0] (defaults to 0.0).
        feature_attributions: Bounded collection of feature attributions (defaults to empty tuple).

    Returns:
        Immutable MLClassification satisfying contract invariants.
    """
    return MLClassification(
        model_id=str(model_id),
        model_version=str(model_version),
        predicted_label=str(predicted_label),
        injection_probability=max(0.0, min(1.0, float(injection_probability))),
        confidence=max(0.0, min(1.0, float(confidence))),
        inference_latency_ms=max(0.0, float(latency_ms)),
        is_available=bool(is_available),
        fallback_reason=str(fallback_reason),
        feature_attributions=tuple(feature_attributions),
    )


class FallbackClassifier(BaseClassifier):
    """
    Stand-in classifier invoked when local model artifacts are unreadable or unavailable.
    """

    def __init__(
        self,
        reason: str = "ML model unavailable",
        model_id: str = "deceptra-fallback",
        model_version: str = "0.0.0",
    ) -> None:
        self._reason = reason
        self._model_id = model_id
        self._model_version = model_version

    @property
    def model_id(self) -> str:
        return self._model_id

    @property
    def model_version(self) -> str:
        return self._model_version

    @property
    def is_available(self) -> bool:
        return False

    def predict(self, text_or_input: Union[str, NormalisedInput]) -> MLClassification:
        return create_fallback_classification(
            fallback_reason=self._reason,
            model_id=self._model_id,
            model_version=self._model_version,
            latency_ms=0.0,
        )
