"""
Detection & Explainability module.

Performs multi-layer prompt-injection detection and generates transparent,
interpretable attribution/scoring for honeypot security telemetry.
"""

from app.detection.classifier import (
    BaseClassifier,
    OfflineLogisticRegressionClassifier,
)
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
from app.detection.normalizer import InputNormalizer
from app.detection.pipeline import (
    DetectionPipeline,
    InMemoryEventStore,
    get_default_event_store,
    get_default_pipeline,
    reset_default_event_store,
    reset_default_pipeline,
)
from app.detection.policy import (
    DEFAULT_BLOCK_THRESHOLD,
    DEFAULT_ESCALATE_THRESHOLD,
    DEFAULT_FLAG_THRESHOLD,
    PolicyEngine,
)
from app.detection.rules.engine import RuleEngine
from app.detection.scoring import (
    DEFAULT_CREDENTIAL_WEIGHTS,
    DEFAULT_PROMPT_INJECTION_WEIGHTS,
    RiskScorer,
)

__all__ = [
    "BaseClassifier",
    "DEFAULT_BLOCK_THRESHOLD",
    "DEFAULT_CREDENTIAL_WEIGHTS",
    "DEFAULT_ESCALATE_THRESHOLD",
    "DEFAULT_FLAG_THRESHOLD",
    "DEFAULT_PROMPT_INJECTION_WEIGHTS",
    "DetectionCategory",
    "DetectionEvent",
    "DetectionPipeline",
    "InMemoryEventStore",
    "IncomingInput",
    "InputNormalizer",
    "MLClassification",
    "NormalisedInput",
    "OfflineLogisticRegressionClassifier",
    "PolicyAction",
    "PolicyDecision",
    "PolicyEngine",
    "RiskAssessment",
    "RiskScorer",
    "RuleEngine",
    "RuleMatch",
    "RuleSeverity",
    "get_default_event_store",
    "get_default_pipeline",
    "redact_credentials",
    "reset_default_event_store",
    "reset_default_pipeline",
]
