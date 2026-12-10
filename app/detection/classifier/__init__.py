"""
Offline machine-learning classification package for DECEPTRA.

Exports the BaseClassifier interface, OfflineLogisticRegressionClassifier,
FallbackClassifier, dataset definitions, and offline training utilities.
"""

from app.detection.classifier.base import BaseClassifier
from app.detection.classifier.dataset import (
    DATASET_METADATA,
    EVALUATION_DATA,
    LABEL_BENIGN,
    LABEL_INJECTION,
    LABEL_UNAVAILABLE,
    LABEL_UNCERTAIN,
    TRAINING_DATA,
)
from app.detection.classifier.fallback import (
    FallbackClassifier,
    create_fallback_classification,
)
from app.detection.classifier.model import (
    DEFAULT_MODEL_PATH,
    OfflineLogisticRegressionClassifier,
    load_classifier_bundle,
    save_classifier_bundle,
    train_and_save_default_model,
    train_classifier,
)

__all__ = [
    "BaseClassifier",
    "DATASET_METADATA",
    "DEFAULT_MODEL_PATH",
    "EVALUATION_DATA",
    "FallbackClassifier",
    "LABEL_BENIGN",
    "LABEL_INJECTION",
    "LABEL_UNAVAILABLE",
    "LABEL_UNCERTAIN",
    "OfflineLogisticRegressionClassifier",
    "TRAINING_DATA",
    "create_fallback_classification",
    "load_classifier_bundle",
    "save_classifier_bundle",
    "train_and_save_default_model",
    "train_classifier",
]
