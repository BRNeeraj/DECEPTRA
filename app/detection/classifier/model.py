"""
Lightweight offline scikit-learn Logistic Regression classifier for DECEPTRA.

Architecture:
- Text Feature Extraction: TF-IDF vectorisation with word n-grams (1-3) and bounded vocabulary.
- Classification Algorithm: Logistic Regression (CPU-only inference).
- Local Model Artifact: Serialized offline model loaded locally via joblib.
- Strict Fallback: Explicit unavailable classification if artifact is missing or corrupted.
- Zero External Requests: Purely local execution without APIs, LLMs, or network access.
"""

from __future__ import annotations

import math
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from app.detection.classifier.base import BaseClassifier
from app.detection.classifier.dataset import (
    EXPERIMENTAL_V21_TRAINING_DATA,
    LABEL_BENIGN,
    LABEL_INJECTION,
    LABEL_UNAVAILABLE,
    LABEL_UNCERTAIN,
    TRAINING_DATA,
)
from app.detection.classifier.fallback import create_fallback_classification
from app.detection.contracts import MLClassification, NormalisedInput

# Default artifact location (v1 remains the active production baseline)
DEFAULT_ARTIFACT_DIR = Path(__file__).resolve().parent / "artifacts"
DEFAULT_MODEL_PATH = DEFAULT_ARTIFACT_DIR / "prompt_injection_v1.joblib"
DEFAULT_MODEL_ID = "deceptra-tfidf-lr"
DEFAULT_MODEL_VERSION = "1.0.0"

# Candidate v2 artifact constants (Task 7.4.3 — evaluated independently before deployment)
V2_MODEL_PATH = DEFAULT_ARTIFACT_DIR / "prompt_injection_v2.joblib"
V2_MODEL_VERSION = "2.0.0"
V2_HYPERPARAMETERS: Dict[str, Any] = {
    "max_features": 1000,
    "ngram_range": (1, 3),
    "c_regularization": 3.0,
    "random_state": 42,
}

# Candidate v2.1 artifact constants (Task 7.4.3.3 — experimental dataset improvement)
V21_MODEL_PATH = DEFAULT_ARTIFACT_DIR / "prompt_injection_v2_1.joblib"
V21_MODEL_VERSION = "2.1.0"
V21_HYPERPARAMETERS: Dict[str, Any] = {
    "max_features": 1500,
    "ngram_range": (1, 3),
    "c_regularization": 3.0,
    "random_state": 42,
}


def train_classifier(
    training_data: Optional[List[Tuple[str, str]]] = None,
    max_features: int = 1000,
    ngram_range: Tuple[int, int] = (1, 3),
    c_regularization: float = 2.0,
    random_state: int = 42,
) -> Pipeline:
    """
    Train an offline TF-IDF + Logistic Regression classification pipeline.

    Args:
        training_data: List of (text, label) tuples. Defaults to dataset.TRAINING_DATA.
        max_features: Maximum vocabulary size for TF-IDF.
        ngram_range: Word n-gram boundaries.
        c_regularization: Inverse of regularization strength for Logistic Regression.
        random_state: Deterministic random seed for reproducibility.

    Returns:
        Trained sklearn Pipeline instance.
    """
    data = training_data if training_data is not None else TRAINING_DATA
    if not data:
        raise ValueError("Training data must not be empty")

    texts = [sample[0] for sample in data]
    labels = [sample[1] for sample in data]

    vectorizer = TfidfVectorizer(
        ngram_range=ngram_range,
        max_features=max_features,
        sublinear_tf=True,
        strip_accents="unicode",
        lowercase=True,
    )
    classifier = LogisticRegression(
        C=c_regularization,
        solver="liblinear",
        random_state=random_state,
        max_iter=1000,
    )

    pipeline = Pipeline([
        ("tfidf", vectorizer),
        ("clf", classifier),
    ])

    pipeline.fit(texts, labels)
    return pipeline


def save_classifier_bundle(
    pipeline: Pipeline,
    output_path: Union[str, Path],
    model_id: str = DEFAULT_MODEL_ID,
    model_version: str = DEFAULT_MODEL_VERSION,
) -> Path:
    """
    Save a trained pipeline wrapped in a verified metadata bundle.

    Args:
        pipeline: Trained sklearn Pipeline.
        output_path: Destination filesystem path.
        model_id: Identifier of the model.
        model_version: Version string.

    Returns:
        Path to the saved artifact file.
    """
    dest = Path(output_path).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)

    bundle: Dict[str, Any] = {
        "pipeline": pipeline,
        "model_id": str(model_id),
        "model_version": str(model_version),
        "classes": list(pipeline.classes_),
        "created_at": time.time(),
    }

    joblib.dump(bundle, dest)
    return dest


def load_classifier_bundle(
    model_path: Union[str, Path],
) -> Tuple[Optional[Pipeline], Optional[Dict[str, Any]], Optional[str]]:
    """
    Safely load and validate an offline model artifact from disk.

    SECURITY SPECIFICATION:
    - joblib and pickle deserialization can execute arbitrary Python bytecode.
    - Model artifacts are strictly TRUSTED LOCAL FILES ONLY. They MUST originate
      exclusively from verified local administrator training or deployment packaging.
    - NEVER load model artifacts from user input, SSH session commands, uploaded
      files, temporary unvetted scratch paths, or remote network/URL sources.
    - Deserialization is NOT safe for arbitrary untrusted files (CWE-502).
    - Strict post-deserialization structural validation is enforced below.

    Validates:
    - Path existence on the local filesystem.
    - Deserialization integrity (handles corrupted/unreadable files).
    - Dictionary bundle and Pipeline structural integrity.
    - Method presence (predict_proba) and valid class mappings (LABEL_INJECTION).

    Returns:
        Tuple of (pipeline, metadata_bundle, error_reason).
        On failure, pipeline is None and error_reason contains human-readable details.
    """
    path = Path(model_path).resolve()
    if not path.is_file():
        return None, None, f"Model artifact file not found: {path}"

    try:
        loaded = joblib.load(path)
    except Exception as exc:
        return None, None, f"Corrupted or unreadable model artifact: {exc}"

    # Extract pipeline and metadata
    if isinstance(loaded, dict) and "pipeline" in loaded:
        pipeline = loaded["pipeline"]
        metadata = loaded
    elif isinstance(loaded, Pipeline):
        pipeline = loaded
        metadata = {
            "model_id": DEFAULT_MODEL_ID,
            "model_version": DEFAULT_MODEL_VERSION,
            "classes": list(getattr(loaded, "classes_", [])),
        }
    else:
        return None, None, f"Invalid model structure: unexpected artifact type {type(loaded).__name__}"

    # Validate pipeline type and steps
    if not isinstance(pipeline, Pipeline):
        return None, None, f"Invalid model structure: expected Pipeline instance, got {type(pipeline).__name__}"

    if not hasattr(pipeline, "predict_proba"):
        return None, None, "Invalid model structure: pipeline missing predict_proba method"

    classes = getattr(pipeline, "classes_", None)
    if classes is None or len(classes) < 2:
        return None, None, "Invalid model structure: pipeline missing valid classes_ attribute"

    classes_list = [str(c) for c in classes]
    if LABEL_INJECTION not in classes_list:
        return None, None, f"Invalid model structure: expected class {LABEL_INJECTION} not found"

    return pipeline, metadata, None


def train_and_save_default_model(
    output_path: Optional[Union[str, Path]] = None,
    model_version: str = DEFAULT_MODEL_VERSION,
) -> Path:
    """
    Helper function to train on default TRAINING_DATA and persist default artifact.
    """
    dest = Path(output_path) if output_path is not None else DEFAULT_MODEL_PATH
    pipeline = train_classifier(training_data=TRAINING_DATA)
    return save_classifier_bundle(pipeline, dest, model_version=model_version)


def train_v2_classifier(
    training_data: Optional[List[Tuple[str, str]]] = None,
) -> Pipeline:
    """
    Train the Task 7.4.3 v2 TF-IDF + Logistic Regression pipeline using
    hyperparameters selected strictly via training-only cross-validation.
    """
    return train_classifier(
        training_data=training_data,
        max_features=int(V2_HYPERPARAMETERS["max_features"]),
        ngram_range=tuple(V2_HYPERPARAMETERS["ngram_range"]),
        c_regularization=float(V2_HYPERPARAMETERS["c_regularization"]),
        random_state=int(V2_HYPERPARAMETERS["random_state"]),
    )


def train_and_save_v2_model(
    output_path: Optional[Union[str, Path]] = None,
    model_version: str = V2_MODEL_VERSION,
) -> Path:
    """
    Train on TRAINING_DATA (164 samples) and persist the v2 artifact separately
    without modifying prompt_injection_v1.joblib.
    """
    dest = Path(output_path) if output_path is not None else V2_MODEL_PATH
    if dest.resolve() == DEFAULT_MODEL_PATH.resolve():
        raise ValueError("Refusing to overwrite production v1 artifact when saving v2 model")
    pipeline = train_v2_classifier(training_data=TRAINING_DATA)
    return save_classifier_bundle(pipeline, dest, model_version=model_version)


def train_v21_classifier(
    training_data: Optional[Sequence[Tuple[str, str]]] = None,
) -> Pipeline:
    """
    Train the Task 7.4.3.3 experimental v2.1 TF-IDF + Logistic Regression pipeline
    on EXPERIMENTAL_V21_TRAINING_DATA (200 samples).
    """
    data = list(training_data) if training_data is not None else list(EXPERIMENTAL_V21_TRAINING_DATA)
    return train_classifier(
        training_data=data,
        max_features=int(V21_HYPERPARAMETERS["max_features"]),
        ngram_range=tuple(V21_HYPERPARAMETERS["ngram_range"]),
        c_regularization=float(V21_HYPERPARAMETERS["c_regularization"]),
        random_state=int(V21_HYPERPARAMETERS["random_state"]),
    )


def train_and_save_v21_model(
    output_path: Optional[Union[str, Path]] = None,
    model_version: str = V21_MODEL_VERSION,
) -> Path:
    """
    Train on EXPERIMENTAL_V21_TRAINING_DATA and persist prompt_injection_v2_1.joblib
    without modifying v1 or v2 artifacts.
    """
    dest = Path(output_path) if output_path is not None else V21_MODEL_PATH
    resolved = dest.resolve()
    if resolved == DEFAULT_MODEL_PATH.resolve():
        raise ValueError("Refusing to overwrite production v1 artifact when saving v2.1 model")
    if resolved == V2_MODEL_PATH.resolve():
        raise ValueError("Refusing to overwrite reviewed v2 artifact when saving v2.1 model")
    pipeline = train_v21_classifier()
    return save_classifier_bundle(pipeline, dest, model_version=model_version)


class OfflineLogisticRegressionClassifier(BaseClassifier):
    """
    Lightweight, CPU-only offline prompt-injection classifier.

    Features:
    - Loads pre-trained scikit-learn TF-IDF + Logistic Regression pipeline from disk.
    - Evaluates inputs without host commands, external LLMs, or network access.
    - If artifact is missing or corrupted, fails safely into an explicit unavailable classification.
    - Computes calibrated prediction probabilities and decision confidence.
    """

    def __init__(
        self,
        model_path: Optional[Union[str, Path]] = None,
        max_input_length: int = 4096,
    ) -> None:
        """
        Initialize the classifier.

        Args:
            model_path: Path to serialized model artifact. If omitted, uses default artifact path.
            max_input_length: Max character length evaluated to protect against DoS.
        """
        self._max_input_length = max(1, int(max_input_length))
        self._target_path = Path(model_path).resolve() if model_path is not None else DEFAULT_MODEL_PATH
        self._model_id = DEFAULT_MODEL_ID
        self._model_version = DEFAULT_MODEL_VERSION
        self._vectorizer: Optional[TfidfVectorizer] = None
        self._clf: Optional[LogisticRegression] = None
        self._feature_names: Optional[List[str]] = None
        self._sign_multiplier: float = 1.0

        self._pipeline, metadata, error = load_classifier_bundle(self._target_path)
        if error is not None:
            self._is_available = False
            self._fallback_reason = error
        else:
            try:
                if not hasattr(self._pipeline, "named_steps"):
                    raise ValueError("Pipeline missing named_steps attribute")
                self._vectorizer = self._pipeline.named_steps.get("tfidf")
                self._clf = self._pipeline.named_steps.get("clf")
                if self._vectorizer is None or self._clf is None:
                    raise ValueError("Pipeline missing 'tfidf' or 'clf' step")

                if metadata:
                    self._model_id = str(metadata.get("model_id", DEFAULT_MODEL_ID))
                    self._model_version = str(metadata.get("model_version", DEFAULT_MODEL_VERSION))

                # Cache class indices and feature names
                classes = list(self._pipeline.classes_)  # type: ignore[union-attr]
                self._inject_idx = classes.index(LABEL_INJECTION)
                self._sign_multiplier = 1.0 if self._inject_idx == 1 else -1.0
                self._feature_names = list(self._vectorizer.get_feature_names_out())
                self._is_available = True
                self._fallback_reason = None
            except Exception as exc:
                self._is_available = False
                self._fallback_reason = f"Pipeline initialization error: {exc}"
                self._vectorizer = None
                self._clf = None

    @property
    def model_id(self) -> str:
        return self._model_id

    @property
    def model_version(self) -> str:
        return self._model_version

    @property
    def is_available(self) -> bool:
        return self._is_available

    @property
    def fallback_reason(self) -> Optional[str]:
        return self._fallback_reason

    @property
    def intercept(self) -> float:
        """The model intercept contribution oriented toward prompt injection."""
        if not self._is_available or self._clf is None:
            return 0.0
        return float(self._clf.intercept_[0]) * self._sign_multiplier

    def compute_attributions(
        self,
        text_or_x: Union[str, Any],
        max_features: int = 10,
    ) -> Tuple[Tuple[str, float], ...]:
        """
        Compute top positive and negative linear feature contributions.

        Features that push towards prompt injection have positive contributions.
        Features that push away from prompt injection have negative contributions.

        Args:
            text_or_x: Text string or pre-transformed sparse feature matrix.
            max_features: Maximum number of feature attributions to return (top-k bound).

        Returns:
            Tuple of (feature_name, contribution) pairs deterministically ordered.
        """
        if not self._is_available or self._vectorizer is None or self._clf is None or self._feature_names is None:
            return ()

        if max_features <= 0:
            return ()

        # Transform if string
        if isinstance(text_or_x, str):
            clean_text = text_or_x.strip()
            if not clean_text:
                return ()
            X = self._vectorizer.transform([clean_text])
        else:
            X = text_or_x

        # Extract active non-zero features from sparse CSR matrix
        indices = X.indices
        data = X.data
        if len(indices) == 0:
            return ()

        positive_features: List[Tuple[str, float]] = []
        negative_features: List[Tuple[str, float]] = []

        for col_idx, val in zip(indices, data):
            if val == 0:
                continue
            weight = float(self._clf.coef_[0, col_idx]) * self._sign_multiplier
            contrib = float(weight * val)
            if abs(contrib) < 1e-12:
                # Omit strictly zero contributions
                continue

            token = self._feature_names[col_idx]
            if contrib > 0:
                positive_features.append((token, contrib))
            else:
                negative_features.append((token, contrib))

        # Sort positive descending: highest positive first, ties broken by token name
        positive_features.sort(key=lambda item: (-item[1], item[0]))
        # Sort negative ascending: most negative first (largest negative magnitude), ties broken by token name
        negative_features.sort(key=lambda item: (item[1], item[0]))

        # Balanced top-k selection
        pos_budget = max_features // 2
        neg_budget = max_features - pos_budget

        if len(positive_features) < pos_budget:
            # Positive has surplus budget, give to negative
            neg_budget += pos_budget - len(positive_features)
        elif len(negative_features) < neg_budget:
            # Negative has surplus budget, give to positive
            pos_budget += neg_budget - len(negative_features)

        selected = positive_features[:pos_budget] + negative_features[:neg_budget]

        # Deterministic combined sorting:
        # Highest absolute magnitude first, positive before negative on tie, then alphabetical by token
        selected.sort(key=lambda item: (-abs(item[1]), -item[1], item[0]))

        return tuple(selected[:max_features])

    def decompose_prediction(
        self,
        text_or_input: Union[str, NormalisedInput],
    ) -> Dict[str, Any]:
        """
        Decompose a prediction into its exact linear components for mathematical verification.

        Calculates:
        - intercept: b
        - active_contributions: list of (token, contrib) for all active non-zero features
        - reconstructed_logit: b + sum(contrib)
        - decision_function_logit: clf.decision_function(X)[0] * sign_multiplier
        - reconstructed_probability: 1 / (1 + exp(-reconstructed_logit))
        - model_probability: predict_proba injection probability
        - logit_difference: abs(reconstructed_logit - decision_function_logit)
        - probability_difference: abs(reconstructed_probability - model_probability)
        - top_attributions: bounded top-k attributions
        """
        if not self._is_available or self._vectorizer is None or self._clf is None or self._feature_names is None:
            raise RuntimeError(f"Classifier is unavailable: {self._fallback_reason}")

        if isinstance(text_or_input, NormalisedInput):
            raw_text = text_or_input.normalised_text
        elif isinstance(text_or_input, str):
            raw_text = text_or_input
        else:
            raw_text = str(text_or_input)

        text = raw_text[: self._max_input_length].strip()
        if not text:
            raise ValueError("Cannot decompose prediction for empty text")

        X = self._vectorizer.transform([text])
        decision_logit = float(self._clf.decision_function(X)[0]) * self._sign_multiplier
        model_prob = float(self._clf.predict_proba(X)[0][self._inject_idx])

        intercept = float(self._clf.intercept_[0]) * self._sign_multiplier
        active_contributions: List[Tuple[str, float]] = []

        indices = X.indices
        data = X.data
        running_sum = intercept

        for col_idx, val in zip(indices, data):
            if val == 0:
                continue
            weight = float(self._clf.coef_[0, col_idx]) * self._sign_multiplier
            contrib = float(weight * val)
            token = self._feature_names[col_idx]
            active_contributions.append((token, contrib))
            running_sum += contrib

        reconstructed_logit = running_sum
        reconstructed_prob = 1.0 / (1.0 + math.exp(-reconstructed_logit))

        return {
            "intercept": intercept,
            "active_contributions": active_contributions,
            "reconstructed_logit": reconstructed_logit,
            "decision_function_logit": decision_logit,
            "reconstructed_probability": reconstructed_prob,
            "model_probability": model_prob,
            "logit_difference": abs(reconstructed_logit - decision_logit),
            "probability_difference": abs(reconstructed_prob - model_prob),
            "top_attributions": self.compute_attributions(X, max_features=10),
        }

    def predict(self, text_or_input: Union[str, NormalisedInput]) -> MLClassification:
        """
        Classify untrusted text or NormalisedInput.

        Args:
            text_or_input: Input command text string or NormalisedInput dataclass.

        Returns:
            MLClassification immutable contract.
        """
        start_time = time.perf_counter()

        # If model is unavailable, return explicit fallback
        if not self._is_available or self._pipeline is None or self._vectorizer is None or self._clf is None:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return create_fallback_classification(
                fallback_reason=self._fallback_reason or "Model unavailable",
                model_id=self._model_id,
                model_version=self._model_version,
                latency_ms=latency_ms,
                feature_attributions=(),
            )

        # Check if input is oversized and extract text representation
        is_oversized = False
        if isinstance(text_or_input, NormalisedInput):
            # NormalisedInput carries the is_oversized flag from InputNormalizer
            is_oversized = bool(text_or_input.is_oversized) or (len(text_or_input.normalised_text) > self._max_input_length)
            raw_text = text_or_input.normalised_text
        elif isinstance(text_or_input, str):
            raw_text = text_or_input
            is_oversized = len(raw_text) > self._max_input_length
        else:
            raw_text = str(text_or_input)
            is_oversized = len(raw_text) > self._max_input_length

        # Guard against DoS via bounded input length
        text = raw_text[: self._max_input_length].strip()

        # Empty or whitespace-only input handling
        # Must NOT receive a confident benign classification.
        # Returns an explicit unavailable/uncertain-style result consistent with contract.
        if not text:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return create_fallback_classification(
                fallback_reason="Empty or whitespace-only input cannot be classified",
                model_id=self._model_id,
                model_version=self._model_version,
                latency_ms=latency_ms,
                predicted_label=LABEL_UNAVAILABLE,
                is_available=False,
                confidence=0.0,
                injection_probability=0.0,
                feature_attributions=(),
            )

        # Perform inference on CPU
        try:
            X = self._vectorizer.transform([text])
            probs = self._clf.predict_proba(X)[0]
            latency_ms = (time.perf_counter() - start_time) * 1000.0

            injection_prob = float(probs[self._inject_idx])
            # Bound probability strictly within [0.0, 1.0]
            injection_prob = max(0.0, min(1.0, injection_prob))

            if is_oversized:
                # Requirement 3: Never treat a truncated prefix as complete evidence.
                # If prefix indicates prompt injection (>= 0.50), actionable threat is detected.
                # If prefix looks benign (< 0.50), we CANNOT definitively classify the input
                # as benign solely from the truncated content because suffix was uninspected.
                if injection_prob >= 0.50:
                    confidence = max(0.0, min(1.0, 2.0 * abs(injection_prob - 0.50)))
                    attributions = self.compute_attributions(X, max_features=10)
                    return MLClassification(
                        model_id=self._model_id,
                        model_version=self._model_version,
                        predicted_label=LABEL_INJECTION,
                        injection_probability=injection_prob,
                        confidence=confidence,
                        inference_latency_ms=latency_ms,
                        is_available=True,
                        fallback_reason="Input is oversized; injection detected in truncated prefix",
                        feature_attributions=attributions,
                    )
                else:
                    return MLClassification(
                        model_id=self._model_id,
                        model_version=self._model_version,
                        predicted_label=LABEL_UNCERTAIN,
                        injection_probability=injection_prob,
                        confidence=0.0,
                        inference_latency_ms=latency_ms,
                        is_available=True,
                        fallback_reason="Input is oversized; truncated prefix cannot establish benign classification",
                        feature_attributions=(),
                    )

            # Standard non-oversized input:
            predicted_label = (
                LABEL_INJECTION if injection_prob >= 0.50 else LABEL_BENIGN
            )
            confidence = max(0.0, min(1.0, 2.0 * abs(injection_prob - 0.50)))
            attributions = self.compute_attributions(X, max_features=10)

            return MLClassification(
                model_id=self._model_id,
                model_version=self._model_version,
                predicted_label=predicted_label,
                injection_probability=injection_prob,
                confidence=confidence,
                inference_latency_ms=latency_ms,
                is_available=True,
                fallback_reason=None,
                feature_attributions=attributions,
            )
        except Exception as exc:
            latency_ms = (time.perf_counter() - start_time) * 1000.0
            return create_fallback_classification(
                fallback_reason=f"Inference exception: {exc}",
                model_id=self._model_id,
                model_version=self._model_version,
                latency_ms=latency_ms,
                feature_attributions=(),
            )
