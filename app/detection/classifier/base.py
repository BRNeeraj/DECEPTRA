"""
Base abstractions and interfaces for DECEPTRA machine-learning classifiers.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Union

from app.detection.contracts import MLClassification, NormalisedInput


class BaseClassifier(ABC):
    """
    Abstract interface for prompt-injection machine-learning classifiers.

    Consumes command text or NormalisedInput and produces immutable
    MLClassification contracts containing probabilities, confidence,
    and inference latency.
    """

    @property
    @abstractmethod
    def model_id(self) -> str:
        """Unique identifier of the classifier model."""
        ...

    @property
    @abstractmethod
    def model_version(self) -> str:
        """Version string of the loaded model artifact."""
        ...

    @property
    @abstractmethod
    def is_available(self) -> bool:
        """Whether the model artifact is loaded and ready for inference."""
        ...

    @abstractmethod
    def predict(self, text_or_input: Union[str, NormalisedInput]) -> MLClassification:
        """
        Classify untrusted text or NormalisedInput.

        Args:
            text_or_input: Command string or NormalisedInput dataclass.

        Returns:
            MLClassification immutable record.
        """
        ...
