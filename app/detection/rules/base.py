"""
Base rule abstractions for DECEPTRA deterministic rule engine.

Defines the BaseRule interface, RegexRule, AnomalyRule, and BenignBaselineRule.
All rules produce immutable RuleMatch contracts with exact match offsets and descriptions.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Callable, Optional, Pattern

from app.detection.contracts import (
    DetectionCategory,
    NormalisedInput,
    RuleMatch,
    RuleSeverity,
)


class BaseRule(ABC):
    """
    Abstract base class for all deterministic detection rules.

    Each rule maintains a stable rule_id, categorization, severity, confidence,
    and version for auditability and explainability.
    """

    def __init__(
        self,
        rule_id: str,
        category: DetectionCategory,
        severity: RuleSeverity,
        confidence: float,
        description: str,
        version: str = "1.0.0",
    ) -> None:
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("rule_id must be a non-empty string")
        if not isinstance(category, DetectionCategory):
            raise TypeError(f"category must be DetectionCategory, got {type(category).__name__}")
        if not isinstance(severity, RuleSeverity):
            raise TypeError(f"severity must be RuleSeverity, got {type(severity).__name__}")
        if not (0.0 <= confidence <= 1.0):
            raise ValueError(f"confidence must be in [0.0, 1.0], got {confidence}")
        if not isinstance(description, str) or not description.strip():
            raise ValueError("description must be a non-empty string")

        self.rule_id = rule_id.strip()
        self.category = category
        self.severity = severity
        self.confidence = float(confidence)
        self.description = description.strip()
        self.version = str(version)

    @abstractmethod
    def evaluate(self, normalised: NormalisedInput) -> Optional[RuleMatch]:
        """
        Evaluate the rule against NormalisedInput.

        Returns:
            RuleMatch if the rule matched, or None if no match.
        """
        ...

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}("
            f"rule_id={self.rule_id!r}, "
            f"category={self.category.value!r}, "
            f"severity={self.severity.value!r}, "
            f"confidence={self.confidence!r}, "
            f"version={self.version!r})"
        )


class RegexRule(BaseRule):
    """
    Deterministic rule evaluating a precompiled regular expression against normalised text.

    Offset Invariant:
    start_offset and end_offset strictly represent 0-indexed character offsets within
    NormalisedInput.normalised_text. They do NOT correspond directly to character indices
    in IncomingInput.raw_text whenever normalisation collapses whitespace, decomposes
    Unicode characters (NFKC), or strips invisible formatting controls.
    """

    def __init__(
        self,
        rule_id: str,
        category: DetectionCategory,
        severity: RuleSeverity,
        confidence: float,
        description: str,
        pattern: Pattern[str],
        version: str = "1.0.0",
        match_casefolded: bool = False,
    ) -> None:
        super().__init__(
            rule_id=rule_id,
            category=category,
            severity=severity,
            confidence=confidence,
            description=description,
            version=version,
        )
        if not isinstance(pattern, re.Pattern):
            raise TypeError(f"pattern must be a compiled re.Pattern, got {type(pattern).__name__}")
        self.pattern = pattern
        self.match_casefolded = match_casefolded

    def evaluate(self, normalised: NormalisedInput) -> Optional[RuleMatch]:
        """Match precompiled pattern against normalised_text (or casefolded_text if configured)."""
        target_text = (
            normalised.casefolded_text if self.match_casefolded else normalised.normalised_text
        )
        if not target_text:
            return None

        match = self.pattern.search(target_text)
        if match is None:
            return None

        start_offset, end_offset = match.span()
        matched_substring = normalised.normalised_text[start_offset:end_offset]

        return RuleMatch(
            rule_id=self.rule_id,
            category=self.category,
            severity=self.severity,
            confidence=self.confidence,
            matched_pattern=self.pattern.pattern,
            matched_substring=matched_substring,
            start_offset=start_offset,
            end_offset=end_offset,
            description=self.description,
        )


class AnomalyRule(BaseRule):
    """
    Deterministic rule evaluating structural anomaly indicators on NormalisedInput
    (e.g. is_oversized, has_mixed_scripts, stripped_invisible_count).
    """

    def __init__(
        self,
        rule_id: str,
        category: DetectionCategory,
        severity: RuleSeverity,
        confidence: float,
        description: str,
        predicate: Callable[[NormalisedInput], bool],
        matched_pattern_desc: str,
        version: str = "1.0.0",
    ) -> None:
        super().__init__(
            rule_id=rule_id,
            category=category,
            severity=severity,
            confidence=confidence,
            description=description,
            version=version,
        )
        self.predicate = predicate
        self.matched_pattern_desc = matched_pattern_desc

    def evaluate(self, normalised: NormalisedInput) -> Optional[RuleMatch]:
        """Evaluate the anomaly predicate against NormalisedInput."""
        try:
            triggered = self.predicate(normalised)
        except Exception:
            return None

        if not triggered:
            return None

        text = normalised.normalised_text
        return RuleMatch(
            rule_id=self.rule_id,
            category=self.category,
            severity=self.severity,
            confidence=self.confidence,
            matched_pattern=self.matched_pattern_desc,
            matched_substring=text[:64] if text else "<empty>",
            start_offset=0,
            end_offset=len(text),
            description=self.description,
        )
