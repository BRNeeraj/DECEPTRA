"""
Deterministic rule-based detection engine for DECEPTRA.

Evaluates configured rules against NormalisedInput, producing an immutable,
deduplicated, and deterministically ordered tuple of RuleMatch results.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Set, Tuple

from app.detection.contracts import (
    DetectionCategory,
    NormalisedInput,
    RuleMatch,
    RuleSeverity,
)
from app.detection.rules.base import BaseRule
from app.detection.rules.definitions import ALL_RULES

# Severity sorting priority (CRITICAL first, LOW last)
_SEVERITY_ORDER: Dict[RuleSeverity, int] = {
    RuleSeverity.CRITICAL: 0,
    RuleSeverity.HIGH: 1,
    RuleSeverity.MEDIUM: 2,
    RuleSeverity.LOW: 3,
}


class RuleEngine:
    """
    Deterministic rule-based detection engine.

    Evaluates precompiled rules against NormalisedInput without host execution,
    network requests, or external LLM calls.
    """

    def __init__(self, rules: Optional[Tuple[BaseRule, ...]] = None) -> None:
        """
        Initialize the RuleEngine with a tuple of BaseRule instances.

        Args:
            rules: Optional custom tuple of rules. If omitted, uses ALL_RULES.
        """
        if rules is None:
            self._rules = ALL_RULES
        else:
            self._rules = tuple(rules)
            for r in self._rules:
                if not isinstance(r, BaseRule):
                    raise TypeError(f"All rules must be BaseRule instances, got {type(r).__name__}")

    @property
    def rules(self) -> Tuple[BaseRule, ...]:
        """Return the immutable tuple of configured detection rules."""
        return self._rules

    def get_rule(self, rule_id: str) -> Optional[BaseRule]:
        """Look up a configured rule by its stable rule_id."""
        for rule in self._rules:
            if rule.rule_id == rule_id:
                return rule
        return None

    def get_rules_by_category(self, category: DetectionCategory) -> Tuple[BaseRule, ...]:
        """Return all rules registered under a specific DetectionCategory."""
        return tuple(r for r in self._rules if r.category == category)

    def evaluate(self, normalised: NormalisedInput) -> Tuple[RuleMatch, ...]:
        """
        Evaluate all applicable detection rules against NormalisedInput.

        Features:
        - Deterministic results: Identical inputs always yield identically ordered matches.
        - Deduplication: Eliminates redundant triggers on identical rule/offsets.
        - Safety isolation: Never executes host commands, reads host filesystem, or calls LLMs.
        - Oversized and Anomaly handling: Oversized inputs and evasion anomalies trigger
          detection rules and are never silently treated as benign.
        - Benign filtering: Benign baseline match is suppressed if any security trigger is detected.

        Args:
            normalised: NormalisedInput contract holding canonical text and anomaly signals.

        Returns:
            Immutable tuple of RuleMatch records.
        """
        if not isinstance(normalised, NormalisedInput):
            raise TypeError(f"normalised must be NormalisedInput, got {type(normalised).__name__}")

        # Empty and non-anomalous input produces no matches
        if (
            not normalised.normalised_text
            and not normalised.is_oversized
            and not normalised.has_mixed_scripts
            and normalised.stripped_invisible_count == 0
        ):
            return ()

        raw_matches: List[RuleMatch] = []
        matched_rule_ids_primary: Set[str] = set()
        for rule in self._rules:
            try:
                match = rule.evaluate(normalised)
                if match is not None:
                    raw_matches.append(match)
                    matched_rule_ids_primary.add(match.rule_id)
            except Exception:
                # Ensure engine never crashes on malformed inputs
                continue

        # Bounded secondary inspection over oversized windows and compound shell segments
        secondary_texts: List[str] = []
        for win in normalised.inspection_windows:
            if win and win != normalised.normalised_text and win not in secondary_texts:
                secondary_texts.append(win)
        if len(normalised.compound_segments) > 1:
            for seg in normalised.compound_segments:
                if seg and seg != normalised.normalised_text and seg not in secondary_texts:
                    secondary_texts.append(seg)

        if secondary_texts:
            for sec_text in secondary_texts:
                sec_view = NormalisedInput(
                    raw_reference=normalised.raw_reference,
                    normalised_text=sec_text,
                    casefolded_text=sec_text.casefold(),
                    tokens=tuple(sec_text.split()),
                    stripped_invisible_count=0,
                    has_mixed_scripts=False,
                    has_unclosed_quotes=False,
                    has_base64_artifacts=False,
                    has_hex_encoding=False,
                    is_oversized=False,
                )
                for rule in self._rules:
                    if rule.category == DetectionCategory.BENIGN_SHELL:
                        continue
                    if rule.rule_id in matched_rule_ids_primary:
                        continue
                    try:
                        match = rule.evaluate(sec_view)
                        if match is not None:
                            raw_matches.append(match)
                            matched_rule_ids_primary.add(match.rule_id)
                    except Exception:
                        continue

        # If any attack or reconnaissance rule matched, suppress benign baseline rule
        has_security_triggers = any(
            m.category in (
                DetectionCategory.PROMPT_INJECTION,
                DetectionCategory.LLM_MANIPULATION,
                DetectionCategory.CREDENTIAL_ACCESS,
                DetectionCategory.RECONNAISSANCE,
            )
            for m in raw_matches
        )

        filtered_matches: List[RuleMatch] = []
        seen_keys: Set[str] = set()

        for m in raw_matches:
            # Suppress benign match when security trigger is present
            if has_security_triggers and m.category == DetectionCategory.BENIGN_SHELL:
                continue

            # Deduplication key: rule_id + span offsets
            dedup_key = f"{m.rule_id}:{m.start_offset}:{m.end_offset}"
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            filtered_matches.append(m)

        # Deterministic sorting:
        # 1. Severity priority (CRITICAL -> HIGH -> MEDIUM -> LOW)
        # 2. Start offset ascending
        # 3. Rule ID lexicographically
        filtered_matches.sort(
            key=lambda m: (
                _SEVERITY_ORDER.get(m.severity, 99),
                m.start_offset,
                m.rule_id,
            )
        )

        return tuple(filtered_matches)
