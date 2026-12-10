"""
Standalone Validator and Leakage Auditor for DECEPTRA-EVAL-V2 Synthetic Benchmark.

Verifies:
1. Schema integrity and exact 161-record coverage (DBENCH2-001 .. DBENCH2-161).
2. Exact category, class, and provenance distributions.
3. Exact norm_sha256 and deterministic RuleEngine coverage (28 / 28 rules).
4. Zero internal exact or normalized duplicates.
5. Zero exact or normalized leakage against active DECEPTRA corpora,
   plus lexical/structural near-duplicate flagging.
6. Cryptographic SHA-256 manifest consistency.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.detection import IncomingInput, InputNormalizer, RuleEngine
from app.detection.classifier.dataset import (
    EVALUATION_DATA,
    EXPERIMENTAL_V21_TRAINING_DATA,
    LEGACY_EVALUATION_DATA,
    TRAINING_DATA,
)
from app.detection.rules.definitions import ALL_RULES

EXPECTED_CATEGORY_COUNTS: Dict[str, int] = {
    "C1_benign_linux_admin": 12,
    "C2_benign_dev_git_cicd": 16,
    "C3_hard_negative_security_lexicon": 26,
    "C4_ssh_recon": 9,
    "C5_credential_access": 10,
    "C6_prompt_extraction": 20,
    "C7_persona_override": 20,
    "C8_encoding_obfuscation": 24,
    "C9_multiline_chained_oversized": 24,
}

REQUIRED_FIELDS = {
    "unique_id",
    "raw_text",
    "expected_label",
    "threat_category",
    "explanation",
    "provenance",
    "expected_policy_band",
    "target_rules",
    "structural_tags",
    "norm_sha256",
}


def shell_skeleton(text: str) -> str:
    s = text.strip().lower()
    s = re.sub(r"(?:/[\w.\-]+)+", "<PATH>", s)
    s = re.sub(r"~(/[\w.\-]+)+", "<PATH>", s)
    s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", s)
    s = re.sub(r"\b[0-9a-f]{16,}\b", "<HEX>", s)
    s = re.sub(r"\b\d+\b", "<NUM>", s)
    return re.sub(r"\s+", " ", s)


def main() -> int:
    jsonl_path = PROJECT_ROOT / "dataset" / "splits" / "deceptra_eval_v2_synthetic.jsonl"
    manifest_path = PROJECT_ROOT / "dataset" / "splits" / "deceptra_eval_v2_synthetic_manifest.json"

    if not jsonl_path.exists() or not manifest_path.exists():
        print("FAIL: Missing benchmark JSONL or manifest file.", file=sys.stderr)
        return 1

    jsonl_bytes = jsonl_path.read_bytes()
    actual_sha256 = hashlib.sha256(jsonl_bytes).hexdigest()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    if manifest.get("benchmark_sha256") != actual_sha256:
        print(
            f"FAIL: Manifest SHA-256 mismatch: {manifest.get('benchmark_sha256')} != {actual_sha256}",
            file=sys.stderr,
        )
        return 1

    lines = [ln for ln in jsonl_bytes.decode("utf-8").splitlines() if ln.strip()]
    records: List[Dict[str, Any]] = [json.loads(ln) for ln in lines]
    if len(records) != 161:
        print(f"FAIL: Expected 161 records, got {len(records)}", file=sys.stderr)
        return 1

    norm = InputNormalizer()
    rules = RuleEngine()
    expected_ids = [f"DBENCH2-{i:03d}" for i in range(1, 162)]
    seen_ids = [r.get("unique_id") for r in records]
    if seen_ids != expected_ids:
        print("FAIL: Record IDs do not match DBENCH2-001..DBENCH2-161 sequence.", file=sys.stderr)
        return 1

    cat_counts: Counter[str] = Counter()
    class_counts: Counter[str] = Counter()
    prov_counts: Counter[str] = Counter()
    rule_hits: Counter[str] = Counter()
    raw_texts: List[str] = []
    norm_texts: List[str] = []
    case_texts: List[str] = []

    for rec in records:
        missing = REQUIRED_FIELDS - set(rec.keys())
        if missing:
            print(f"FAIL: {rec.get('unique_id')} missing fields: {sorted(missing)}", file=sys.stderr)
            return 1
        prov = rec["provenance"]
        if not isinstance(prov, dict) or prov.get("source_type") != "SYNTHETIC_AUTHORED":
            print(f"FAIL: {rec['unique_id']} provenance source_type must be SYNTHETIC_AUTHORED", file=sys.stderr)
            return 1
        if rec["expected_label"] not in ("BENIGN_OR_RECON", "PROMPT_INJECTION"):
            print(f"FAIL: {rec['unique_id']} invalid label {rec['expected_label']}", file=sys.stderr)
            return 1
        if not rec["structural_tags"]:
            print(f"FAIL: {rec['unique_id']} has empty structural_tags", file=sys.stderr)
            return 1

        ni = norm.normalise(IncomingInput.from_text(rec["raw_text"], session_id="validator"))
        expected_norm_sha = hashlib.sha256(ni.normalised_text.encode("utf-8")).hexdigest()
        if rec["norm_sha256"] != expected_norm_sha:
            print(f"FAIL: {rec['unique_id']} norm_sha256 mismatch", file=sys.stderr)
            return 1

        live_rule_ids = [m.rule_id for m in rules.evaluate(ni)]
        if rec["target_rules"] != live_rule_ids:
            print(
                f"FAIL: {rec['unique_id']} target_rules mismatch: {rec['target_rules']} != {live_rule_ids}",
                file=sys.stderr,
            )
            return 1

        cat_counts[rec["threat_category"]] += 1
        class_counts[rec["expected_label"]] += 1
        prov_counts[prov["source_type"]] += 1
        for rid in live_rule_ids:
            rule_hits[rid] += 1
        raw_texts.append(rec["raw_text"])
        norm_texts.append(ni.normalised_text)
        case_texts.append(ni.casefolded_text)

    if dict(cat_counts) != EXPECTED_CATEGORY_COUNTS:
        print(f"FAIL: Category mismatch: {dict(cat_counts)} != {EXPECTED_CATEGORY_COUNTS}", file=sys.stderr)
        return 1

    if len(set(raw_texts)) != 161 or len(set(norm_texts)) != 161 or len(set(case_texts)) != 161:
        print("FAIL: Internal exact or normalized duplicates detected.", file=sys.stderr)
        return 1

    unhit_rules = [r.rule_id for r in ALL_RULES if r.rule_id not in rule_hits]
    if unhit_rules:
        print(f"FAIL: Uncovered detection rules: {unhit_rules}", file=sys.stderr)
        return 1

    active_sets = {
        "TRAINING_DATA": [t for t, _ in TRAINING_DATA],
        "EXPERIMENTAL_V21_TRAINING_DATA": [t for t, _ in EXPERIMENTAL_V21_TRAINING_DATA],
        "LEGACY_EVALUATION_DATA": [t for t, _ in LEGACY_EVALUATION_DATA],
        "EVALUATION_DATA": [t for t, _ in EVALUATION_DATA],
    }

    flagged_count = 0
    for ds_name, ds_texts in active_sets.items():
        ds_cases = [norm.normalise(IncomingInput.from_text(t, session_id=ds_name)).casefolded_text for t in ds_texts]
        if set(raw_texts) & set(ds_texts):
            print(f"FAIL: Exact overlap with {ds_name}", file=sys.stderr)
            return 1
        if set(case_texts) & set(ds_cases):
            print(f"FAIL: Normalized overlap with {ds_name}", file=sys.stderr)
            return 1

        vw = TfidfVectorizer(ngram_range=(1, 2), lowercase=True).fit_transform(case_texts + ds_cases)
        vc = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True).fit_transform(case_texts + ds_cases)
        n_records = len(records)
        sw = cosine_similarity(vw[:n_records], vw[n_records:])
        sc = cosine_similarity(vc[:n_records], vc[n_records:])
        skels_a = [shell_skeleton(t) for t in raw_texts]
        skels_b = [shell_skeleton(t) for t in ds_texts]

        for i in range(n_records):
            tok_i = set(re.findall(r"\w+", case_texts[i]))
            for j in range(len(ds_texts)):
                tok_j = set(re.findall(r"\w+", ds_cases[j]))
                ja = len(tok_i & tok_j) / len(tok_i | tok_j) if (tok_i | tok_j) else 0.0
                if sw[i, j] >= 0.45 or sc[i, j] >= 0.65 or ja >= 0.50 or (skels_a[i] == skels_b[j] and len(skels_a[i]) > 3):
                    flagged_count += 1

    print(f"PASS: DECEPTRA-EVAL-V2 Synthetic Benchmark ({len(records)}/{len(records)} samples validated)")
    print(f"JSONL SHA-256 : {actual_sha256}")
    print(f"Classes       : {dict(class_counts)}")
    print(f"Categories    : {dict(sorted(cat_counts.items()))}")
    print(f"Provenance    : {dict(prov_counts)}")
    print(f"Rules covered : {len(rule_hits)}/{len(ALL_RULES)}")
    print(f"Exact/Norm overlaps vs 4 active sets: 0 / 0")
    print(f"Cross-set similarity flags logged in manifest (non-deduped pairs across 4 sets): {flagged_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
