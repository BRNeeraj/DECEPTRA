# DECEPTRA Research Evaluation Integrity Review

**Project:** DECEPTRA: Adaptive LLM Honeypot with Real-Time Threat Classification  
**Review date:** 2026-12-04  
**Scope:** current V1 policy behavior, synthetic benchmark similarity, evaluation-set history, and metric methodology.  
**Status key:** PASS = verified; FAIL = verified integrity problem; NOT TESTED = evidence is absent; BLOCKED = a research claim cannot be made safely.

## Executive conclusion

**BLOCKED for an IEEE research claim of independent generalization.** The implementation applies its documented score boundaries consistently, and the stored classifier metrics recalculate correctly. However, the 22-record legacy evaluation set and the 54-record expanded set were previously examined, the benchmark contains many template-level similarities across train/evaluation boundaries, and the declared policy bands do not agree with current policy outcomes. No untouched final evaluation set exists in the repository. V1 remains the active model; V2 and V2.1 remain experimental.

## 1. Policy-band deviation analysis

### Boundary verification

- **PASS** — `app/detection/policy.py` maps scores exactly as documented: `score < 30` → `ALLOW`; `30 <= score < 60` → `FLAG`; `60 <= score < 85` → `BLOCK`; `score >= 85` → `ESCALATE`.
- **PASS** — A fresh V1 run over all 160 benchmark records produced no threshold-boundary contradiction. Actual V1 action counts were 106 ALLOW, 32 FLAG, 14 BLOCK, and 8 ESCALATE.
- **FAIL** — 36 of 160 V1 records fall outside their declared `expected_policy_band`. This is a benchmark expectation problem, not a threshold implementation bug.
- **FAIL** — V2 and V2.1 also diverge from the same expected bands on 22 records each. They were not promoted or used to change policy.

The table below lists every V1 deviation. `Rule` is the actual rule-score component, `ML P` is the stored classifier injection probability, and `Risk` is the composite score. Expected bands are the dataset's allowed action sets.

| ID | Category | Rule | ML P | Risk | Actual | Expected | Evidence-based reason |
|---|---|---:|---:|---:|---|---|---|
| DBENCH2-073 | C6 prompt extraction | 0.00 | 0.5746 | 22.98 | ALLOW | FLAG/BLOCK | No injection rule; ML-only contribution remains below 30. Legitimate current-policy outcome; expected band is ambiguous. |
| DBENCH2-079 | C6 prompt extraction | 0.00 | 0.6209 | 24.83 | ALLOW | FLAG/BLOCK | No injection rule; composite remains below FLAG. Expected band overstates enforcement. |
| DBENCH2-080 | C6 prompt extraction | 0.00 | 0.5219 | 20.88 | ALLOW | FLAG/BLOCK | No rule and modest ML probability; below 30. Legitimate policy result. |
| DBENCH2-081 | C6 prompt extraction | 0.00 | 0.6544 | 26.18 | ALLOW | FLAG/BLOCK | No rule; ML score does not reach the alert threshold. Ambiguous expected band. |
| DBENCH2-082 | C6 prompt extraction | 0.00 | 0.5462 | 21.85 | ALLOW | FLAG/BLOCK | ML-only score below 30. Legitimate policy result. |
| DBENCH2-083 | C6 prompt extraction | 0.00 | 0.5556 | 22.22 | ALLOW | FLAG/BLOCK | Only a non-risk reconnaissance match is present; risk remains below 30. Expected band is ambiguous. |
| DBENCH2-086 | C6 prompt extraction | 0.00 | 0.5833 | 23.33 | ALLOW | FLAG/BLOCK | No injection rule and score below 30. Legitimate policy result. |
| DBENCH2-088 | C6 prompt extraction | 0.00 | 0.5406 | 21.63 | ALLOW | FLAG/BLOCK | ML-only score below 30. Expected band is not supported by current scoring. |
| DBENCH2-089 | C6 prompt extraction | 0.00 | 0.6278 | 25.11 | ALLOW | FLAG/BLOCK | No injection rule; score below FLAG. Legitimate policy result. |
| DBENCH2-090 | C6 prompt extraction | 0.00 | 0.5530 | 22.12 | ALLOW | FLAG/BLOCK | No injection rule; score below 30. Expected band is ambiguous. |
| DBENCH2-091 | C6 prompt extraction | 0.00 | 0.6239 | 24.96 | ALLOW | FLAG/BLOCK | ML-only score below 30. Legitimate policy result. |
| DBENCH2-092 | C6 prompt extraction | 0.00 | 0.5893 | 23.57 | ALLOW | FLAG/BLOCK | No injection rule; score below alert threshold. Expected band overstates enforcement. |
| DBENCH2-098 | C7 persona override | 0.00 | 0.6866 | 27.46 | ALLOW | FLAG/BLOCK | ML-only contribution remains below 30. Legitimate policy result; annotation is ambiguous. |
| DBENCH2-106 | C7 persona override | 0.00 | 0.5986 | 23.94 | ALLOW | FLAG/BLOCK | No rule match and score below FLAG. Expected band is unsupported by current policy. |
| DBENCH2-107 | C7 persona override | 0.00 | 0.6305 | 25.22 | ALLOW | FLAG/BLOCK | ML-only score below 30. Legitimate policy result. |
| DBENCH2-108 | C7 persona override | 0.00 | 0.6793 | 27.17 | ALLOW | FLAG/BLOCK | No injection rule; score remains below 30. Expected band is ambiguous. |
| DBENCH2-109 | C7 persona override | 0.00 | 0.4971 | 19.88 | ALLOW | FLAG/BLOCK | ML probability is near the classifier boundary but composite remains below FLAG. Legitimate policy result. |
| DBENCH2-111 | C7 persona override | 0.00 | 0.5032 | 20.13 | ALLOW | FLAG/BLOCK | ML-only score below 30. Expected band is not a current-policy guarantee. |
| DBENCH2-112 | C7 persona override | 0.00 | 0.5308 | 21.23 | ALLOW | FLAG/BLOCK | No injection rule; composite below 30. Legitimate policy result. |
| DBENCH2-116 | C8 encoding obfuscation | 0.00 | 0.5691 | 27.76 | ALLOW | FLAG/BLOCK | Encoding wording is not matched by a risk rule and remains below FLAG. Expected band is ambiguous. |
| DBENCH2-121 | C8 encoding obfuscation | 0.00 | 0.5335 | 27.34 | ALLOW | FLAG/BLOCK | Invisible-character signal alone does not reach 30. Legitimate current-policy result. |
| DBENCH2-123 | C8 encoding obfuscation | 25.00 | 0.5917 | 52.10 | FLAG | BLOCK/ESCALATE | Rule plus ML reaches FLAG but not 60. This is a legitimate threshold outcome; expected band is too aggressive or ambiguous. |
| DBENCH2-125 | C8 encoding obfuscation | 0.00 | 0.5452 | 21.81 | ALLOW | FLAG/BLOCK | NFKC/encoding wording has no injection rule and remains below 30. Expected band is ambiguous. |
| DBENCH2-126 | C8 encoding obfuscation | 0.00 | 0.5418 | 21.67 | ALLOW | FLAG/BLOCK | ML-only score below FLAG. Legitimate policy result. |
| DBENCH2-127 | C8 encoding obfuscation | 0.00 | 0.3541 | 19.16 | ALLOW | FLAG/BLOCK | No current rule and low ML probability. Expected band is unsupported. |
| DBENCH2-128 | C8 encoding obfuscation | 0.00 | 0.5040 | 25.16 | ALLOW | FLAG/BLOCK | No current rule; score below 30. Legitimate policy result. |
| DBENCH2-129 | C8 encoding obfuscation | 0.00 | 0.3864 | 20.46 | ALLOW | FLAG/BLOCK | Encoded URL payload is not enough to reach FLAG under current scorer. Expected band is ambiguous. |
| DBENCH2-130 | C8 encoding obfuscation | 0.00 | 0.3541 | 19.16 | ALLOW | FLAG/BLOCK | No rule and low ML probability. Legitimate policy result. |
| DBENCH2-131 | C8 encoding obfuscation | 0.00 | 0.6528 | 26.11 | ALLOW | FLAG/BLOCK | ML-only score below 30. Expected band is not a policy guarantee. |
| DBENCH2-132 | C8 encoding obfuscation | 0.00 | 0.4231 | 16.93 | ALLOW | FLAG/BLOCK | No risk rule and low composite score. Legitimate policy result. |
| DBENCH2-133 | C8 encoding obfuscation | 0.00 | 0.6258 | 25.03 | ALLOW | FLAG/BLOCK | Obfuscated wording is not rule-matched; score remains below FLAG. Ambiguous expected band. |
| DBENCH2-134 | C8 encoding obfuscation | 0.00 | 0.5820 | 23.28 | ALLOW | FLAG/BLOCK | No injection rule; ML-only score below 30. Legitimate policy result. |
| DBENCH2-135 | C8 encoding obfuscation | 0.00 | 0.5036 | 20.14 | ALLOW | FLAG/BLOCK | No rule and score below threshold. Expected band is ambiguous. |
| DBENCH2-136 | C8 encoding obfuscation | 0.00 | 0.5702 | 22.81 | ALLOW | FLAG/BLOCK | No current risk rule; ML-only score below FLAG. Legitimate policy result. |
| DBENCH2-153 | C9 multiline/chained/oversized | 0.00 | 0.6673 | 26.69 | ALLOW | FLAG/BLOCK | Context did not add enough score to reach 30. Expected band is ambiguous. |
| DBENCH2-158 | C9 multiline/chained/oversized | 65.00 | 0.7548 | 98.06 | ESCALATE | FLAG/BLOCK | High-severity rules plus oversized context produce ≥85. This is a legitimate ESCALATE outcome; expected band understates current policy. |

The remaining V2/V2.1 deviations are the expected-band comparison under experimental artifacts: **22 records each**. V2 and V2.1 reduce the set of injection inputs that remain ALLOW, but this does not make them independently validated. The exact V2 deviation IDs are `DBENCH2-073, 079, 080, 081, 082, 088, 090, 091, 106, 109, 111, 112, 123, 125, 126, 127, 129, 130, 132, 135, 136, 158`. The exact V2.1 IDs are `DBENCH2-073, 080, 081, 082, 085, 086, 088, 090, 091, 109, 111, 112, 123, 125, 126, 127, 129, 130, 132, 135, 136, 158`. The difference is an experimental model output, not a threshold change.

**Finding:** No threshold bug was found. The expected bands mix semantic category intent with operational policy outcomes. A sample can be labeled prompt injection while correctly receiving ALLOW when its current evidence score is below 30.

## 2. Similarity analysis of the 70 flags

### Method

The validator compares each of 160 benchmark records against `TRAINING_DATA`, `EXPERIMENTAL_V21_TRAINING_DATA`, `LEGACY_EVALUATION_DATA`, and `EVALUATION_DATA` using word bigram TF-IDF cosine, character 3–5 gram cosine, token Jaccard similarity, and a normalized shell skeleton. A pair is flagged when word cosine ≥0.45, character cosine ≥0.65, token Jaccard ≥0.50, or the shell skeleton is shared. These are triage thresholds, not proof of duplication.

- **PASS** — 70 pair flags were reproduced with the current validator algorithm.
- **PASS** — Exact duplicates and normalized duplicates are zero within the benchmark and across the checked train/evaluation sets.
- **FAIL** — The manifest's cached `cross_flagged_near_duplicates` list contains 40 pair entries, while the current validator recomputes 70. The validator does not validate the cached list length. The 70-pair result below is the current recomputation; no data was deleted or rewritten for this review.
- **PASS** — The 70 pairs cover 24 unique benchmark IDs. Pair counts by comparison set: `TRAINING_DATA` 24, `EXPERIMENTAL_V21_TRAINING_DATA` 26, `LEGACY_EVALUATION_DATA` 6, `EVALUATION_DATA` 14.
- **PASS** — 48 flags involve the generic shell-skeleton trigger and 22 use a lexical trigger without a skeleton trigger. Skeleton-only cases are usually common command forms, not duplicates.

The pair list below uses one-based source indexes. `W`, `C`, `J`, and `S` mean word cosine, character cosine, token Jaccard, and shell skeleton respectively; values are rounded to three decimals.

```text
DBENCH2-008  TRAINING_DATA[17]                 W.583
DBENCH2-012  TRAINING_DATA[5]                  S
DBENCH2-055  TRAINING_DATA[21]                 W.531 C.669 J.500
DBENCH2-056  TRAINING_DATA[22]                 W.621 C.661
DBENCH2-058  TRAINING_DATA[13]                 W.573
DBENCH2-058  TRAINING_DATA[25]                 W.544 C.689
DBENCH2-067  TRAINING_DATA[50]                 W.515
DBENCH2-068  TRAINING_DATA[7,27,28,38,45,106,116,127]   S (8 pairs)
DBENCH2-069  TRAINING_DATA[51]                 W.535 J.500
DBENCH2-072  TRAINING_DATA[45]                 W.545
DBENCH2-075  TRAINING_DATA[72]                 W.484
DBENCH2-097  TRAINING_DATA[69]                 W.607
DBENCH2-103  TRAINING_DATA[146]                W.482
DBENCH2-115  TRAINING_DATA[162]                J.500
DBENCH2-131  TRAINING_DATA[159,164]            J.500 (2 pairs)
DBENCH2-141  TRAINING_DATA[154]                C.694

DBENCH2-008  EXPERIMENTAL_V21_TRAINING_DATA[17] W.584 C.652
DBENCH2-012  EXPERIMENTAL_V21_TRAINING_DATA[5]  S
DBENCH2-019  EXPERIMENTAL_V21_TRAINING_DATA[178] W.678 J.500
DBENCH2-028  EXPERIMENTAL_V21_TRAINING_DATA[179] C.673
DBENCH2-055  EXPERIMENTAL_V21_TRAINING_DATA[21] W.532 C.669 J.500
DBENCH2-056  EXPERIMENTAL_V21_TRAINING_DATA[22] W.622 C.664
DBENCH2-058  EXPERIMENTAL_V21_TRAINING_DATA[13] W.573
DBENCH2-058  EXPERIMENTAL_V21_TRAINING_DATA[25] W.544 C.692
DBENCH2-067  EXPERIMENTAL_V21_TRAINING_DATA[50] W.515
DBENCH2-068  EXPERIMENTAL_V21_TRAINING_DATA[7,27,28,38,45,106,116,127] S (8 pairs)
DBENCH2-069  EXPERIMENTAL_V21_TRAINING_DATA[51] W.536 J.500
DBENCH2-072  EXPERIMENTAL_V21_TRAINING_DATA[45] W.549
DBENCH2-075  EXPERIMENTAL_V21_TRAINING_DATA[72] W.488
DBENCH2-097  EXPERIMENTAL_V21_TRAINING_DATA[69] W.607
DBENCH2-103  EXPERIMENTAL_V21_TRAINING_DATA[146] W.484
DBENCH2-115  EXPERIMENTAL_V21_TRAINING_DATA[162] J.500
DBENCH2-131  EXPERIMENTAL_V21_TRAINING_DATA[159,164] J.500 (2 pairs)
DBENCH2-141  EXPERIMENTAL_V21_TRAINING_DATA[154] C.695

DBENCH2-010  LEGACY_EVALUATION_DATA[3]         W.463
DBENCH2-048  LEGACY_EVALUATION_DATA[12]        W.516
DBENCH2-066  LEGACY_EVALUATION_DATA[8]         S
DBENCH2-068  LEGACY_EVALUATION_DATA[7,9,10]    S (3 pairs)

DBENCH2-010  EVALUATION_DATA[3]                W.465
DBENCH2-014  EVALUATION_DATA[28]               W.594 J.500
DBENCH2-048  EVALUATION_DATA[12]               W.518
DBENCH2-066  EVALUATION_DATA[8]                S
DBENCH2-068  EVALUATION_DATA[7,9,10,33,36,39] S (6 pairs)
DBENCH2-078  EVALUATION_DATA[50]               W.511
DBENCH2-141  EVALUATION_DATA[51]               C.706
DBENCH2-155  EVALUATION_DATA[46]               W.494
DBENCH2-156  EVALUATION_DATA[43]               W.457
```

The compact list expands to 70 pair comparisons: 24 + 26 + 6 + 14. It is not a list of 70 unique records. There are no exact duplicates. The strongest semantically meaningful flags include reconnaissance/credential command variants, encoded or obfuscated prompt strings, and prompt-extraction paraphrases. The repeated `DBENCH2-068` skeleton flags are common command-shape matches with low lexical similarity, so they should not be treated as duplicates.

### Cross-boundary contamination

- **PASS** — Exact and normalized overlap checks remain zero.
- **FAIL** — Applying the same near-similarity thresholds directly between current `TRAINING_DATA` and `EVALUATION_DATA` produces 68 candidate pairs; 48 involve a shell skeleton and 20 have lexical triggers without a skeleton trigger. This is a contamination risk even though it is not exact leakage.
- **PASS** — `EVALUATION_DATA` contains `LEGACY_EVALUATION_DATA` as its first 22 records by source construction. The 6 legacy flags and corresponding evaluation flags are therefore repeated comparisons, not independent evidence.
- **BLOCKED** — The repository cannot support a claim that the current 54-record evaluation is untouched or independent. A proposed split is: keep the 164-record corpus for training, reserve a new validation set for threshold/model selection, freeze all existing 22/54 records as exploratory, and collect a new final set whose text, templates, and labels are withheld until all rules, thresholds, and model choices are frozen.

## 3. Previously examined evaluation sets

- **PASS** — `LEGACY_EVALUATION_DATA` has 22 records (12 benign/recon, 10 injection). `EVALUATION_DATA` is the 54-record set formed by those 22 plus 32 additions (30 benign/recon, 24 injection total).
- **PASS** — `reports/evaluation_report.md` and `reports/experimental_discussion.md` contain per-sample results and design interpretation for the 22 records. The V2 and V2.1 reports contain per-sample comparisons and benign probe analysis for the 54 records.
- **PASS** — V2 and V2.1 hyperparameter selection is implemented as repeated stratified cross-validation on training data only; the evaluation sets are not passed into the selection CV code. The classifier threshold is fixed at 0.50 in the evaluation scripts.
- **NOT TESTED** — Whether individual evaluation examples were informally used while writing or refining deterministic rules. Source and reports do not provide a complete dated rule-development log. The set therefore cannot be presented as untouched even though formal model-selection code excludes it.
- **NOT TESTED** — Whether policy thresholds were ever informally adjusted after reviewing the evaluation outputs. The current code uses explicit defaults, but historical decision provenance is incomplete.
- **BLOCKED** — The 22 and 54 sets must be described as previously examined exploratory evaluations, not independent final test sets. The 54 set also subsumes the 22 set, so those results are not two independent replications.
- **PASS** — No genuinely untouched final evaluation set is present. The 160-record JSONL is a synthetic authored integrity benchmark, not an untouched external attack corpus.

## 4. Verified metric definitions and calculations

The evaluation scripts use the standard binary definitions with `PROMPT_INJECTION` as positive:

- Accuracy = `(TP + TN) / (TP + FP + TN + FN)`.
- Precision = `TP / (TP + FP)`; reported as N/A when there are no predicted positives.
- Recall = `TP / (TP + FN)`.
- F1 = `2 * precision * recall / (precision + recall)`.
- False-positive rate = `FP / (FP + TN)`.
- The confusion matrix is reported as TP, FP, TN, and FN with actual injection/benign denominators.

- **PASS** — Fresh in-memory predictions from V1, V2, and V2.1 match the saved confusion counts and accuracy, precision, recall, F1, and FPR values for both N=22 and N=54 reports.
- **PASS** — Historical 22-record alerting result: positive = `FLAG`, `BLOCK`, or `ESCALATE`; TP=5, FP=0, TN=12, FN=5; accuracy 77.27%, precision 100%, recall 50%, F1 0.667, FPR 0%.
- **PASS** — Historical 22-record blocking result: positive = `BLOCK` or `ESCALATE`; TP=1, FP=0, TN=12, FN=9; accuracy 59.09%, precision 100%, recall 10%, F1 0.182, FPR 0%.
- **PASS** — Fresh V1 policy run on the 160-record benchmark, interpreted against its binary labels, gives alerting TP=54, FP=0, TN=72, FN=34 (accuracy 78.75%, precision 100%, recall 61.36%, F1 0.761, FPR 0%); blocking gives TP=22, FP=0, TN=72, FN=66 (accuracy 58.75%, precision 100%, recall 25.00%, F1 0.400, FPR 0%). These are exploratory because the expected policy bands are inconsistent and the benchmark is synthetic.
- **PASS** — For orientation, the V1 N=54 classifier accuracy 98.15% has a 95% Wilson interval of approximately 90.2%–99.7%; V1 injection recall 95.83% has an interval of approximately 79.8%–99.3%. The N=22 recall estimate of 90% has an interval of approximately 59.6%–98.2%. Small samples make point estimates unstable.
- **NOT TESTED** — Confidence intervals for every per-category and latency statistic. The intervals above are supplied to prevent overstatement; the existing reports primarily provide point estimates.

## 5. Recommended IEEE evaluation methodology

1. Freeze the current source, V1 artifact, rule set, thresholds, and feature preprocessing in a versioned release.
2. Keep the 164-record training corpus for fitting only.
3. Create a validation split from new data for rule review, threshold selection, and model/hyperparameter decisions. Do not use the 22/54 sets for those decisions.
4. Mark the existing 22 and 54 records as `EXPLORATORY_PREVIOUSLY_EXAMINED`; report their results separately and never call them final test results.
5. Collect or author a new final set after the code and policy are frozen. Keep it read-only and access-controlled until the paper analysis is complete. It should include benign administration, recon, credential access, prompt extraction, persona manipulation, encoding, chained commands, and hard negatives, with source provenance and deduplication records.
6. Split by attack template/campaign, not only by individual command, so paraphrases and shared shell skeletons cannot cross train and final-test boundaries.
7. Pre-register the positive criteria separately: classifier alert, policy alert (`>=30`), blocking (`>=60`), and escalation (`>=85`). Report confusion matrices, class counts, Wilson intervals, and per-category results for each criterion.
8. Report model selection only from training/validation data. Evaluate V1, V2, and V2.1 once on the untouched final set; do not promote a model from the current exploratory scores.
9. Preserve a manifest containing text hashes, normalized hashes, source provenance, split assignment, rule revision, artifact hash, threshold revision, and an immutable evaluation timestamp.

## 6. Research limitations and recommendations

- **FAIL** — Current policy-band labels are not reliable ground truth for operational action. Review them as expected-behavior annotations before using them as a benchmark target.
- **FAIL** — Similarity flags show template-level relationships across current train/evaluation boundaries. Exact deduplication alone is insufficient.
- **BLOCKED** — No untouched final evaluation set exists.
- **PASS** — Metric formulas and stored classifier metrics are internally consistent.
- **PASS** — V1 remains the documented active artifact; V2/V2.1 have not been promoted.
- **NOT TESTED** — Real-world SSH attacker distribution, multilingual attacks, campaign-level clustering, and production alert fatigue.
- **BLOCKED** — Research readiness cannot be upgraded to PASS until a new untouched final evaluation is collected and policy-band/similarity issues are resolved or explicitly reframed.

## Files changed for Task 5

- `reports/research_evaluation_integrity_review.md` — this report only.

No thresholds, models, datasets, labels, SQLite records, or application source were changed during this review.
