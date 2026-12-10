# DECEPTRA Model A Review Workbook Validation

**Validation date:** 2026-12-06  
**Source pilot:** `dataset/classifier/annotation_pilot_v1.csv`  
**Source pilot SHA-256:** `2d2caf68eb783da4795477d9d2abb6dcacec9d6b9d426ac31a8f3873a7589d05`

## Result

**PASS for independent human review preparation.** Both reviewer workbooks contain the same 20 source records in the same order. No labels were generated or entered. No TEST-partition records were included.

## Record and source integrity

| Check | Reviewer 1 | Reviewer 2 |
|---|---:|---:|
| Data records | 20 | 20 |
| Unique annotation IDs | 20 | 20 |
| IDs and order match original pilot | PASS | PASS |
| Source cells match original pilot across all 26 columns | PASS | PASS |
| Distinct sessions | 20 | 20 |
| Provenance values | 20 `PUBLIC_DATASET` | 20 `PUBLIC_DATASET` |
| TEST rows across all split columns | 0 | 0 |
| Reviewer label/rationale/confidence cells initially blank | 60/60 | 60/60 |
| Adjudicated label and notes initially blank | 40/40 | 40/40 |
| Confidence validation | Decimal 0 to 1 | Decimal 0 to 1 |
| Assigned reviewer input cells unlocked | 60 | 60 |
| Other review and adjudication fields hidden and locked | PASS | PASS |

The 26 source columns were compared row by row against the original pilot CSV, including the full redacted command, bounded context JSON, timestamp precision, event sequence, source file/line, provenance, and all split assignments. The reviewer and adjudication columns remain blank. The queue’s `UNKNOWN` pre-review metadata is retained and is not a human label.

## Split distribution

| Split field | TRAIN | VALIDATION | TEST |
|---|---:|---:|---:|
| Existing split | 15 | 5 | 0 |
| Session-held-out experimental split | 20 | 0 | 0 |
| Template-held-out experimental split | 8 | 12 | 0 |

## Reviewer field controls

- **Reviewer 1 workbook:** only `Reviewer 1 label`, `Reviewer 1 rationale`, and `Reviewer 1 confidence` cells for the 20 records are unlocked. Other reviewer fields and adjudication columns are hidden and locked.
- **Reviewer 2 workbook:** only `Reviewer 2 label`, `Reviewer 2 rationale`, and `Reviewer 2 confidence` cells for the 20 records are unlocked. Other reviewer fields and adjudication columns are hidden and locked.
- Confidence cells accept numeric decimals from 0 through 1, inclusive. The input fields start blank.
- Each workbook includes an `Instructions` sheet containing independent-review steps, evidence and rationale rules, confidence anchors, and the exact verdict, category, and behavior-tag values from schema version 1.0.0.

## Labels and review safeguards

No automatic or human labels were added. Both reviewers’ fields and the adjudication fields are empty in both workbooks. Instructions tell reviewers not to use rules, classifier predictions, policy actions, or AI predictions to create labels. They explain that Cowrie input establishes submission to the honeypot only, not successful execution or malicious intent. UNKNOWN and AMBIGUOUS are retained where evidence is insufficient or interpretations remain materially different.

## File integrity and outputs

The source pilot CSV remains unchanged with SHA-256 `2d2caf68eb783da4795477d9d2abb6dcacec9d6b9d426ac31a8f3873a7589d05`.

| Output | SHA-256 |
|---|---|
| `dataset/classifier/annotation_pilot_reviewer1.csv.xlsx` | `9c455fd9d9064f0e3628c06a8646bcc84392631ac9e773952d3ad3ce7257e69e` |
| `dataset/classifier/annotation_pilot_reviewer2.csv.xlsx` | `aae61a5d68a2063682267de1eb089cbce13d08a011ec7cb09b2da94c65a30220` |

Created or updated deliverables:

- `reports/DECEPTRA_MODEL_A_REVIEWER_INSTRUCTIONS.md`
- `dataset/classifier/annotation_pilot_reviewer1.csv.xlsx`
- `dataset/classifier/annotation_pilot_reviewer2.csv.xlsx`
- `reports/DECEPTRA_MODEL_A_REVIEW_WORKBOOK_VALIDATION.md`

No production code, raw Cowrie logs, processed Cowrie exports, annotation queue, split files, or model artifacts were modified. No model was trained.

## Limitations

The workbooks prepare independent review but do not perform annotation or adjudication. Excel sheet protection is an editing safeguard, not a replacement for controlled reviewer access. Reviewer decisions still require independent completion and later adjudication. Completion of this pilot alone does not authorize model training or evaluation use. The saved files were reopened with Artifact Tool and their OOXML protection and validation settings were checked; they were not manually exercised in Microsoft Excel.
