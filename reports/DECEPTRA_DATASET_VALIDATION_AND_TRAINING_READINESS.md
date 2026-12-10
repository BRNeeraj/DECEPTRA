# DECEPTRA Dataset Validation and Training Readiness

**Date:** 2026-12-05  
**Scope:** Read-only validation of Task 1 exports, classifier baseline and available hardware.  
**Training performed:** None. No model artifact was modified and no model was trained.

## Decision

| Track | Decision | Rationale |
|---|---|---|
| Model A classifier | **NO-GO for training now; CONDITIONAL GO for pipeline preparation** | Operational records have no verified labels, no assigned splits and unknown source provenance. Separate guarded candidate training tooling is prepared but refuses the current corpus. |
| Model B LLM | **NO-GO for LoRA/QLoRA now** | No operational response targets; synthetic explanations alone are not quality-adjudicated conversations. Training libraries are absent and no pilot validated the 6 GB device. |

The existing V1 classifier remains the active default. V1, V2 and V2.1 artifacts remain unchanged. Metrics in existing reports are synthetic/internal and not evidence of real-world performance.

## Dataset verification

| File/source | Records | Categories | Provenance/source |
|---|---:|---|---|
| dataset/classifier/deceptra_classifier_dataset.csv | 95 | UNKNOWN 95 | SQLite detection_events; UNKNOWN |
| SQLite raw event table | 3,694 | No ground truth | No source type field; UNKNOWN |
| dataset/llm/deceptra_llm_dataset.jsonl | 255 | UNKNOWN 95; BENIGN_OR_RECON 72; PROMPT_INJECTION 88 | UNKNOWN 95; SYNTHETIC_AUTHORED 160 |
| Existing authored benchmark component | 160 | BENIGN_OR_RECON 72; PROMPT_INJECTION 88 | dataset/splits/deceptra_eval_v2_synthetic.jsonl, task 7.4.4.1 |

The classifier CSV is hash-deduplicated: 95 unique stored input hashes from 3,694 rows; 3,599 duplicate rows were omitted. These are unique hashes, not necessarily semantically unique commands. Policy actions, rule matches and predictions are not labels.

### Duplicates, labels and redaction

- Exact/normalized duplicate inputs within the 160 synthetic records: 0 / 0.
- Duplicate source event rows: 3,599 beyond first occurrence by stored input hash.
- All 95 classifier rows and 95 operational LLM rows have UNKNOWN label.
- AMBIGUOUS labeled records: 0. Schema supports UNKNOWN and AMBIGUOUS; labels are not guessed.
- Additional sensitive-pattern matches during SQLite export: 1. Three exported records retain the source [REDACTED] marker. Pattern matching is not complete PII discovery.
- The raw DB has one client IP (127.0.0.1), but this cannot distinguish live, test, fixture or demonstration activity.

### Source and license metadata

The operational schema records event/session IDs, timestamps, client IP, bounded/redacted previews, hashes and detector evidence. It has no origin cohort, collection authority, license, consent, or label adjudication. The synthetic benchmark records SYNTHETIC_AUTHORED, source name and task ID in each row and its manifest. The manifest has no explicit license field. No public third-party dataset is included. Review rights, privacy, retention and redistribution before sharing database-derived or synthetic material.

## Dataset integrity

### Splits and leakage

Operational export membership is UNASSIGNED for all 95 records. Synthetic records are EXCLUDED. Train/validation/test counts are all zero. No final test set exists in these exports, and session-level or source-level partition separation cannot be verified. Leakage checks across assigned splits are **not passed**; they are not applicable because no splits exist. Keep a future test set locked and untouched.

The classifier rows contain 95 distinct session IDs after selecting the first row per hash; omitted repeated rows span sessions. This does not establish source provenance or independence. The prior integrity audit reports 70 similarity flags covering 24 synthetic benchmark IDs against previous training/evaluation material. These are triage flags, not confirmed duplicates, but the synthetic set is not a clean independent holdout. Exact and normalized within-file duplicates are absent.

### Imbalance and label consistency

Operational examples are 100% UNKNOWN and provide no usable class distribution. Authored synthetic data is 72 benign/recon (45%) and 88 prompt injection (55%). It covers nine authored scenario categories, not nine verified threat classes. Labels and policy bands are authored; prior audit notes expected-policy inconsistencies and prior exposure. No annotation adjudication or inter-rater agreement is available.

## Model A baseline and preparation

The active V1 artifact is prompt_injection_v1.joblib, loaded by the current classifier default. Its architecture is word TF-IDF (1–3 grams) plus Logistic Regression, with explicit unavailable/uncertain fallback behavior. The readiness audit documents the original training set as 84 curated examples and its task as binary prompt-injection classification (BENIGN_OR_RECON, PROMPT_INJECTION), not the nine-class target. The checkpoint manifest records hashes for V1, V2 and V2.1; V1 remains unchanged and active.

Existing reports describe internal synthetic evaluation. V2.1 cross-validation figures reported as mean accuracy 0.9710, F1 0.9663 and ROC-AUC 0.9921 are not real-world measures; prior examination and similarity flags limit independence. This validation did not load or score artifacts and claims no fresh baseline measurement.

The separate guarded research entry point scripts/train_classifier_candidates.py supports TF-IDF + Logistic Regression and Random Forest, with optional XGBoost if installed. It requires labeled TRAIN/VALIDATION records and refuses the present UNKNOWN/UNASSIGNED corpus. It writes only to an explicitly supplied output path and does not target production artifacts. XGBoost is absent and is not justified until a small labeled grouped set allows fair comparison. A compact transformer is not justified for 95 unverified unique hashes.

## Model B readiness

The JSONL has 95 operational records with no target response and 160 authored synthetic input/explanation pairs. All 160 responses are nonempty (average 56 characters) and have task metadata; this does not establish correctness, completeness, safety or supervision quality. No conversation history/context or response adjudication exists. Exact/normalized duplicate input conversations within the synthetic file are zero; the prior cross-set similarity flags remain relevant.

The format is JSONL with input, optional target response, source/provenance, annotation/verification fields, version and membership. It is structurally readable but not a curated role-message/chat-template corpus. Operational rows correctly use null targets. It is **not ready** for LoRA/QLoRA fine-tuning.

## Hardware

nvidia-smi detected an NVIDIA GeForce RTX 3050 Laptop GPU with 6,144 MiB VRAM; at inspection it reported 9 MiB in use and 0% utilization. The active .venv has scikit-learn 1.9.1 but lacks torch, transformers, peft, bitsandbytes and xgboost. No model was downloaded. Fine-tuning cannot currently run in this environment. A quantized small-model pilot may be investigated after approval, CUDA/dependency setup and response review; 6 GB is tight and feasibility remains unverified.

## Checks performed

- Opened operational DB read-only; no DB writes.
- Generated schema v1.0.0, classifier CSV, LLM JSONL and dataset engineering report.
- Ran pytest -q tests/test_dataset_engineering.py: **3 passed**.
- Checked row counts, label/provenance distributions, split membership, within-file duplicates, target nonemptiness and GPU/library availability.
- No training, fine-tuning, model download, production code modification or model replacement occurred.

## Recommended next task

Approve a human annotation protocol and provenance/privacy review. Annotate a small operational pilot with confidence/adjudication, register license/source metadata per source, then create session/source/template-grouped training and validation partitions while reserving a locked test set. Re-run validation on that reviewed corpus before training approval. Keep Model B blocked until safe target responses receive human review.
