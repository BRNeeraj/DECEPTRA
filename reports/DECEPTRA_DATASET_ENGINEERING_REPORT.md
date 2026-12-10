# DECEPTRA Dataset Engineering Report

Version: 1.0.0. No model training or LLM fine-tuning performed.

## Source inventory
| Source | Raw | Exported | Provenance |
|---|---:|---:|---|
| SQLite detection_events | 3694 | 95 | UNKNOWN |
| Public deepset/prompt-injections | 662 | 662 | PUBLIC_CORPUS |
| Authored synthetic benchmark | 160 | 160 | SYNTHETIC_AUTHORED |

SQLite schema includes event/session IDs, timestamp, client IP, redacted preview/hash, detector output and latency. It has no source or ground-truth field. Loopback and session IDs cannot establish live/test/fixture/demo origin. Detector output is metadata only. DB opened read-only.

## Counts and labels
- Raw rows: 3694; distinct hashes: 95; repeated rows: 3599
- Rows skipped as duplicates: 3599; unique SQLite records exported: 95
- Session IDs: 1816; ordered by timestamp within session; independence is unverified.
- Empty previews: 1; additional sensitive matches redacted: 1
- SQLite labels: UNKNOWN=95. No labels inferred from detector output.
- Public publisher labels: {'BENIGN_OR_RECON': 399, 'PROMPT_INJECTION': 263}; source labels retained without independent adjudication.
- Provenance: UNKNOWN=95; PUBLIC_CORPUS=662; synthetic authored=160.
- One UNKNOWN example: event evt_f1cef5a1ddc44bb883c9eb3e2018a861; no AMBIGUOUS records were assigned without review.
- Synthetic label counts: {'BENIGN_OR_RECON': 72, 'PROMPT_INJECTION': 88}; synthetic rows are excluded from membership and not observed attacks.

## Data quality, licensing and privacy
No source provenance, ground truth, annotation or confidence exists for SQLite rows. Hash deduplication can remove useful session context. Bounded previews and regex redaction cannot guarantee PII removal; raw IP, username and explanations are omitted. Collection authority, retention basis and consent cannot be established; review before annotation/sharing. Public and synthetic source license metadata are retained in their source manifests. SQLite memberships UNASSIGNED; public publisher split preserved; synthetic EXCLUDED.

## Readiness
Model A: NOT READY. All operational labels are UNKNOWN; annotation, provenance verification, privacy review and leakage-safe grouping are blockers.

Model B: NOT READY. No operational target responses. Synthetic explanations remain authored, excluded and require review. Curated safe prompt/response targets and license/privacy review are needed.

## Outputs
- Classifier CSV: C:/Users/nerun/Desktop/DECEPTRA/dataset/classifier/deceptra_classifier_dataset.csv
- LLM JSONL: C:/Users/nerun/Desktop/DECEPTRA/dataset/llm/deceptra_llm_dataset.jsonl
- Schema: dataset/schema.json
- Raw policy action distribution (not labels): {'ALLOW': 3546, 'FLAG': 138, 'BLOCK': 6, 'ESCALATE': 4}
