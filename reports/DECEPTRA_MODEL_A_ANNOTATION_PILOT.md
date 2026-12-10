# DECEPTRA Model A Annotation Pilot

**Pilot artifact:** `dataset/classifier/annotation_pilot_v1.csv`  
**Queue source:** `dataset/classifier/annotation_queue.csv`  
**Queue records:** 209  
**Pilot records:** 20  
**Status:** Prepared for two independent human reviewers; no labels assigned.

## Sample selection

The pilot was drawn only from the existing Cowrie annotation queue. Selection was deterministic: candidates were ordered by SHA-256 of the fixed pilot-version prefix plus `annotation_id`, then selected by stratum quota with round-robin coverage of the original TRAIN/VALIDATION membership. To keep the existing TEST partitions untouched, a candidate was eligible only if it was not in TEST in any of the three queue split columns (`existing_split`, `session_heldout_experimental_split`, or `template_heldout_experimental_split`). This yielded 74 eligible records. All 5 eligible credential-signal candidates were included; the queue has nine such candidates overall, four of which fell into a TEST partition and were therefore excluded. The stratum is a sampling aid, not a behavior label or ground truth.

| Sampling stratum | Pilot records |
|---|---:|
| `credential_access_signal` | 5 |
| `transfer_or_staging_signal` | 1 |
| `execution_or_chained_signal` | 3 |
| `discovery_signal` | 4 |
| `common_shell_or_mode_command` | 4 |
| `uncertain_or_other` | 3 |
| **Total** | **20** |

The pilot retains the redacted command, bounded prior/following session context, event timestamp/sequence, session and record identifiers, source file/line, `PUBLIC_DATASET` provenance, original split fields, and original heuristic sampling metadata. Each row represents a distinct session: 20 unique sessions. The pre-review queue value is preserved in `queue_verdict_before_review` for traceability and is explicitly not a reviewer label; every queue value is `UNKNOWN`.

| Preserved split field | TRAIN | VALIDATION | TEST |
|---|---:|---:|---:|
| Existing split | 15 | 5 | 0 |
| Session-held-out experimental split | 20 | 0 | 0 |
| Template-held-out experimental split | 8 | 12 | 0 |

All TEST counts are zero by design. Split memberships are copied unchanged from the queue; this pilot does not alter split files or define new splits.

## Independent review instructions

1. Assign two reviewers who can work independently. Give each reviewer the same pilot CSV, but do not let them see the other reviewer’s entries or discuss individual records until both passes are complete.
2. Review the redacted current command with its bounded `context_before_json` and `context_after_json`. Treat it as a submitted input, not proof of execution, success, or intent. Use source IDs and event sequence for evidence; do not seek or copy raw secrets/IPs into rationales.
3. In only your own reviewer columns, record a label using the schema in `dataset/classifier/label_schema.json`. Include verdict and category (for example, `UNKNOWN / UNKNOWN`) and behavior tags in the label text as applicable. Behavior tags describe observed/attempted behavior and do not establish maliciousness. Do not treat the queue stratum as a label.
4. Record a concise evidence-based rationale. Enter confidence as a numeric value from 0 to 1, following the guide’s confidence anchors. Use `UNKNOWN` when evidence is insufficient and `AMBIGUOUS` when material interpretations remain unresolved; preserve alternatives in rationale.
5. Do not fill `Adjudicated label` or `Adjudication notes` during independent review. After both reviews are locked, an adjudicator compares the two records, retains both original decisions, documents disagreements and evidence, and fills these fields. Never silently overwrite a reviewer’s judgment.
6. Keep the artifact in the Cowrie `PUBLIC_DATASET` cohort. Do not merge it with synthetic examples or publisher-labeled datasets. Do not use pilot rows for training until annotations, adjudication, label provenance, leakage review, and evaluation-plan approval are complete.

## Limitations and handling

This is a small, coverage-oriented annotation workflow pilot, not a random sample, prevalence estimate, class-balanced corpus, or model evaluation set. Sampling strata are heuristic and may not correspond to the final taxonomy. Credential candidates are overrepresented relative to the queue because all eligible examples were intentionally included; TEST-assigned credential candidates were excluded to preserve the test partitions. The original queue contains one record per session, and the pilot preserves this session-level uniqueness. Context remains bounded; reviewers must retain `UNKNOWN` where it is insufficient. Existing redaction is pattern-based and may miss unusual or encoded secrets. The queue identifies the public corpus provenance, but the license/attribution details should be verified against the source dataset documentation before redistribution or downstream use.

No labels, confidence values, rationales, adjudications, training artifacts, model changes, production changes, raw Cowrie changes, processed Cowrie changes, or split changes were made.

## Validation and artifact lineage

- Queue rows read: 209; selected eligible candidates: 74; pilot rows written: 20.
- Distinct annotation IDs: 20; distinct sessions: 20.
- Reviewer/adjudication fields are blank in every row.
- Context JSON parsed before writing and was serialized as valid JSON.
- Source queue SHA-256: `4f016532ea8f19011e0ad6cf2384e58aa69ea6d0e5ad463f9ee7ba5c20be06a8`.
- Pilot CSV SHA-256: `2d2caf68eb783da4795477d9d2abb6dcacec9d6b9d426ac31a8f3873a7589d05`.
