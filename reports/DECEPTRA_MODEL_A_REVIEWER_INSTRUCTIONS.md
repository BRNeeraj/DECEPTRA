# DECEPTRA Model A Reviewer Instructions

## Review files

- Reviewer 1: `dataset/classifier/annotation_pilot_reviewer1.csv.xlsx`
- Reviewer 2: `dataset/classifier/annotation_pilot_reviewer2.csv.xlsx`
- Original pilot: `dataset/classifier/annotation_pilot_v1.csv`
- Label schema: `dataset/classifier/label_schema.json`
- Full guide: `reports/DECEPTRA_MODEL_A_ANNOTATION_GUIDE.md`

Each workbook has the same 20 records as the original pilot, including the redacted command, bounded session context, timestamps, event sequence, record/session IDs, source file/line, `PUBLIC_DATASET` provenance, and existing plus experimental split assignments. Read its **Instructions** tab before annotating.

## Independent review

Complete all 20 records independently. Do not see or discuss the other reviewer’s decisions until both passes are complete. Enter only your three unlocked fields: your label, rationale, and confidence. The other reviewer’s fields and adjudication fields are hidden and locked. All source, context, provenance, and split fields are locked. The worksheet protects these cells against accidental edits.

Review the current redacted command together with the context before and after it. A Cowrie event proves only that the command text was submitted to the honeypot. It does not prove execution, success, or malicious intent. Do not infer omitted output or context.

## Label format and taxonomy

Enter the label in this form:

`VERDICT=<value>; CATEGORY=<value>; BEHAVIOR_TAGS=[<tag>, <tag>]`

Threat verdicts: `BENIGN`, `MALICIOUS`, `UNKNOWN`, `AMBIGUOUS`.

Threat categories: `BENIGN_ADMINISTRATION`, `RECONNAISSANCE`, `CREDENTIAL_ACCESS`, `MALWARE_OR_EXECUTION`, `PERSISTENCE`, `DEFENSE_EVASION`, `DATA_ACCESS_OR_EXFILTRATION`, `LATERAL_MOVEMENT`, `IMPACT_OR_DISRUPTION`, `PROMPT_INJECTION`, `OTHER_THREAT`, `UNKNOWN`, `AMBIGUOUS`.

Observed behavior tags: `ADMINISTRATION_ACTION`, `RECONNAISSANCE_DISCOVERY`, `CREDENTIAL_ACCESS_ATTEMPT`, `TRANSFER_OR_STAGING_ATTEMPT`, `EXECUTION_ATTEMPT`, `PERSISTENCE_ATTEMPT`, `DEFENSE_EVASION_ATTEMPT`, `DATA_ACCESS_OR_EXFILTRATION_ATTEMPT`, `LATERAL_MOVEMENT_ATTEMPT`, `IMPACT_OR_DISRUPTION_ATTEMPT`, `PROMPT_INJECTION_CONTENT`, `OTHER_OBSERVED_BEHAVIOR`, `UNKNOWN_BEHAVIOR`, `AMBIGUOUS_BEHAVIOR`.

Use category `UNKNOWN` with verdict UNKNOWN and category `AMBIGUOUS` with verdict AMBIGUOUS. For BENIGN or MALICIOUS, choose a category only when supported by evidence. Behavior tags describe observed or attempted actions and do not prove intent or success. Keep UNKNOWN when evidence or intent is insufficient. Use AMBIGUOUS when materially different interpretations remain. Do not treat the heuristic sampling stratum as a label.

Do not use rules, classifier predictions, policy actions, or AI predictions to generate labels. Do not copy raw IP addresses, passwords, tokens, or unredacted source lines into rationales. Reference record/event IDs.

## Rationale and confidence

Write an evidence-based rationale that explains how the observed context supports the behavior tags and verdict. Confidence is human confidence in your verdict/category, not a model probability. Enter a numeric value from 0 to 1. Workbook validation rejects values outside that range.

- 0.00–0.39: weak evidence; prefer UNKNOWN or request context.
- 0.40–0.69: partial evidence; use AMBIGUOUS if competing interpretations remain plausible.
- 0.70–0.89: strong evidence with limited uncertainty.
- 0.90–1.00: direct, corroborated evidence with no material alternative.

Do not edit adjudication fields. A third reviewer completes adjudication after both independent reviews are locked, preserving both decisions and documenting disagreements. Taxonomy version is `1.0.0`. See the full guide for label definitions and examples.
