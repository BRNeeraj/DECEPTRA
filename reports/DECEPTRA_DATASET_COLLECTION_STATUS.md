# DECEPTRA Dataset Collection Status

**Status date:** 2026-12-05  
**Collection scope:** Public prompt-injection corpus acquisition, local SQLite export, preprocessing, output generation, and comparison with the dataset.zip inventory supplied by the user.  
**Training:** Not started.

## Finding

Dataset engineering had been only partially completed when the prior archive was reviewed. The earlier exports were produced in the workspace after that archive snapshot, but Cowrie and public datasets were absent. Since then, one small public prompt-injection dataset has been downloaded, source-pinned, registered, processed and incorporated into the classifier and LLM dataset files. Cowrie logs remain uncollected.

The archive inventory described by the user is therefore stale relative to current workspace outputs. I did not find a dataset.zip in the project workspace or the searched Desktop/Downloads locations, so I could not inspect archive members directly. Based on the provided archive inventory, the following current files were not included in that archive:

- dataset/classifier/deceptra_classifier_dataset.csv — 757 records.
- dataset/llm/deceptra_llm_dataset.jsonl — 917 records.
- dataset/raw/deepset_prompt_injections/train.jsonl — 546 publisher-train records.
- dataset/raw/deepset_prompt_injections/test.jsonl — 116 publisher-test records.
- dataset/raw/deepset_prompt_injections/source_manifest.json — revision, hashes, source/license notes and split counts.
- dataset/raw/source_register.json — source status for local SQLite, deepset, and Cowrie candidate source.
- dataset/processed/deepset_prompt_injections.jsonl — 662 processed public records.
- scripts/collect_public_prompt_injection.py and scripts/prepare_datasets.py.
- dataset/schema.json.
- reports/DECEPTRA_DATASET_ENGINEERING_REPORT.md and this report.

## Source inventory and records

| Source | Acquired/exported | Raw records | Processed/export records | Provenance | Labels |
|---|---|---:|---:|---|---|
| DECEPTRA operational SQLite: data/deceptra_events.db:detection_events | Read-only export | 3,694 | 95 unique input hashes | UNKNOWN | UNKNOWN 95; detector outputs not used as labels |
| deepset/prompt-injections, pinned revision 4f61ecb038e9c3fb77e21034b22511b523772cdd | Downloaded through Hugging Face dataset API | 662 | 662 | PUBLIC_CORPUS | Publisher-labeled: BENIGN_OR_RECON 399; PROMPT_INJECTION 263 |
| Existing DECEPTRA authored synthetic benchmark | Already present; not a downloaded source | 160 | Included only in LLM JSONL | SYNTHETIC_AUTHORED | BENIGN_OR_RECON 72; PROMPT_INJECTION 88 |
| University of Canberra “Dolphins with Lasers” Cowrie dataset | Discovered, not downloaded | 0 locally | 0 locally | Reported Cowrie honeypot data, 2022-2024 | Not inspected |

Totals are not interchangeable: the local SQLite raw count has duplicates; the public corpus contains its own publisher train/test split; synthetic examples are not observed events. The classifier CSV has 757 rows (95 local + 662 public). The LLM JSONL has 917 rows (95 local + 662 public + 160 synthetic); only the synthetic segment has response text, and those responses are not adjudicated. No records from the Cowrie candidate are included.

## Labels, splits and duplicates

The public source uses integer label 0 for legitimate requests and 1 for injection/attack. These are preserved in publisher_label, with the mapped category, pinned source revision, license note and publisher split. They are **publisher-provided labels, not independently re-verified**. The official 546/116 split is retained as TRAIN/TEST; test records remain in the file but must remain untouched for final evaluation.

| Source/split | Records | BENIGN_OR_RECON | PROMPT_INJECTION | UNKNOWN |
|---|---:|---:|---:|---:|
| deepset publisher train | 546 | 343 | 203 | 0 |
| deepset publisher test | 116 | 56 | 60 | 0 |
| SQLite deduplicated export | 95 | 0 | 0 | 95 |
| Authored synthetic benchmark | 160 | 72 | 88 | 0 |

Duplicate findings:

- SQLite: 3,694 raw rows, 95 distinct stored hashes, and 3,599 duplicate rows beyond the first matching hash; canonical export retains one representative per hash.
- deepset: zero exact duplicates within train or test and zero normalized text overlap across the publisher train/test split.
- Normalized exact text overlap between the current SQLite export and deepset: zero.
- Synthetic benchmark: zero exact/normalized within-file duplicates. The earlier integrity audit flags 70 similarity pairs across 24 synthetic IDs against prior training/evaluation material; those similarity flags are not proven duplicates and remain a leakage caveat.
- Similarity between the public corpus and the synthetic benchmark/prior corpora has not been exhaustively audited. Do not claim global leakage clearance.

## Cowrie collection status

No Cowrie log files were present in the project. The source register includes the discovered University of Canberra dataset, which describes 1,069,391 connections collected from July 2022 through October 2024 and lists CC BY 4.0. A direct anonymous API request returned HTTP 403; downloadable file size/schema, access conditions and privacy fields were not confirmed. It is therefore registered as DISCOVERED_NOT_DOWNLOADED, and its reported record count is not counted as locally collected. Do not redistribute or ingest it until access, exact files, license terms and privacy risks are reviewed.

No project-owned live Cowrie log export was available. Existing DECEPTRA SQLite rows have only loopback client IP and event/session metadata, which cannot distinguish live sessions from tests, fixtures or demonstrations.

## Preprocessing and generated outputs

Preprocessing is implemented in scripts/collect_public_prompt_injection.py and scripts/prepare_datasets.py. The collector fetches the pinned public source’s provided splits and emits raw JSONL plus a source manifest; the preparation script opens SQLite in read-only/query-only mode, redacts sensitive-pattern matches, deduplicates by stored input hash, reconstructs per-session sequence order where possible, and emits CSV/JSONL and a quality report.

Sensitive handling: SQLite export applied one additional regex redaction match; source previews already contain three [REDACTED] markers across canonical rows. This is not comprehensive PII detection. The public corpus was not automatically redacted or altered; source strings are preserved. Review it before external sharing.

The classifier output combines labeled public records and UNKNOWN local records, but does not train anything. Membership values distinguish public TRAIN/TEST from local UNASSIGNED. The synthetic examples remain EXCLUDED. The LLM file is structural only: public and SQLite records have null response targets. No LLM training-ready conversation corpus exists.

## License and attribution

- deepset repository card lists Apache-2.0, while the dataset metadata reports CC-BY-4.0. The source manifest records both; retain attribution and resolve applicable dataset terms before redistribution.
- Synthetic benchmark: source task/authorship metadata is in its checked-in JSONL and manifest, but no explicit license field was found.
- Local SQLite telemetry: no source license, collection authority, consent or retention metadata is present.
- Cowrie candidate listing reports CC BY 4.0, but download conditions and data-level privacy details are unverified.

## Remaining work

1. Resolve access and privacy review for a Cowrie log source; then acquire and register exact files with checksums before claiming Cowrie collection.
2. Add source/license metadata for existing synthetic samples and review redistribution rights.
3. Human-review/adjudicate public source labels for DECEPTRA taxonomy fit; do not promote publisher labels as verified ground truth.
4. Review privacy/redaction needs, annotation authority and retention for local SQLite data before external sharing.
5. Run cross-source near-duplicate checks, including public versus synthetic and prior model training/evaluation corpora; retain public test rows locked.
6. Curate target responses for Model B; current public/SQLite records do not provide suitable responses.
7. Recreate dataset.zip from current workspace outputs only when requested; do not treat the earlier archive as complete.

## References

- deepset source card and split metadata: https://huggingface.co/datasets/deepset/prompt-injections
- Hugging Face dataset rows API used by the reproducible collector: https://datasets-server.huggingface.co/
- University of Canberra Cowrie dataset listing: https://researchdata.canberra.edu.au/datasets/5tvf5fjxxw/1
- Cowrie project format and overview: https://cowrie.org/
