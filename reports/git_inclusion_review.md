# DECEPTRA — Final Git Inclusion Review

**Project:** DECEPTRA: Adaptive LLM Honeypot with Real-Time Threat Classification  
**Review Date:** 2026-12-09  
**Base Commit:** `cafd212` (`main`)  
**Scope:** Strictly read-only review of all `9` modified tracked files, `193` untracked git-visible files (`202` total), and ignored paths. Zero files were staged, committed, pushed, moved, deleted, or modified.

**Classification Key:**
- **`REQUIRED`**: Application source, automated tests, required model artifacts, essential configuration & dependency manifests.
- **`INCLUDE`**: Useful documentation, completed audit/verification reports, demo screenshots, core reproducibility fixtures/schemas.
- **`OPTIONAL`**: Final presentation, IEEE paper PDF, Phase 2 research/annotation working documents, or experimental candidate artifacts requiring explicit maintainer choice.
- **`EXCLUDE`**: Must **not** be committed — temporary/draft files, hidden previews, exact duplicates, personal reviewer metadata, unreviewed AI-draft workbooks, typo/scratch artifacts, secrets, caches, runtime SQLite DBs, and oversized external corpora.

---

## 1. File-by-File Inclusion / Exclusion Table

### A. Tracked Modified Files (`9`)

| Path | Class | Rationale |
|---|---|---|
| `.env.example` | **REQUIRED** | Safe local configuration template (placeholder key only). |
| `.gitignore` | **REQUIRED** | Excludes `.env`, `data/`, `.venv*`, caches, backups, archives, and ~2.55 GB Cowrie corpora. Verified not ignoring any `.joblib`, source, test, or doc file. |
| `README.md` | **REQUIRED** | Primary project architecture, installation, and safety documentation. |
| `requirements.txt` | **REQUIRED** | Pinned Python 3.12 runtime dependencies. |
| `app/__init__.py` | **REQUIRED** | Core package marker. |
| `app/detection/__init__.py` | **REQUIRED** | Detection public API exports. |
| `app/emulator/__init__.py` | **REQUIRED** | Virtual filesystem & shell emulator exports. |
| `app/firewall/__init__.py` | **REQUIRED** | `ResponseFirewall` public exports. |
| `app/honeypot/__init__.py` | **REQUIRED** | SSH honeypot public exports. |

### B. Application Source & Model Artifacts (`app/`, `36` untracked files)

| Path(s) | Class | Rationale |
|---|---|---|
| `app/main.py`, `app/dashboard/__init__.py`, `app/dashboard/router.py`, `app/dashboard/templates/dashboard.html` | **REQUIRED** | FastAPI entry point, API routes, and `#0B1120` Enterprise SOC UI. |
| `app/detection/contracts.py`, `normalizer.py`, `pipeline.py`, `policy.py`, `scoring.py` | **REQUIRED** | Core threat detection pipeline (`ALLOW`/`FLAG`/`BLOCK`/`ESCALATE`). |
| `app/detection/rules/{__init__.py,base.py,definitions.py,engine.py}` | **REQUIRED** | Deterministic rule engine. |
| `app/detection/classifier/{__init__.py,base.py,dataset.py,fallback.py,model.py}` | **REQUIRED** | Offline classifier wrapper & fallback handler. |
| `app/detection/classifier/artifacts/prompt_injection_v1.joblib` (`38,552` B) | **REQUIRED** | Active default production V1 classifier artifact (SHA-256 `b2962be0...50599`). |
| `app/detection/classifier/artifacts/prompt_injection_v2.joblib` (`52,424` B), `prompt_injection_v2_1.joblib` (`78,216` B) | **OPTIONAL** | Experimental candidate `.joblib` artifacts referenced by evaluation scripts/tests (`test_detection_classifier.py`). Recommended to keep as small experimental assets if evaluation suite is included. |
| `app/emulator/{filesystem.py,shell.py}` | **REQUIRED** | Per-session in-memory VFS & deterministic Linux shell emulator. |
| `app/firewall/response_firewall.py` | **REQUIRED** | Post-LLM output validation & sanitization firewall. |
| `app/honeypot/{auth.py,config.py,server.py,session.py}` | **REQUIRED** | Loopback Paramiko SSH listener and session isolation. |
| `app/llm/{__init__.py,client.py,config.py,generator.py}` | **REQUIRED** | Optional Gemini Interactions API integration & fallback config. |
| `app/storage/{__init__.py,models.py,repository.py,schema.py}` | **REQUIRED** | SQLite forensic repository & credential-redaction persistence. |
| `app/detection/pipeline.py.backup` *(currently ignored)* | **EXCLUDE** | Obsolete pre-refactor backup copy (`23,139` B); unused by app/tests. |

### C. Tests, Fixtures, Configuration & Reproducibility Scripts (`44` files)

| Path(s) | Class | Rationale |
|---|---|---|
| `requirements-dev.txt` | **REQUIRED** | Declares `pytest` + `-r requirements.txt`. |
| `USER_GUIDE.txt` | **INCLUDE** | Step-by-step Windows setup, SSH demo, and troubleshooting manual. |
| `tests/conftest.py` | **REQUIRED** | Registers `@pytest.mark.cowrie_corpus` marker cleanly. |
| `tests/fixtures/cowrie/**` (`9` files, `15,590` B) | **REQUIRED** | Enables full `470`-test core suite execution on a fresh checkout without 2.55 GB Cowrie data. |
| `tests/test_{dashboard,detection_*,filesystem,honeypot_*,llm_adaptive,main,shell,storage_sqlite}.py` (`17` modules) | **REQUIRED** | Core unit & integration test suite. |
| `tests/test_{cowrie_processing,dataset_engineering,model_a_annotation_prep}.py` (`3` modules) | **REQUIRED** | Dataset & annotation preparation tests. *(Note: `test_dataset_engineering.py` reads `dataset/classifier/deceptra_classifier_dataset.csv`, `dataset/llm/deceptra_llm_dataset.jsonl`, `dataset/raw/deepset_prompt_injections/source_manifest.json`, `dataset/schema.json`; `test_model_a_annotation_prep.py` reads `dataset/classifier/annotation_queue.csv` and `label_schema.json`.)* |
| `experiments/{evaluate_pipeline.py,evaluate_v1_v2_v21.py,evaluate_v1_vs_v2.py}` | **INCLUDE** | Reproducible model/pipeline comparison experiments. |
| `scripts/validate_synthetic_eval_v2.py`, `scripts/verify_gemini_connectivity.py` | **INCLUDE** | Documented benchmark integrity validator & safe Gemini diagnostic probe. |
| `scripts/{collect_public_prompt_injection.py,prepare_datasets.py,prepare_model_a_annotation.py,process_cowrie_dataset.py,train_classifier_candidates.py}` | **INCLUDE** | Phase 1/2 data-engineering & training reproduction scripts (`process_cowrie_dataset.py` and `prepare_model_a_annotation.py` imported by tests). |
| `scripts/create_model_a_batch0{3,4,5,6}.py` (`4` scripts) | **OPTIONAL** | Phase 2 annotation-batch Excel generators (require `openpyxl`, not listed in `requirements*.txt`). |

### D. Root Deliverables, Research Documents & Drafts (`10` untracked files)

| Path | Size (B) | Class | Rationale |
|---|---:|---|---|
| `USER_GUIDE.txt` | 16,794 | **INCLUDE** | Documented user guide (also listed above). |
| `requirements-dev.txt` | 71 | **REQUIRED** | Test dependency manifest. |
| `DECEPTRA_BCY586_Phase1.pptx` | 1,937,360 | **OPTIONAL** | Final-year Phase 1 presentation slides (user deliverable). |
| `DECEPTRA_IEEE_Paper_v5.pdf` | 241,865 | **OPTIONAL** | Academic paper PDF (verify final metric currency before public release). |
| `DECEPTRA_PROGRESS_AUDIT.md` | 38,114 | **OPTIONAL** | Early progress audit log (superseded in parts by later Task 8/9 audits). |
| `DECEPTRA_Model_A_Annotation_Batch_02_AI_DRAFT.xlsx` | 16,414 | **EXCLUDE** | Unreviewed AI-draft annotation workbook (`UNREVIEWED — AI suggestion only`). |
| `DECEPTRA_Model_A_Annotation_Batch_02_REVISED_AI_DRAFT.xlsx` | 19,817 | **EXCLUDE** | Exact SHA-256 duplicate of `dataset/annotation_batches/archive/DECEPTRA_Model_A_Annotation_Batch_02_REVISED_AI_DRAFT.xlsx` containing unreviewed AI suggestions. |
| `DECEPTRA_Model_A_Annotation_Pilot_Quality_Report.docx` | 39,405 | **OPTIONAL** (or **EXCLUDE** duplicate) | Exact SHA-256 duplicate of `ieee research documen/DECEPTRA_Model_A_Annotation_Pilot_Quality_Report.docx`; keep at most one clean `.md`/`.docx` if desired. |
| `DECEPTRA_Model_A_Batch_02_Quality_Control_Report.docx` | 39,464 | **OPTIONAL** | Phase 2 QC report `.docx` (`creator: python-docx`, clean metadata). |
| `ieee research documen/DECEPTRA_Model_A_Annotation_Pilot_Quality_Report.docx` | 39,405 | **EXCLUDE** | Exact duplicate inside misspelled directory `ieee research documen/`. |
| `ieee research documen/Screenshot 2026-12-05 210841.png` | 366,852 | **EXCLUDE** | Raw browser screenshot of University of Canberra download page containing `?utm_source=chatgpt.com` query string. |

### E. Dataset Files & Directories (`dataset/`, `43` git-visible files + `3` ignored Cowrie directories)

| Path | Class | Rationale |
|---|---|---|
| `dataset/schema.json` (`1,115` B) | **REQUIRED** | Schema contract asserted by `tests/test_dataset_engineering.py`. |
| `dataset/splits/deceptra_eval_v2_synthetic.jsonl` (`125,403` B), `dataset/splits/deceptra_eval_v2_synthetic_manifest.json` (`101,624` B) | **INCLUDE** | Authored 160-record synthetic benchmark validated by `scripts/validate_synthetic_eval_v2.py` (`160/160 PASS`). |
| `dataset/classifier/label_schema.json` (`4,849` B), `dataset/classifier/annotation_queue.csv` (`253,536` B) | **REQUIRED** | Asserted directly by `tests/test_model_a_annotation_prep.py::test_annotation_schema_and_queue_have_no_assigned_labels`. |
| `dataset/classifier/deceptra_classifier_dataset.csv` (`382,868` B), `dataset/llm/deceptra_llm_dataset.jsonl` (`833,748` B), `dataset/raw/deepset_prompt_injections/source_manifest.json` (`1,210` B) | **REQUIRED** *(by current tests; **Decision Needed** on `95` local rows & CC-BY-4.0)* | Asserted directly by `tests/test_dataset_engineering.py`. Note: `deceptra_classifier_dataset.csv` and `deceptra_llm_dataset.jsonl` include `95` local `deceptra_events` inputs plus `662` `hf:deepset/prompt-injections` records (see Section 4). |
| `dataset/raw/source_register.json` (`2,090` B), `dataset/raw/deepset_prompt_injections/{train,test}.jsonl` (`128,616` B), `dataset/processed/deepset_prompt_injections.jsonl` (`477,857` B) | **OPTIONAL** | Small (`~0.6 MB`) public corpus lineage & outputs from `collect_public_prompt_injection.py` (`CC-BY-4.0` / `Apache-2.0`). |
| `dataset/classifier/DECEPTRA_Model_A_Label_Schema_FROZEN_v1.0.0.json`, `annotation_pilot_v1.csv`, `DECEPTRA_Model_A_Annotation_Batch_03.csv` | **OPTIONAL** | Phase 2 annotation CSVs/frozen schema (no reviewer PII, no AI draft column). |
| `dataset/classifier/.annotation_pilot_reviewer1_FINAL.xlsx.preview.png`, `.annotation_pilot_reviewer2_FINAL.xlsx.preview.png` | **EXCLUDE** | Hidden dot-prefixed duplicate Excel preview PNGs showing `AI-GENERATED SUGGESTIONS`. |
| `dataset/classifier/annotation_pilot_reviewer1_CORRECTED.xlsx` (`23,955` B) | **EXCLUDE** | Contains Windows/Office personal `lastModifiedBy: 'NEERAJ BR'` metadata and un-adjudicated `AI_ASSISTANCE` sheet. |
| `dataset/classifier/annotation_pilot_reviewer2_READY.xlsx` (`19,316` B) | **EXCLUDE** | Blank pilot template containing `AI_ASSISTANCE` suggestions sheet. |
| `dataset/classifier/DECEPTRA_Model_A_Annotation_Batch_03_AI_SUGGESTIONS.csv`, `DECEPTRA_Model_A_Annotation_Batch_03_REVIEW_AND_AI_DRAFT.xlsx` | **EXCLUDE** | Exact SHA-256 duplicates of `dataset/annotation_batches/archive/*` containing unreviewed `AI_ASSISTED_DRAFT_NOT_GROUND_TRUTH` / `UNREVIEWED_AI_SUGGESTION_ONLY` labels. |
| `dataset/annotation_batches/archive/*` (`6` files, `200,829` B) | **EXCLUDE** | Historical intermediate recovery/AI-draft/v1 archives superseded by `v2`/`v3`. |
| `dataset/annotation_batches/DECEPTRA_Model_A_Annotation_Batch_{02..06}*` & `Master_Annotations_v2/v3.{csv,xlsx}` (`12` files, `386,354` B) | **OPTIONAL** | Provisional Phase 2 Cowrie annotation batches (`adjudication_status=PENDING`). Redundant `.xlsx` vs `.csv` pairs; keep only in Phase 2 research branch or stage cleanly if approved. |
| `dataset/splits/audit/DECEPTRA_Cowrie_Near_Duplicate_Candidates_Top200.csv` | **EXCLUDE** | Exact SHA-256 duplicate of `reports/DECEPTRA_Cowrie_Near_Duplicate_Candidates_Top200.csv` (neither imported by tests). |
| `dataset/splits/audit/DECEPTRA_Near_Duplicate_Manual_Review_COMPLETED_v1.0.0.xlsx` (`8,991` B) | **OPTIONAL** | Clean manual near-duplicate audit workbook (`creator: openpyxl`, zero PII). |
| `dataset/{raw,processed,splits}/.gitkeep` | **INCLUDE** | Empty folder structure placeholders (already standard Git convention). |
| `dataset/raw/cowrie/`, `dataset/processed/cowrie/`, `dataset/splits/cowrie_model_a_prep_v1/` *(currently ignored)* | **EXCLUDE** | ~2.55 GB external Cowrie corpora/zips (exceeds GitHub 100 MB limit; kept locally). |

### F. Reports, Checkpoints & Screenshots (`reports/`, `45` git-visible files)

| Path(s) | Class | Rationale |
|---|---|---|
| `reports/DECEPTRA_FINAL_COMPLETION_REPORT.md`, `reports/git_final_review.md`, `reports/git_inclusion_review.md` | **INCLUDE** | Task 9 completion audit, repository preparation review, and inclusion audit. |
| `reports/final_demo_screenshots/*.png` (`9` PNGs, `813,836` B) | **INCLUDE** | Genuine live demonstration screenshots (all 9 inspected; `0` API keys or PII exposed). |
| `reports/{dashboard_ui_finalization,dependency_audit,final_end_to_end_verification,final_project_audit,final_project_readiness,final_test_and_research_audit,gemini_live_verification,overall_project_report,research_evaluation_integrity_review}.md`, `reports/evaluation_report.md`, `reports/evaluation_results.json`, `reports/experimental_discussion.md`, `reports/ml_v2{_1,}_evaluation.{md,json}` | **INCLUDE** | Core Phase 1 engineering, evaluation, security, and verification reports. |
| `reports/DECEPTRA_COWRIE_PROCESSING_REPORT.md`, `reports/DECEPTRA_MODEL_A_SPLIT_ANALYSIS.md`, `reports/dataset/cowrie_per_file_command_counts.csv` | **INCLUDE** | `DECEPTRA_MODEL_A_SPLIT_ANALYSIS.md` is read by `tests/test_model_a_annotation_prep.py` (optional corpus test); `cowrie_per_file_command_counts.csv` documents the 837-file audit cleanly. |
| `reports/DECEPTRA_{DATASET_COLLECTION_STATUS,DATASET_ENGINEERING_REPORT,DATASET_VALIDATION_AND_TRAINING_READINESS,MODEL_A_ANNOTATION_GUIDE,MODEL_A_ANNOTATION_PILOT,MODEL_A_PILOT_20_REVIEW_ASSISTANCE,MODEL_A_PILOT_PREPARATION_STATUS,MODEL_A_REVIEWER_INSTRUCTIONS,MODEL_A_REVIEW_WORKBOOK_VALIDATION,MODEL_DATASET_READINESS,PHASE2_READINESS_AUDIT}.md`, `reports/model_a_annotation_progress_report.md` | **OPTIONAL** | Phase 2 dataset & annotation governance Markdown reports (clean, text-only, no PII). |
| `reports/DECEPTRA_Cowrie_Near_Duplicate_Candidates_Top200.csv` (`134,389` B) | **OPTIONAL** | Supports split-leakage audit report (`DECEPTRA_Cowrie_Near_Duplicate_Screen_v1.0.0.docx`). |
| `reports/DECEPTRA_{Cowrie_Near_Duplicate_Screen_v1.0.0,Cowrie_Split_Leakage_Audit_v1.0.0,Model_A_Annotation_Guidelines_v1.0.0,Model_A_Batch_03_Quality_Control_Report}.docx` (`4` `.docx` files) | **OPTIONAL** | Formatted `.docx` exports (`creator: python-docx`, no PII). |
| `reports/reportsmodel_a_annotation_progress_report.md.docx` (`17,696` B) | **EXCLUDE** | Misnamed `.docx` export (missing `/` in filename) containing personal Office metadata (`creator: 'NEERAJ BR'`, `lastModifiedBy: 'NEERAJ BR'`), duplicating `reports/model_a_annotation_progress_report.md`. |
| `reports/checkpoints/deceptra_phase2_task1_checkpoint.json` (`18,236` B) | **EXCLUDE** *(or **OPTIONAL** archive)* | Point-in-time file hash snapshot from Dec 5 (`2026-12-05`); already stale relative to Dec 9 code/tests/reports and unneeded by runtime or tests. |
| `reports/checkpoints/deceptra_events_snapshot.sqlite3` *(currently ignored)* | **EXCLUDE** | Ignored SQLite DB binary (`2,650,666` B) containing local honeypot events. |

*(Note: All `.gitignored` files/dirs — `.env`, `data/`, `.venv`, `.venv-1`, `.venv-2`, `.pytest_cache/`, `.vscode/`, `__pycache__/`, `app/detection/pipeline.py.backup`, `deceptra_review_files.zip`, `project_inventory.csv`, `inspect_model_a_batch02.py`, `dataset/raw/cowrie/`, `dataset/processed/cowrie/`, `dataset/splits/cowrie_model_a_prep_v1/`, `reports/checkpoints/deceptra_events_snapshot.sqlite3` — are **EXCLUDE**.)*

---

## 2. Dataset Inventory (Sizes, Provenance & Dependencies)

| Directory / File | Files | Total Size | Purpose | Provenance & Label Status | App / Test Dependencies |
|---|---:|---:|---|---|---|
| `dataset/schema.json` | 1 | 1,115 B | Canonical unified dataset field & enum schema | Author-defined (`UNKNOWN`, `AMBIGUOUS` supported) | `scripts/prepare_datasets.py`, `tests/test_dataset_engineering.py` (**Required by tests**) |
| `dataset/splits/deceptra_eval_v2_synthetic.jsonl` (+ manifest) | 2 | 227,027 B (0.22 MB) | 160 authored synthetic evaluation cases (`C1`–`C9`) | `SYNTHETIC_AUTHORED` | `scripts/validate_synthetic_eval_v2.py`, `scripts/prepare_datasets.py` |
| `dataset/annotation_batches/` (incl. `archive/`) | 18 | 587,183 B (0.56 MB) | Model A Cowrie review batches `02`–`06` and consolidated `Master_Annotations_v1..v3` (`60`–`80` rows) | `PUBLIC_DATASET` (Cowrie); `adjudication_status=PENDING`; `archive/` contains unreviewed AI suggestions | `scripts/create_model_a_batch03..06.py` only; **Not used by app or `pytest`** |
| `dataset/classifier/` | 12 | 875,326 B (0.83 MB) | Label schemas, 209-row annotation queue, 757-row classifier CSV (`95` local + `662` deepset), pilot/batch03 drafts & hidden PNGs | Mixed (`PUBLIC_CORPUS`, `PUBLIC_DATASET`, `UNKNOWN`); **pilot/batch03 include unreviewed AI drafts & `NEERAJ BR` metadata** | `annotation_queue.csv`, `label_schema.json`, `deceptra_classifier_dataset.csv` **required by `tests/test_model_a_annotation_prep.py` & `tests/test_dataset_engineering.py`** |
| `dataset/llm/` (`deceptra_llm_dataset.jsonl`) | 1 | 833,748 B (0.80 MB) | 917-row LLM dataset export (`95` local + `662` deepset + `160` synthetic) | Mixed (`UNKNOWN` / `PUBLIC_CORPUS` / `SYNTHETIC_AUTHORED`) | `scripts/prepare_datasets.py`, `tests/test_dataset_engineering.py` (**Required by tests**) |
| `dataset/raw/deepset_prompt_injections/` | 3 | 129,826 B (0.12 MB) | Raw HuggingFace `deepset/prompt-injections` splits (`546` train + `116` test) + `source_manifest.json` | `PUBLIC_CORPUS` (rev `4f61ecb...`); `Apache-2.0` / `CC-BY-4.0` | `source_manifest.json` **required by `tests/test_dataset_engineering.py`**; `collect_public_prompt_injection.py` |
| `dataset/processed/deepset_prompt_injections.jsonl` | 1 | 477,857 B (0.46 MB) | Canonicalized 662-row `deepset/prompt-injections` JSONL | `PUBLIC_CORPUS` (`CC-BY-4.0` / `Apache-2.0`) | `scripts/prepare_datasets.py` only; **Not used by app or `pytest`** |
| `dataset/splits/audit/` | 2 | 143,380 B (0.14 MB) | Top-200 near-duplicate candidates CSV + manual review workbook (`25` rows) | Cowrie split-leakage QA audit | **Not used by app or `pytest`** (CSV is duplicated in `reports/`) |
| `dataset/raw/source_register.json` | 1 | 2,090 B | Provenance & license register for dataset sources | Author audit register | Metadata documentation |
| `dataset/raw/cowrie/` *(git-ignored)* | 3,352 | 2,109,295,037 B (2,011.58 MB) | Original University of Canberra Cowrie zips + extracted logs | `PUBLIC_DATASET` (`CC BY 4.0`, Dolphins with Lasers) | `scripts/process_cowrie_dataset.py` (optional local build only) |
| `dataset/processed/cowrie/` *(git-ignored)* | 7 | 460,904,017 B (439.55 MB) | Normalized Cowrie exports (`199,673` cmds, `24,029` sessions) | `PUBLIC_DATASET` (`UNLABELED` / `UNKNOWN`) | Optional `@pytest.mark.cowrie_corpus` tests only (fixture fallback exists in `tests/fixtures/`) |
| `dataset/splits/cowrie_model_a_prep_v1/` *(git-ignored)* | 3 | 104,171,514 B (99.35 MB) | Full-corpus session- & template-held-out CSV splits + manifest | `PUBLIC_DATASET` (`UNKNOWN`) | Optional `@pytest.mark.cowrie_corpus` tests only (fixture fallback exists in `tests/fixtures/`) |

**Runtime Application Dependency Check:** The running FastAPI + SSH DECEPTRA application (`app/main.py`) depends **only** on `app/detection/classifier/artifacts/prompt_injection_v1.joblib` (and creates `data/deceptra_events.db` at runtime if absent). It has **zero runtime dependency** on any file under `dataset/`.

---

## 3. Files That Must NOT Be Committed (`EXCLUDE`)

Do **not** include these in any Git commit:

1. **Secrets, Runtime DBs & Local Environments (ignored):** `.env`, `data/` (`deceptra_events.db*`, `deceptra_events_pre_integrity_backup.db*`), `reports/checkpoints/deceptra_events_snapshot.sqlite3`, `.venv/`, `.venv-1/`, `.venv-2/`, `.pytest_cache/`, `__pycache__/`, `.vscode/`.
2. **Excluded Backups, Archives & Generated Inventories (ignored):** `app/detection/pipeline.py.backup`, `deceptra_review_files.zip`, `project_inventory.csv`, `inspect_model_a_batch02.py`.
3. **Oversized Cowrie Corpora (~2.55 GB, ignored):** `dataset/raw/cowrie/`, `dataset/processed/cowrie/`, `dataset/splits/cowrie_model_a_prep_v1/`.
4. **Files Containing Personal Windows/Office Author Metadata (`NEERAJ BR`) or Misnamed/Duplicate Exports:**
   - `dataset/classifier/annotation_pilot_reviewer1_CORRECTED.xlsx` (`lastModifiedBy: 'NEERAJ BR'`, un-adjudicated `AI_ASSISTANCE` sheet)
   - `reports/reportsmodel_a_annotation_progress_report.md.docx` (`creator: 'NEERAJ BR'`, `lastModifiedBy: 'NEERAJ BR'`, broken filename missing `/`, duplicates `reports/model_a_annotation_progress_report.md`)
5. **Unreviewed AI-Draft Workbooks & Preview Images:**
   - `DECEPTRA_Model_A_Annotation_Batch_02_AI_DRAFT.xlsx`
   - `DECEPTRA_Model_A_Annotation_Batch_02_REVISED_AI_DRAFT.xlsx`
   - `dataset/annotation_batches/archive/*` (`6` legacy drafts/v1 archives)
   - `dataset/classifier/DECEPTRA_Model_A_Annotation_Batch_03_AI_SUGGESTIONS.csv`
   - `dataset/classifier/DECEPTRA_Model_A_Annotation_Batch_03_REVIEW_AND_AI_DRAFT.xlsx`
   - `dataset/classifier/annotation_pilot_reviewer2_READY.xlsx`
   - `dataset/classifier/.annotation_pilot_reviewer1_FINAL.xlsx.preview.png` & `.annotation_pilot_reviewer2_FINAL.xlsx.preview.png`
6. **Redundant Duplicates & Untidy Reference Folder:**
   - `ieee research documen/` (`DECEPTRA_Model_A_Annotation_Pilot_Quality_Report.docx` exact duplicate + `Screenshot 2026-12-05 210841.png` external webpage with `?utm_source=chatgpt.com`)
   - `dataset/splits/audit/DECEPTRA_Cowrie_Near_Duplicate_Candidates_Top200.csv` (exact duplicate of `reports/DECEPTRA_Cowrie_Near_Duplicate_Candidates_Top200.csv`)
7. **Stale Pre-Final Point-in-Time Snapshot:**
   - `reports/checkpoints/deceptra_phase2_task1_checkpoint.json` (Dec 5 file-hash snapshot superseded by final repository state).

---

## 4. Privacy, Licensing, and Reproducibility Findings

1. **Personal Metadata Found (`docProps/core.xml`):**
   - `NEERAJ BR` appears in XML document metadata inside `dataset/classifier/annotation_pilot_reviewer1_CORRECTED.xlsx` (`lastModifiedBy`) and `reports/reportsmodel_a_annotation_progress_report.md.docx` (`creator` and `lastModifiedBy`). Both files are classified **`EXCLUDE`**.
   - Across all `19` `.xlsx` files, `8` `.docx` files, CSV/JSONL datasets, and `reports/checkpoints/deceptra_phase2_task1_checkpoint.json`, `annotator_id` fields are blank, email count is `0`, Windows `C:\Users\...` paths are `0`, and real API keys are `0`.
2. **Unreviewed AI-Generated Labels:**
   - Verified explicitly in `Batch_02_AI_DRAFT.xlsx`, `Batch_02_REVISED_AI_DRAFT.xlsx`, `Batch_03_AI_SUGGESTIONS.csv`, `Batch_03_REVIEW_AND_AI_DRAFT.xlsx`, and the `AI_ASSISTANCE` tabs in both pilot workbooks. They carry explicit warnings (`UNREVIEWED — AI suggestion only`, `AI_ASSISTED_DRAFT_NOT_GROUND_TRUTH`), and all consolidated batches remain `adjudication_status=PENDING`. **Do not commit AI-draft workbooks.**
3. **Provenance & Licensing Concerns (`dataset/`):**
   - `hf:deepset/prompt-injections` (`662` rows inside `dataset/raw/`, `dataset/processed/deepset_prompt_injections.jsonl`, `deceptra_classifier_dataset.csv`, and `deceptra_llm_dataset.jsonl`) carries **CC-BY-4.0 / Apache-2.0** metadata, requiring attribution if redistributed publicly.
   - `deceptra_classifier_dataset.csv` and `deceptra_llm_dataset.jsonl` contain `95` local honeypot commands exported from `data/deceptra_events.db` (inspected sample: benign test inputs like `echo 'session1_secret' > /tmp/isolated_session_test.txt`, `whoami`, `pwd`, synthetic fuzz strings — no real user PII seen). However, `dataset/raw/source_register.json` explicitly flags them: `"license": "Not established; local collection authority/retention review required"`.
4. **Reproducibility Checks:**
   - All **3 model artifacts** (`v1`, `v2`, `v2_1`) are trackable (`git check-ignore` confirmed none are ignored).
   - **Dependency mismatch note:** `scripts/create_model_a_batch03..06.py` and `DECEPTRA_Model_A_*.xlsx` generation require `openpyxl`, which is **not** declared in `requirements.txt` or `requirements-dev.txt` (appropriate if kept **`OPTIONAL`** / Phase 2 only; core runtime + full `477`-test suite pass without `openpyxl`).
   - Core test suite runs cleanly from a fresh checkout using `tests/fixtures/cowrie/` (`470 passed, 7 skipped`).

---

## 5. Recommended Final Repository Structure (Baseline Commit Target)

```text
DECEPTRA/
├── .env.example
├── .gitignore
├── README.md
├── USER_GUIDE.txt
├── requirements.txt
├── requirements-dev.txt
├── main.py                              # (or retain existing root structure)
├── app/
│   ├── __init__.py, main.py
│   ├── api/, database/                  # package markers
│   ├── dashboard/                       # router.py, templates/dashboard.html
│   ├── detection/                       # contracts, normalizer, pipeline, policy, scoring, rules/, classifier/*.joblib
│   ├── emulator/                        # filesystem.py, shell.py
│   ├── firewall/                        # response_firewall.py
│   ├── honeypot/                        # auth.py, config.py, server.py, session.py
│   ├── llm/                             # config.py, client.py, generator.py
│   └── storage/                         # schema.py, models.py, repository.py
├── dataset/
│   ├── schema.json
│   ├── classifier/                      # annotation_queue.csv, label_schema.json, deceptra_classifier_dataset.csv (if approved)
│   ├── llm/                             # deceptra_llm_dataset.jsonl (if approved)
│   ├── raw/                             # source_register.json, deepset_prompt_injections/
│   ├── processed/                       # .gitkeep, deepset_prompt_injections.jsonl
│   └── splits/                          # .gitkeep, deceptra_eval_v2_synthetic{.jsonl,_manifest.json}
├── docs/.gitkeep
├── experiments/                         # evaluate_pipeline.py, evaluate_v1_vs_v2.py, evaluate_v1_v2_v21.py
├── reports/
│   ├── DECEPTRA_FINAL_COMPLETION_REPORT.md
│   ├── git_final_review.md
│   ├── git_inclusion_review.md
│   ├── final_demo_screenshots/*.png     # 9 genuine screenshots
│   └── ...                              # core engineering/evaluation/audit .md and .json reports
├── scripts/
│   ├── validate_synthetic_eval_v2.py
│   ├── verify_gemini_connectivity.py
│   └── collect_public_prompt_injection.py, prepare_datasets.py, prepare_model_a_annotation.py, process_cowrie_dataset.py, train_classifier_candidates.py
└── tests/
    ├── conftest.py
    ├── fixtures/cowrie/...              # 15.5 KB representative test fixtures
    └── test_*.py                        # 20 test modules
```

---

## 6. Unresolved Decisions Requiring Maintainer Approval

1. **Local SQLite & `CC-BY-4.0` Corpora (`dataset/classifier/deceptra_classifier_dataset.csv` & `dataset/llm/deceptra_llm_dataset.jsonl`):**
   - `tests/test_dataset_engineering.py` currently requires these two files (`~1.2 MB` combined). Confirm whether you want to **INCLUDE** them in Git (respecting `CC-BY-4.0` attribution for the `662` deepset records and accepting the `95` synthetic/local DECEPTRA command rows), OR move them to a private/research branch and fixture-gate `test_dataset_engineering.py` as was done for Cowrie.
2. **Academic Deliverables in Root (`DECEPTRA_BCY586_Phase1.pptx`, `DECEPTRA_IEEE_Paper_v5.pdf`, `DECEPTRA_PROGRESS_AUDIT.md`):**
   - Decide whether to **`INCLUDE`** them in the project submission commit or keep the Git repository purely code/audit focused (`OPTIONAL`).
3. **Phase 2 Unadjudicated Annotation Batches (`dataset/annotation_batches/DECEPTRA_Model_A_Annotation_Batch_02..06*`, `Master_Annotations_v2/v3`, `scripts/create_model_a_batch03..06.py`, and Phase 2 `.docx` / `.md` governance reports):**
   - Because all batches remain `adjudication_status=PENDING` (provisional, not ready for supervised training), confirm whether to stage them cleanly in Git now (`OPTIONAL`) or hold them back for a dedicated Phase 2 branch.
4. **Adding Remaining **`EXCLUDE`** Patterns to `.gitignore` (If Kept Locally on Disk):**
   - Confirm whether you want `.gitignore` extended to also ignore `*_AI_DRAFT.xlsx`, `*_AI_SUGGESTIONS.*`, `annotation_pilot_reviewer*`, `*.preview.png`, `ieee research documen/`, `reports/reportsmodel_a_annotation_progress_report.md.docx`, and `dataset/annotation_batches/archive/` so running `git add .` later cannot accidentally stage excluded drafts or metadata-bearing `.xlsx`/`.docx` files (or whether you prefer explicit per-path `git add` staging commands).
5. **Staging & Commit Approval:**
   - Confirm the approved final file list and commit message (`Finalize DECEPTRA adaptive honeypot and demonstration verification`) before any `git add`, `git commit`, or `git push` is executed.
