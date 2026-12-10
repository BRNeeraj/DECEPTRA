# DECEPTRA Phase 2 AI Model Development Readiness Audit

**Audit date:** 2026-12-05  
**Scope:** Read-only inspection of repository, SQLite database, model artifacts, reports, tests, and local Python environments.  
**Decision:** **CONDITIONAL GO** for dataset engineering and Model A experiments; **NO-GO for claiming a production-ready cybersecurity LLM or a real-world-trained classifier today.**

## Executive summary

DECEPTRA already has a substantial Phase 1 research prototype: a loopback-only Paramiko SSH honeypot, per-session in-memory shell/filesystem, normalization and deterministic rules, a saved TF-IDF/Logistic Regression prompt-injection classifier, risk policy, optional Gemini generation, response firewall, SQLite event repository, FastAPI dashboard/API, and a broad test suite. V1 is active; two newer experimental artifacts are preserved separately.

The project is not yet a training-ready cybersecurity dataset or a two-model platform. Its classifier recognizes two labels (`BENIGN_OR_RECON`, `PROMPT_INJECTION`), while the target taxonomy spans nine categories. The SQLite database has 3,694 event rows but no ground-truth category/source labels; 3,599 rows repeat an input hash already seen elsewhere (95 distinct hashes total). There are 1,816 session IDs, but the database cannot establish that these are independent real-world attacker sessions. Treat the rows as **provenance-unverified events**, not as a verified real-attack corpus. The only checked-in structured benchmark is 160 authored synthetic examples.

Model A is feasible as an incremental research extension after provenance, deduplication, labeling, and leakage-safe evaluation are addressed. Model B is not ready for fine-tuning: there is no local training/inference code or fine-tuning dataset, no PyTorch/Transformers/PEFT stack in the inspected environments, and the available 6 GB GPU is a tight constraint. Gemini integration is a remote provider API, not an open-weight model. A small-model LoRA experiment may be possible after setting up a supported Linux/CUDA training environment and validating VRAM with a pilot.

**Recommendation:** Begin with preservation, provenance triage, and a versioned data pipeline. Keep V1 as the baseline. Do not feed the SQLite export directly into training or describe its records as real attacks. The three-day target of 1,500–2,500 quality-controlled examples is not supported by verified unique labeled data in the repository. It is feasible only as a mixed, provenance-tagged benchmark if sufficient sources and annotators are already available.

## 1. Existing project audit

Status definitions: **Implemented** = evidence exists in source and/or stored artifacts; **Partial** = working pieces exist but scope, provenance, or readiness is missing; **Investigation required** = repository evidence is insufficient or contradicts claims.

| Component | Status | Evidence and assessment |
|---|---|---|
| Project structure | Implemented | `app/`, `data/`, `dataset/`, `docs/`, `experiments/`, `reports/`, `scripts/`, `tests/`; tree below. |
| FastAPI backend/lifecycle | Implemented | `app/main.py` creates the app, starts/stops `HoneypotServer`, exposes health/status, and mounts dashboard routes. Root `main.py` is a legacy initialization stub, not the server entry point. |
| SSH honeypot | Implemented | `app/honeypot/server.py`, `config.py`, `auth.py`; Paramiko server binds strictly to `127.0.0.1`, accepts interactive shell only, rejects exec/SFTP/forwarding. |
| Virtual shell/filesystem | Implemented | `app/emulator/shell.py`, `filesystem.py`; commands operate on the emulator and per-session in-memory filesystem. |
| Detection pipeline | Implemented | `app/detection/normalizer.py`, `rules/`, `classifier/`, `scoring.py`, `policy.py`, `pipeline.py`, `contracts.py`; combines rules, classifier, risk and actions. |
| Existing ML classifier | Implemented, narrow task | `app/detection/classifier/model.py`, `base.py`, `fallback.py`, three `.joblib` artifacts. TF-IDF + Logistic Regression for binary prompt-injection detection, not the requested multiclass taxonomy. |
| Existing LLM integration | Partial | `app/llm/config.py`, `client.py`, `generator.py`; optional Google Gemini Interactions API, not a local open-weight model. |
| Prompt templates/context | Partial | `app/llm/generator.py` builds system/request context with bounded input. Session context is passed through the session flow; no curated multi-turn fine-tuning corpus exists. |
| Response safety | Implemented with residual risk | `app/firewall/response_firewall.py` checks/sanitizes generated text; invalid, blocked, failed, or absent generation falls back to emulator. This is defense in depth, not proof all unsafe content is blocked. |
| SQLite storage | Implemented | `app/storage/schema.py`, `models.py`, `repository.py`; one `detection_events` table stores redacted preview/hash, session/client metadata, detector evidence, risk/action, latency. No labeled training tables or source field. |
| Event logging | Implemented, training suitability partial | Detection events are stored; README says raw Gemini completions are not persisted. Events have no ground-truth label and source is not authenticated in schema. |
| API/dashboard | Implemented | `app/dashboard/router.py`, `templates/dashboard.html`; read-only stats, event detail/list, session list/timeline; `/health` and `/api/status` in `app/main.py`. Dashboard/API has no authentication; keep loopback-only. |
| Automated tests | Implemented | 17 test modules under `tests/` (456 `test_` definitions found). Coverage includes storage, shell, session/server/auth/config, detection, LLM adaptation, app and dashboard. Tests were not run during this audit. |
| Dataset and scripts | Partial | `dataset/splits/deceptra_eval_v2_synthetic.jsonl` + manifest (160 synthetic rows); raw/processed folders contain only `.gitkeep`. Validator exists; no Cowrie/live-log import and labeling pipeline. |
| Reports/research docs | Implemented | Evaluation, integrity, readiness, dashboard, dependency, Gemini reports in `reports/`; `README.md`, `USER_GUIDE.txt`, `DECEPTRA_PROGRESS_AUDIT.md`, and Phase 1 slide deck. `docs/` contains only `.gitkeep`. |
| Runtime/deployment hardening | Partial | Local research prototype. Unauthenticated dashboard/API and safe operation depend on loopback binding. No production deployment controls. |

### Repository structure (excluding virtual environments and generated caches)

```text
.
├── app/
│   ├── api/                         # package placeholder; routes live in dashboard/
│   ├── dashboard/                   # router.py, templates/dashboard.html
│   ├── database/                    # package placeholder
│   ├── detection/                   # pipeline, normalization, scoring, policy, contracts
│   │   ├── classifier/              # model, fallback, dataset, base, artifacts/*.joblib
│   │   └── rules/                    # base, definitions, engine
│   ├── emulator/                    # shell.py, filesystem.py
│   ├── firewall/                    # response_firewall.py
│   ├── honeypot/                    # server, session, auth, config
│   ├── llm/                         # config, client, generator
│   ├── storage/                     # schema, models, repository
│   └── __init__.py; main.py
├── data/                            # deceptra_events.db (+ SQLite WAL/SHM)
├── dataset/{raw,processed}/         # .gitkeep only
├── dataset/splits/                  # 160-row synthetic set + manifest
├── docs/                            # .gitkeep only
├── experiments/                    # evaluate_pipeline.py, evaluate_v1_vs_v2.py,
│                                    # evaluate_v1_v2_v21.py
├── reports/                         # audits, evaluations, readiness, Gemini reports
├── scripts/                         # synthetic validator, Gemini connectivity probe
├── tests/                           # 17 modules; 456 test definitions
├── main.py                          # legacy stub
├── requirements.txt; requirements-dev.txt
├── README.md; USER_GUIDE.txt; DECEPTRA_PROGRESS_AUDIT.md
└── DECEPTRA_BCY586_Phase1.pptx
```

`.venv`, `.venv-1`, `.venv-2` are also present. `app/api`, `app/database`, and `docs` are placeholders; implemented API routes are in `app/dashboard/router.py`, SQLite code in `app/storage/`.

### Existing API routes

- `GET /health`, `GET /api/status` — `app/main.py`
- `GET /`, `GET /dashboard` and dashboard routes in `app/dashboard/router.py`
- `GET /api/dashboard/stats`
- `GET /api/dashboard/events`, `GET /api/dashboard/events/{event_id}`
- `GET /api/dashboard/sessions`, `GET /api/dashboard/sessions/{session_id}`

The dashboard/API is unauthenticated. Keep the app bound to loopback; do not expose it to untrusted networks.

## 2. Existing machine-learning audit

### Algorithms, training and artifacts

| Artifact | Algorithm | Training corpus documented in reports | Status |
|---|---|---|---|
| `app/detection/classifier/artifacts/prompt_injection_v1.joblib` | TF-IDF word n-grams + Logistic Regression (`C=2.0`, baseline report) | 84 curated examples in original V1 report | Active default and retainable baseline. Stored object is a scikit-learn pipeline dictionary with model/version metadata. |
| `.../prompt_injection_v2.joblib` | TF-IDF + Logistic Regression (`C=3.0`) | 164 synthetic authored examples (96 benign/recon, 68 injection) | Staged experimental artifact; not production default. |
| `.../prompt_injection_v2_1.joblib` | TF-IDF + Logistic Regression (`C=3.0`, up to 1,500 features) | 200 synthetic authored examples (118 benign/recon, 82 injection) | Staged experimental artifact; not production default. |

No Random Forest, XGBoost, transformer classifier, or multiclass threat classifier was found. Training/evaluation code is in research scripts and inline datasets; there is no reusable version-locked training CLI consuming a manifest and producing a fully lineage-bound artifact. V1's report notes the artifact lacks a training-data digest. Artifacts have version IDs, but training source, software lock, code revision and data lineage are not all bound to a manifest.

### Reported metrics and reproducibility

Existing reports describe stratified 5-fold × 10-repeat CV on training samples only. V2.1 reports 200 synthetic samples and selected configuration mean accuracy `0.9710`, F1 `0.9663`, ROC-AUC `0.9921`. These are internal CV results on authored synthetic text, not real-world measurements. The same report compares models on 22- and 54-sample evaluation sets but explicitly says the sets were examined in prior tasks; treat comparisons as exploratory, not untouched final metrics. On the 54-sample set, report values are V1 `98.15%` accuracy, `95.83%` recall, `100%` precision; V2.1 `98.15%`, `95.83%`, `100%`. Small synthetic metrics do not establish efficacy against external attackers.

Training scripts specify seeds and evaluation procedures; reports preserve results. Re-running them may regenerate candidate artifacts/reports, so this audit did not execute them. Reproducibility is **partial**: a clean-room reproduction from a frozen hashed corpus and environment is not established. Training-only model selection is a positive control, but prior evaluation-set inspection weakens independent final claims.

A separate integrity review says the 160-row benchmark has 70 cross-set near-similarity pairs to prior examples and 36 records whose expected policy bands do not match current V1 behavior. It reports 11 stale rule annotations were reconciled in December 2026 and the validator now passes integrity checks. The manifest retains correction history. These checks do not remove similarity or prior-examination concerns. The 160-row benchmark and classifier evaluation corpus are distinct artifacts; do not sum their counts without lineage review.

### Leakage and baseline conclusions

- Exact and normalized split-disjointness checks exist for authored training sets. A separate similarity review finds near-duplicates across the benchmark and prior sets; template leakage remains a material risk.
- Prior examination of the 22/54 evaluation examples makes those scores exploratory even if their text was not used by a fit call.
- SQLite events have no labels and are not the source of reported model training results.
- Retain V1 as the frozen baseline and V2/V2.1 for comparisons. Record artifact, source-manifest, code, environment hashes and train/eval IDs for new runs.
- Classifier output is a signal in a policy system, not ground truth or an autonomous enforcement decision.

## 3. Dataset inventory and readiness

### On-disk inventory

| Path | Observed size/count | Provenance and use |
|---|---:|---|
| `data/deceptra_events.db` | 2,650,112 bytes; 3,694 `detection_events` | Stored detector events, not labeled training data. Source authenticity cannot be verified from schema. |
| SQLite `detection_events` | 3,694 rows; 1,816 distinct `session_id` values | Redacted preview/hash on each row; ML evidence on 3,693, unavailable on 1. No ground-truth labels. |
| Distinct `input_sha256` | 95 | Hash uniqueness is only a proxy for unique raw inputs; 3,599 rows repeat an earlier hash. Not a count of semantic commands. |
| `dataset/splits/deceptra_eval_v2_synthetic.jsonl` | 160 rows; 125,403 bytes | All provenance entries identify `SYNTHETIC_AUTHORED`, task `7.4.4.1`; evaluation/validation data, not observed attacks. |
| `dataset/splits/deceptra_eval_v2_synthetic_manifest.json` | 101,624 bytes | Provenance, hashes, validation and correction history. |
| `dataset/raw/`, `dataset/processed/` | `.gitkeep` only | No raw import or processed training corpus checked in. |
| Other CSV/JSON/JSONL | No additional training corpus found | Evaluation JSON under `reports/` contains results, not raw labeled corpora. |

SQLite has no `label`, `threat_category`, or `source/provenance` column. Policy counts are `ALLOW` 3,546, `FLAG` 138, `BLOCK` 6, `ESCALATE` 4; actions are decisions, not ground-truth categories. No separate normalized conversation table stores command histories. Sessions can be aggregated from events, but model-ready multi-turn context and analyst adjudication are absent. The 1,816 IDs are not verified independent adversary sessions.

**Dataset counts:** raw event rows 3,694; distinct sessions 1,816; distinct input hashes 95; labeled records 0; unlabeled records 3,694. A verified semantic unique-command count is unavailable. No independent source field exists to count real/public/synthetic/lab/human-annotated records in SQLite. The checked-in synthetic benchmark has 160 rows, all explicitly synthetic-authored.

### Data quality, privacy and LLM-training gaps

- Repeated hashes are frequent (95 distinct across 3,694 rows); deduplication and source explanation are prerequisites.
- Split by session/source/time, not event row, to prevent session leakage.
- No labels, annotator agreement, confidence, taxonomy version, source/license, or training split membership are stored.
- `raw_input_preview` is redacted, but the database stores client IP, authenticated username, timestamps and session IDs. Treat as sensitive telemetry; pseudonymize identifiers and exclude credential-like strings before export. No raw previews or identifiers are included in this report.
- Raw Gemini completion text is not persisted per README. There are no approved response targets, turn-level context/action/result records, safety annotations, or response-acceptance labels for supervised dialogue tuning.
- Database source history and test/fixture contamination cannot be independently verified. Mark every row **provenance unknown** until traced; do not call it real-world attacker traffic.
- Cowrie, public security data, MITRE mappings, public prompt-injection corpora, and authorized company logs are absent as registered data. ATT&CK is a taxonomy/knowledge base, not itself a labeled event corpus; version mappings and retain source/licensing data.

## 4. Model A readiness

**Readiness: 55% (engineering foundation, not training-data readiness).** Normalization, rules, binary classifier, scoring, policy and fallback are reusable. Missing are a versioned label schema, curated/deduplicated labeled data, provenance/licenses, session/source-aware splits, per-class evaluation and promotion/rollback semantics.

Minimum non-breaking approach:

1. Freeze V1 artifact and pipeline contract; capture its hash and output behavior as baseline.
2. Add a separate dataset manifest/schema and import/validation code; do not treat inline `app/detection/classifier/dataset.py` as an auditable corpus.
3. Define mutually clear labels, multilabel rules where behavior co-occurs, `UNKNOWN/INSUFFICIENT_CONTEXT`, annotation guidance, and defensible versioned ATT&CK mappings. Do not force context-dependent commands into one label.
4. Deduplicate normalized commands and near-duplicate templates; group splits by session, source and time; keep a locked untouched test set.
5. Train candidates (Logistic Regression first; then Random Forest/XGBoost if data and dependency approval justify; transformer only with adequate data). Report macro-F1, per-class precision/recall, confusion matrix, calibration, false-positive burden and latency at event and session level.
6. Integrate behind a versioned adapter/config switch with explicit unavailable/error outcomes and current fallback. Keep V1 default until acceptance criteria and review pass.

Potential new files: `dataset/schema.json`, `dataset/manifests/`, `scripts/import_events.py`, `scripts/validate_dataset.py`, `scripts/split_dataset.py`, `scripts/train_classifier.py`, `scripts/evaluate_classifier.py`, `app/detection/classifier/registry.py` or adapter, and model cards. These are recommendations, not existing files.

## 5. Model B readiness

**Readiness: 30% (safe interaction foundation exists; local fine-tuning path and data do not).** Current provider is Gemini through `app/llm/client.py`; eligible `FLAG` inputs receive bounded command/session/environment context via the adaptive generator. `BLOCK` and `ESCALATE` bypass generation; API errors/timeouts/empty or rejected output fall back to deterministic shell. Generated content is terminal output and is not passed to a real host shell. Prompt text is inline in `app/llm/generator.py`; there are no local open-weight loaders, LoRA/QLoRA training scripts, prompt/response dataset, or open-model serving abstraction.

`reports/gemini_live_verification.md` records real API attempts but no successful generated text during that verification: calls timed out or received 503/429 responses and fallback was verified. This does not prove current live availability or successful firewall acceptance of a real model response.

### Hardware and model fit

Observed host: Windows 11 Home (10.0.26300), Intel Core i5-12450HX, 16 GiB physical RAM, NVIDIA GeForce RTX 3050 Laptop GPU with 6 GiB VRAM (driver 616.92), and three local virtual environments: `.venv` Python 3.12.0, `.venv-1` and `.venv-2` Python 3.14.10. The NVIDIA driver reports the GPU, but all inspected Python environments lack `torch`, `tensorflow`, `transformers`, `peft`, `bitsandbytes`, and `xgboost`; CUDA-enabled Python training is therefore not available as inspected. `.venv` has the current app stack and scikit-learn. Verified `.venv` package versions: FastAPI 0.162.2, google-genai 3.7.0, httpx 0.28.1, joblib 1.6.0, NumPy 2.5.4, Paramiko 5.1.0, python-dotenv 1.2.4, scikit-learn 1.9.1, Uvicorn 0.54.0, pytest 9.2.0. Direct app dependency pins are in `requirements.txt`; free disk space at audit was about 15.9 GiB.

Hardware is sufficient for current CPU scikit-learn. It is not a ready QLoRA workstation: CUDA/PyTorch and training packages are absent; 6 GiB VRAM leaves little room for activations, context and optimizer state. Start with a 0.5–1.7B instruct model, short sequences, batch 1 with gradient accumulation, gradient checkpointing, 4-bit NF4, and a tiny pilot. 3B+ is not a safe assumption. A Linux/WSL2 CUDA environment or rented GPU is lower risk if the pilot does not fit. No model was downloaded.

A possible pilot candidate is **Qwen3-1.7B** (Apache-2.0 per its current model card), though it remains a tight QLoRA fit on 6 GiB and requires an actual memory test. **Gemma 3 1B** may reduce memory burden but carries Google Gemma terms/access conditions to review. Recommendations are untested locally. [Qwen3-1.7B model card](https://huggingface.co/Qwen/Qwen3-1.7B), [Gemma 3 model card](https://huggingface.co/google/gemma-3-1b-pt).

For the first Model B experiment, tune session summaries and structured threat explanations against human-reviewed targets before free-form shell-like responses. Keep the model tool-less; validate output schema, run the response firewall and length limits, and retain deterministic fallback. Do not send raw company data to a remote provider without governance approval.

## 6. Integration and security audit

| Surface | Existing state | Main Phase 2 requirement |
|---|---|---|
| Detection pipeline | Rules → binary ML → scoring/policy | Add a separately switchable candidate signal; preserve contracts and V1 fallback. |
| SSH honeypot | Interactive loopback sessions | Record source/provenance and safe session references; retain bounds/timeouts. |
| Virtual shell | In-memory emulator; no host command execution | Keep this boundary. Never execute generated commands or interpolate them into host shell. |
| FastAPI | App lifecycle and read-only routes | Keep inference internal/loopback; expose health/degraded state for local-model failure. |
| SQLite | Evidence persisted | Add versioned labels/provenance separately with migration/redaction; avoid destructive changes. |
| Dashboard | Event/session/metric views | Show model version, source quality, abstention, calibration and provenance; distinguish predictions from adjudicated facts. |

Treat attacker input as untrusted prompt data; separate it from system instructions; do not grant tools or host process access; validate output before display; maintain timeouts, circuit breaker and fallback; rate-limit remote calls; redact keys/passwords/IPs/personal data; scope provider credentials; preserve source licenses; inspect poisoning/duplicate clusters; lock holdout; record model/data/code hashes; make inference failure explicit rather than mapping it to benign. Prompt injection remains possible despite classifiers and firewall.

## 7. Three-day dataset collection feasibility

**Not demonstrated by current evidence.** 3,694 event rows are not 3,694 distinct labeled examples. Only 95 input hashes exist, and none has a ground-truth label or verified source. The separate 160-row authored benchmark is synthetic, not observed traffic. No Cowrie logs, public corpora, or authorized company logs are present.

| Source | Verified amount now | Three-day contribution / constraint |
|---|---:|---|
| Existing SQLite | 3,694 rows, 95 hashes, 0 labels; provenance unknown | Trace source, deduplicate, redact, sample and annotate; likely far fewer than 1,500 independent examples. |
| Existing synthetic benchmark | 160 | Reuse only with synthetic provenance and similarity caveat; never count as observed traffic. |
| Cowrie | 0 files | Requires authorized export, schema, license and privacy review. |
| Public cybersecurity datasets | 0 registered/downloaded | Acquisition, licensing and taxonomy harmonization add time. |
| MITRE ATT&CK | No local event mapping | Useful for taxonomy mapping, not an event count source. |
| Public prompt-injection corpora | 0 registered/downloaded | Useful for a distinct slice; check licenses, context, duplication and leakage. |
| Lab/synthetic examples | 160 checked in | Can scale quickly but need diversity controls, separate provenance and human review. Volume is not real-world coverage. |
| Authorized company logs | 0 | Requires permission, minimization, retention/security controls and privacy approval; availability cannot be assumed. |

1,500–2,500 mixed benchmark rows could be assembled in three days only if sources and annotators are already available; this would be a target, not a quality guarantee. Nine categories average only 167–278 examples/class before imbalance, uncertain labels, deduplication and held-out splits. A better three-day deliverable is a smaller adjudicated pilot, label guide, source inventory and explicit unknown/ambiguous cases. Do not count template paraphrases as independent examples.

## 8. Readiness scorecard

These are **planning judgments, not measured scores**. Checklist interpretation: 0% means no reusable component/evidence; 50% means a meaningful foundation exists but major requested requirements are missing; 100% means capability is implemented with traceable data, evaluation and safe integration. Scores are not averaged into a scientific metric.

| Area | Estimate | Basis |
|---|---:|---|
| Existing Phase 1 system | 90% | Main services, virtual shell, layered detector, storage, dashboard and tests exist; production hardening and some integrations/claims remain partial. |
| Dataset readiness | 25% | SQLite and synthetic records exist, but zero labels, unknown event provenance, repeated hashes, no raw/processed pipeline or registered public data. |
| Model A readiness | 55% | Binary baseline, artifacts and evaluation scripts exist; nine-class model, labeled corpus, lineage-bound training and clean final holdout do not. |
| Model B readiness | 30% | Gemini, session context, firewall and fallback exist; open-weight model, local serving, fine-tuning data/scripts and ready CUDA stack do not. |
| Integration readiness | 65% | Current detector/LLM/emulator/storage/API are connected; new model versioning, registry, failure telemetry and data controls remain. |
| Research readiness | 35% | Synthetic experiments and integrity reports exist; independent external test set and verified real corpus are absent. |

## 9. Implementation roadmap

Estimates are small-team engineering effort, contingent on data/annotator access and GPU time. They exclude collection waits.

| Phase | Tasks and existing files | New files/dependencies | Deliverables | Estimate / risks |
|---|---|---|---|---|
| **Phase 0: Project preservation and audit** | Freeze/hash V1/V2/V2.1; review README, integrity/Gemini reports, DB schema and version-control state. | `reports/model_baseline_manifest.json`; optional immutable DB snapshot procedure | Baseline manifest, source inventory, backup/restore procedure, acceptance criteria | 0.5–1 day. Working tree already contains numerous modified/untracked files; establish a safe checkpoint first. |
| **Phase 1: Dataset engineering** | Reuse `app/storage/`, synthetic manifest conventions, label definitions as starting point, validator. | Dataset schema/manifests; import, redaction, dedup, labeling, split/audit scripts; no new package initially | Source register, label guide, deduped pilot, grouped splits, privacy checklist | 3–7 days for pilot; longer for 1,500+ adjudicated examples. Provenance, annotators, licenses and authorization are dependencies. |
| **Phase 2: Train Model A** | Reuse V1 interface/artifact, `app/detection/classifier/model.py`, evaluation patterns and test conventions. | `scripts/train_classifier.py`, `evaluate_classifier.py`, manifest; scikit-learn for LR/RF; XGBoost only if approved | Versioned multiclass candidate and per-class comparison against frozen V1 and locked data | 3–5 days after data is ready. Risks: taxonomy ambiguity, imbalance, leakage, false-positive costs. |
| **Phase 3: Fine-tune Model B** | Reuse context and safety boundaries in generator/firewall/mocked fallback tests. | `training/llm/` configs/scripts, approved response corpus, model adapter; PyTorch, Transformers, PEFT, Accelerate, bitsandbytes if supported | Small LoRA adapter, data/model card, evaluation and safety results | 1–2 weeks after data/hardware setup. Risks: VRAM/Windows CUDA fit, target quality, license, unsafe output. |
| **Phase 4: Integrate both models** | Reuse `app/detection/pipeline.py`, `policy.py`, `app/llm/`, contracts and fallback. | Versioned adapters/config, model health/failure telemetry, migration if needed | Shadow-mode candidates; reviewed feature flag; preserve V1 default until criteria pass | 3–5 days. Risks: latency, memory contention, outage, policy behavior changes. |
| **Phase 5: Dashboard improvements** | Reuse router, HTML template and SQLite repository. | Model/version/provenance/abstention views and migrations | Dashboard distinguishes predictions from human labels and shows source/evaluation provenance | 2–4 days. Keep loopback-only or add auth before exposure. |
| **Phase 6: Evaluation and research experiments** | Reuse evaluation scripts, reports, integrity review and tests. | Locked external/temporal benchmark and repeatable run config | Independent benchmark, per-class/session metrics, calibration, latency, robustness, limitations | 1–2 weeks plus collection. Risks: verified real-data scarcity and holdout contamination. |

**Indicative timeline:** 3–5 weeks for a careful first Model A candidate and controlled integration once data is available; 5–8+ weeks for a small Model B fine-tune, safety evaluation and integration. Data access/annotation and GPU procurement may extend this. These are planning estimates.

## 10. Critical blockers and first five actions

### Critical blockers

1. SQLite has no labels or source provenance; authenticity is unverified and repeated hashes make row counts misleading.
2. Existing model labels do not meet the nine-category target. Annotation guide, labeled operational corpus and per-class acceptance criteria are absent.
3. Evaluation text has been examined and similarity analysis found near-duplicate/template overlap; a new locked holdout is required.
4. No local fine-tuning stack exists; 6 GiB GPU is marginal for QLoRA and CUDA setup is unverified.
5. Recent checked-in Gemini verification got timeouts/503/429 and no successful response; live generation and real-output firewall acceptance remain unverified.
6. Dashboard/API has no authentication; preserve loopback. Company logs require explicit authorization and privacy controls.

### Exact first five implementation tasks

1. **Preserve a frozen baseline:** create a reviewed backup/version-control checkpoint for current files and SQLite; hash V1/V2/V2.1 and evaluation artifacts; record environment and pipeline version.
2. **Trace SQLite provenance:** determine which event cohorts came from live use, tests, demos or fixtures. Document evidence, mark unknown cohorts unknown, and do not call them real attacks.
3. **Write the label/data contract:** define nine categories, multilabel/unknown handling, annotation instructions, privacy redaction, source/license metadata, confidence and adjudication.
4. **Build read-only export/audit tooling:** export only approved redacted fields; deduplicate by hash and normalized text; report cohort/source/session counts and near-duplicates; do not write back to operational DB.
5. **Create a pilot dataset and locked split:** sample verified/provenance-tagged rows plus clearly separated public/synthetic/lab cohorts; annotate a small adjudicated pilot; group by session/source/template; benchmark against V1 before any candidate training.

## Final assessment

**GO / CONDITIONAL GO / NO-GO: CONDITIONAL GO.** Proceed with preservation, provenance triage, data contract and dataset engineering. A Model A experiment is appropriate after a verified labeled pilot and leakage-safe split exist. Keep Model B at design/pilot stage until response data, hardware path, local adapter and safety evaluation are ready. Do not promote artifacts, describe synthetic examples as observed attacks, claim the SQLite rows are real attacker data, or claim independent generalization from previously examined synthetic sets.

### Evidence paths

- Core application: `app/main.py`, `app/honeypot/`, `app/emulator/`, `app/detection/`, `app/firewall/`, `app/llm/`, `app/storage/`, `app/dashboard/`
- Model artifacts/data: `app/detection/classifier/artifacts/`, `app/detection/classifier/dataset.py`, `dataset/splits/`
- Experiments: `experiments/evaluate_pipeline.py`, `experiments/evaluate_v1_vs_v2.py`, `experiments/evaluate_v1_v2_v21.py`
- Integrity/status reports: `reports/research_evaluation_integrity_review.md`, `reports/ml_v2_evaluation.md`, `reports/ml_v2_1_evaluation.md`, `reports/gemini_live_verification.md`, `reports/final_project_readiness.md`
- Runtime/dependencies: `requirements.txt`, `requirements-dev.txt`, `.venv`, `.venv-1`, `.venv-2`
