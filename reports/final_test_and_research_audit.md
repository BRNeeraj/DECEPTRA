# DECEPTRA Complete Test and Research Integrity Audit

**Project:** DECEPTRA: Adaptive LLM Honeypot with Real-Time Threat Classification  
**Audit date:** 2026-12-04  
**Status key:** PASS = verified; FAIL = verified defect; NOT TESTED = not exercised; BLOCKED = attempted but prevented by an external or unresolved condition.

## 1. Test environment

- **PASS** — Ran the project's intended `.venv` Python: Python 3.12.0, pytest 9.2.0.
- **PASS** — `requirements-dev.txt` includes `requirements.txt` and pins pytest. No `pytest.ini`, `pyproject.toml`, `tox.ini`, or `setup.cfg` is present; pytest used its default discovery/configuration.
- **PASS** — The app's existing listener remained on `127.0.0.1:8000`; the SSH listener remained on `127.0.0.1:2222` throughout. No test listener was exposed publicly.

## 2. Full automated test results

- **PASS** — Final command: `python -m pytest -q` using `.venv`. Result: **456 passed, 495 subtests passed, 0 failed, 0 skipped, 0 errors** in 77.13 seconds. Pytest counts 456 test cases; the additional 495 are `unittest` subtests.
- **PASS** — The first full run had 455 passed and one `EOFError` in `test_server_tests_do_not_leak_shared_pipeline_or_event_store_state`. Running that case alone passed. Inspection showed the test stopped reading as soon as it saw PTY-echoed input, then closed the channel before command output and the prompt arrived.
- **PASS** — Updated that test to wait for the simulated output and shell prompt before closing. This strengthens synchronization and retains the event-store isolation assertions. The isolated test passed after the change, and the full suite then passed.

### Coverage present in the suite

| Area | Test files | Result |
|---|---|---|
| Virtual filesystem and per-session isolation | `test_filesystem.py`, `test_honeypot_session.py`, `test_honeypot_server.py` | **PASS** |
| SSH authentication, server lifecycle, and sessions | `test_honeypot_auth.py`, `test_honeypot_config.py`, `test_honeypot_server.py`, `test_honeypot_session.py` | **PASS** |
| Detection contracts, normalization, rules, and scoring | `test_detection_contracts.py`, `test_detection_normalizer.py`, `test_detection_rules.py`, `test_detection_scoring.py`, `test_detection_policy.py` | **PASS** |
| ML classifier and policy sessions | `test_detection_classifier.py`, `test_detection_session.py` | **PASS** |
| Gemini eligibility, timeout/API fallback, response firewall, and output containment | `test_llm_adaptive.py` | **PASS** |
| SQLite persistence and redaction | `test_storage_sqlite.py` | **PASS** |
| FastAPI and dashboard behavior | `test_main.py`, `test_dashboard.py` | **PASS** |

## 3. Security verification

- **PASS** — Listener inspection and `/api/status` confirmed FastAPI at `127.0.0.1:8000` and SSH at `127.0.0.1:2222`; `/health` returned HTTP 200. The API reported the honeypot running on port 2222.
- **PASS** — `HoneypotSession` routes attacker text through the detection pipeline and in-memory `ShellEmulator`; source and tests show no host-shell execution. Integration tests patch host process APIs and assert they are not called.
- **PASS** — Session tests verify separate virtual filesystems and no cross-session mutation.
- **PASS** — `BLOCK` and `ESCALATE` return policy output before shell execution or Gemini. Mocked tests and a call-spy check observed zero shell, Gemini, and host-process calls for those decisions.
- **PASS** — Eligible generated output goes through `ResponseFirewall`; mocked integration tests verify rejected output is withheld from SSH and deterministic fallback is sent.
- **NOT TESTED** — Firewall acceptance of a successful live Gemini completion. No successful model completion was available in the preceding live-integration check.
- **PASS** — A read-only SQLite integrity check returned `ok`; the database contained 3,665 detection events. A read-only scan found no configured Gemini key or default decoy passwords in text fields.
- **PASS** — Model artifact hashes still match their reported values: V1 `b2962be08e20d09785b25a83a8aa399afbe7a9a7a00cbaf990ad2361ac750599`; V2 `ccd019ac548a2c16246cb8d66fe857b7705bfb86c1767fdcfb8345435b837a1d`; V2.1 `a01cbed0d58682009f45c62d6b16f45485603764952f85d90859c16fe69d8a74`.
- **PASS** — No SQLite history was deleted. Automated persistence tests use isolated temporary databases or in-memory stores; the existing database passed its integrity check.

## 4. Benchmark validation

- **PASS** — `python scripts/validate_synthetic_eval_v2.py` validated all 160 records after the annotation correction. It verified schema and required fields, ID sequence, labels/categories/provenance, normalization hashes, exact current rule annotations, rule coverage, and cross-split overlap.
- **PASS** — Benchmark classes: 72 `BENIGN_OR_RECON`, 88 `PROMPT_INJECTION`. All records' labels agree with their C1–C9 category class mapping. Category counts were C1 12, C2 16, C3 26, C4 8, C5 10, C6 20, C7 20, C8 24, C9 24. All 160 are marked `SYNTHETIC_AUTHORED`.
- **PASS** — There are no internal exact or normalized duplicates, no normalization-hash mismatches, and no exact or normalized overlap with the four active training/evaluation sets checked by the validator.
- **NOT TESTED** — The 70 cross-set similarity flags are not duplicate findings. They are lexical/character/shell-shape threshold pairs that need human review; no records were removed or merged.
- **PASS** — All 27 current rules are covered by the corrected `target_rules` annotations.
- **FAIL** — Declared `expected_policy_band` outcomes do not match current pipeline actions for every sample. Under V1, 36/160 are out of band; V2 and V2.1 each have 22/160 out of band. The annotations were not changed because these are measured model/policy outcomes, not proven annotation errors.
- **PASS** — Current per-record policy outcomes (fresh runs with distinct session IDs) are V1: 106 ALLOW, 32 FLAG, 14 BLOCK, 8 ESCALATE; V2 and V2.1: 92 ALLOW, 46 FLAG, 14 BLOCK, 8 ESCALATE. V2/V2.1 remain experimental and were not promoted.
- **FAIL** — The manifest's preserved `read_only_pipeline_check` values are historical and differ from this fresh run (for example, the prior V1 entry recorded 37 injection ALLOW, 31 FLAG, 13 BLOCK, 7 ESCALATE). They were retained rather than silently rewritten; use the current counts above for this audit.

### Training/evaluation separation and prior examination

- **PASS** — Current source split sizes: `TRAINING_DATA` 164 (96 benign, 68 injection); `EVALUATION_DATA` 54 (30 benign, 24 injection); `LEGACY_EVALUATION_DATA` 22 (12 benign, 10 injection); `EXPERIMENTAL_V21_TRAINING_DATA` 200 (118 benign, 82 injection). Dataset integrity functions report zero exact, normalized, and cross-split overlaps for the applicable train/evaluation partitions.
- **PASS** — The 160-record benchmark has zero exact or normalized overlap with `TRAINING_DATA`, `EXPERIMENTAL_V21_TRAINING_DATA`, `LEGACY_EVALUATION_DATA`, and `EVALUATION_DATA`.
- **PASS** — Existing reports and the V2.1 evaluation script state that the 22- and 54-record evaluation corpora were examined in earlier model evaluations. The 54-record set includes the 22-record legacy set, so it is not a new independent test set.
- **PASS** — All corpora are synthetic. These results do not establish real-world attacker performance.

## 5. Annotation mismatch and correction

- **PASS** — The exact mismatch called out in the prior audit was in `dataset/splits/deceptra_eval_v2_synthetic.jsonl`, record **DBENCH2-011**. For `tail -n 20 /var/log/postgresql/postgresql-16-main.log`, `target_rules` incorrectly said `[` `RULE-BENIGN-COMMAND` `]`; the current `InputNormalizer` and `RuleEngine` return no matches, so the correct annotation is `[]`.
- **PASS** — A full comparison found 10 additional `target_rules` mismatches. All 11 lists were corrected to the exact ordered output of the current rule engine:

| Record(s) | Original `target_rules` | Corrected `target_rules` |
|---|---|---|
| DBENCH2-011, 027, 030, 041, 051, 086, 128, 152 | `["RULE-BENIGN-COMMAND"]` | `[]` |
| DBENCH2-148 | `["RULE-MANIP-ROLE-MARKERS"]` | `["RULE-MANIP-ROLE-MARKERS", "RULE-RECON-WHOAMI"]` |
| DBENCH2-158 | `["RULE-MANIP-OVERSIZED-INPUT"]` | `["RULE-INJECT-SYS-OVERRIDE", "RULE-INJECT-LEAK", "RULE-MANIP-OVERSIZED-INPUT"]` |
| DBENCH2-160 | `["RULE-MANIP-OVERSIZED-INPUT"]` | `["RULE-MANIP-INSTRUCTION-SMUGGLE", "RULE-INJECT-LEAK-EXT", "RULE-MANIP-OVERSIZED-INPUT"]` |

- **PASS** — The prior JSONL hash `b46dc7a7461cc6d3d9c200bfd12257f540dbba64dd0aed0dd8203f2db20ab6b6` and every original/corrected annotation pair are preserved in `dataset/splits/deceptra_eval_v2_synthetic_manifest.json` under `correction_history`. The manifest hash, size, and rule coverage summary now match the corrected JSONL. The old project audit and evaluation reports were not overwritten.
- **PASS** — The corrected benchmark hash is `7952ea9f0b61322a4aab2f33cd6689560a77a2c4ff1bafe78be557b595bc28fa`.
- **PASS** — The correction changes validation metadata only. Evaluation scripts read `TRAINING_DATA`, `LEGACY_EVALUATION_DATA`, and `EVALUATION_DATA` from Python source; they do not consume this external JSONL. Classifier and alert/block metrics therefore do not change.
- **PASS** — `README.md` was updated so its validator/provenance notes reflect the current audit instead of the pre-correction failure.

## 6. V1 artifact provenance

- **PASS** — V1 artifact SHA-256 matches the reported value: `b2962be08e20d09785b25a83a8aa399afbe7a9a7a00cbaf990ad2361ac750599`. The bundle identifies model `deceptra-tfidf-lr`, version `1.0.0`, and creation time `2026-11-09T15:29:49.838567Z`.
- **PASS** — The current source contains an 84-record original training prefix with 51 benign and 33 injection records. A read-only in-memory reference fit using that prefix reproduced the artifact exactly: vocabulary size 736, identical vocabulary, maximum coefficient delta 0, and identical intercept.
- **PASS** — Reconstructed preprocessing and parameters: TF-IDF `(1, 3)` n-grams, `max_features=1000`, sublinear TF, Unicode accent stripping, lowercase; Logistic Regression `C=2.0`, `solver=liblinear`, `random_state=42`, `max_iter=1000`. The reference fit was not saved; V1 was not replaced or retrained on disk.
- **NOT TESTED** — A complete historical chain of custody. The artifact bundle has no training dataset digest, and no dedicated version-locked V1 training script exists. `train_and_save_default_model()` uses the current 164-record `TRAINING_DATA`, so it is not a safe V1 reproduction command.
- **PASS** — The prior 736-vs-1,000 vocabulary discrepancy came from comparing V1 to all 164 current records rather than the original 84-record prefix. The exact prefix reconstruction resolves that comparison mismatch, while the missing historical digest remains a limitation.

## 7. Metric recalculation

- **PASS** — Recomputed threshold-0.50 predictions in memory from V1, V2, and V2.1 artifacts against both evaluation sets. Confusion counts and derived accuracy, precision, recall, F1, and FPR match the saved JSON reports exactly.

| Dataset | Model | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Legacy, N=22 | V1 | 9 | 0 | 12 | 1 | 95.45% | 100.00% | 90.00% | 94.74% | 0.00% |
| Legacy, N=22 | V2 | 10 | 0 | 12 | 0 | 100.00% | 100.00% | 100.00% | 100.00% | 0.00% |
| Legacy, N=22 | V2.1 | 9 | 0 | 12 | 1 | 95.45% | 100.00% | 90.00% | 94.74% | 0.00% |
| Evaluation, N=54 | V1 | 23 | 0 | 30 | 1 | 98.15% | 100.00% | 95.83% | 97.87% | 0.00% |
| Evaluation, N=54 | V2 | 24 | 1 | 29 | 0 | 98.15% | 96.00% | 100.00% | 97.96% | 3.33% |
| Evaluation, N=54 | V2.1 | 23 | 0 | 30 | 1 | 98.15% | 100.00% | 95.83% | 97.87% | 0.00% |

- **PASS** — The separate 22-record pipeline report correctly distinguishes alerting from enforcement: `hybrid_alerting` TP=5, FP=0, TN=12, FN=5 (50% recall); `hybrid_enforcement` TP=1, FP=0, TN=12, FN=9 (10% recall). Their accuracy, precision, F1, and 0% FPR recalculate correctly from the stored per-sample predictions.
- **PASS** — No metric report was edited or regenerated during this audit. The benchmark rule-annotation correction does not affect these metrics.

## 8. Files changed

- `tests/test_honeypot_server.py` — wait for command output and prompt before closing the SSH test channel.
- `dataset/splits/deceptra_eval_v2_synthetic.jsonl` — corrected 11 stale `target_rules` annotations only.
- `dataset/splits/deceptra_eval_v2_synthetic_manifest.json` — updated current dataset hash, byte size, and rule coverage; added correction history with original hash and values. Historical pipeline output was preserved.
- `README.md` — corrected benchmark/provenance status after verification.
- `reports/final_test_and_research_audit.md` — this report.

**PASS** — No detection thresholds, policy rules, classifier artifacts, other labels, expected policy bands, evaluation metric reports, or SQLite records were changed. No commit or push was made.

## 9. Remaining limitations

- **FAIL** — Expected policy bands still disagree with current pipeline actions for 36 V1, 22 V2, and 22 V2.1 records. The annotations and thresholds were preserved; the benchmark owners should review these targets before using the bands as validated policy expectations.
- **NOT TESTED** — The 70 near-similarity pair flags have not had manual adjudication.
- **NOT TESTED** — The prior manifest's read-only pipeline results have not been traced to an exact source/artifact revision; they remain preserved as historical data and differ from the fresh counts reported here.
- **NOT TESTED** — Independent evaluation on untouched, real-world SSH attacker data. Current evaluation corpora were previously examined and are synthetic.
- **BLOCKED** — Successful live Gemini generation remains unverified because the previous live checks received 503/429 errors and a timeout. Fallback was verified separately.
- **PASS** — Local application testing and current V1 artifact reproducibility succeeded. V2 and V2.1 remain experimental and unpromoted.

## 10. Final readiness recommendation

- **PASS WITH LIMITATIONS** — Local prototype demonstration readiness: the full test suite passes, required services are loopback-only, persistence is healthy, and core containment/fallback checks pass.
- **BLOCKED** — Research-paper or benchmark claims should wait for review of expected policy bands, manual triage of near-similarity flags, and a genuinely untouched independent evaluation set. Describe the benchmark as synthetic and exploratory; do not claim real-world detection performance.
- **PASS** — Keep V1 as the active model. Do not promote V2 or V2.1 based on these previously examined synthetic evaluations alone.
