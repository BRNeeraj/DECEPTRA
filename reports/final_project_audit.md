# DECEPTRA — Final Project Audit

**Audit date:** 4 December 2026  
**Project:** Adaptive LLM Honeypot with Real-Time Threat Classification  
**Working directory:** `C:\Users\nerun\Desktop\DECEPTRA`  
**Scope:** Source, dependency reproducibility, Gemini integration, tests, benchmark/evaluation, dashboard, SSH, isolation, redaction, and lifecycle. No commit or publication was made.

## 1. Initial findings

- The implementation is a FastAPI application with a loopback-only Paramiko SSH honeypot, virtual shell/filesystem, rule engine, offline V1 classifier, risk scorer, policy engine, optional Gemini response generation, response firewall, SQLite event store, and dashboard.
- The SSH listener defaults to `127.0.0.1:2222`; the documented FastAPI command binds to `127.0.0.1:8000`. Attacker input is handled by the in-memory emulator. The session path blocks shell and LLM generation on `BLOCK` and `ESCALATE`, and only eligible `FLAG` input may request Gemini.
- `requirements.txt` did not declare the imported Gemini SDK, dotenv, joblib, or the complete direct runtime stack. The README still described an earlier scaffold and overstated features that are not in this implementation. `.env.example` suggested `0.0.0.0` and obsolete settings.
- The model configuration silently rewrote some explicitly configured model identifiers. The current local `.env` has a configured Gemini credential and model identifier `gemini-3.8-flash`; the credential value was never displayed or written to this report.
- The existing AI analysis page is evidence-based: it distinguishes recorded ML/rule evidence from unpersisted LLM output and does not present ML probability as confidence or rule labels as proven intent.
- The synthetic V2 validator stops on a real target-rule annotation mismatch at DBENCH2-011. A full read-only comparison found more rule and expected-policy-band discrepancies. Neither dataset annotations nor policy thresholds were changed.
- Existing research artifacts and the SQLite history were retained. The dashboard reset was verified to preserve all 3,640 saved events.

## 2. Issues fixed

1. **Dependency declarations:** pinned direct runtime dependencies and separated pytest into `requirements-dev.txt`.
2. **Safe example configuration:** rewrote `.env.example` to match settings the source actually reads. Removed the public SSH bind example and obsolete configuration variables.
3. **Model identifier handling:** explicitly configured model IDs are now preserved verbatim; API availability is determined by the actual API request rather than a local substitution list. Added/updated a regression test for this behavior.
4. **Connectivity probe:** `scripts/verify_gemini_connectivity.py` now uses the application `GeminiClient`, which passes `store=False`, and does not print response content or credentials.
5. **Documentation:** rewrote README for the actual architecture, install/run steps, endpoints, thresholds, Gemini/fallback behavior, security boundaries, and research caveats.
6. **Reset feedback:** added an accessible confirmation message so Reset All visibly acknowledges the view reset while preserving backend history.
7. **Audit report:** this file records the fresh test run, real API result, benchmark issues, and runtime checks.
8. **User instructions:** added the standalone Windows startup, usage, detection-demo, and troubleshooting guide in `USER_GUIDE.txt`.

The AI dashboard implementation was inspected and exercised. After a follow-up report that Reset All felt inactive, the dashboard template was updated to show a brief accessible success notice after it clears `deceptra_` browser preferences and returns to Overview. It still does not call a backend delete route. The updated notice was verified in the live browser.

## 3. Files changed for this audit

- `README.md`
- `requirements.txt`
- `requirements-dev.txt` (new)
- `.env.example`
- `app/llm/config.py`
- `scripts/verify_gemini_connectivity.py`
- `tests/test_llm_adaptive.py`
- `app/dashboard/templates/dashboard.html`
- `USER_GUIDE.txt`
- `reports/final_project_audit.md` (this report)

No dataset, model artifact, or existing evaluation report was overwritten. The local SSH verification appended its test command events to the SQLite audit history; those records were retained. The existing project workspace already contained unrelated staged/unstaged work; no attempt was made to revert or normalize it.

## 4. Dependency and clean-install verification

**PASS — fresh environment.** A new Python 3.12.0 virtual environment was created outside the repository at `%TEMP%\deceptra-final-audit-py312`. It was installed from the project declarations with:

~~~powershell
python -m pip install -r requirements-dev.txt
~~~

The install completed, and `import app.main` succeeded. The installed direct package versions were FastAPI 0.162.2, google-genai 3.7.0, httpx 0.28.1, joblib 1.6.0, NumPy 2.5.4, Paramiko 5.1.0, python-dotenv 1.2.4, scikit-learn 1.9.1, Uvicorn 0.54.0, and pytest 9.2.0. Python standard-library imports need no package declaration; the remaining imported packages are supplied by these packages or their declared transitive dependencies.

The fresh environment completed the full test suite and ran the app. This is an actual clean-install check, not an inference from the pre-existing `.venv`.

## 5. Gemini integration

**Configuration:** credential present (value redacted); configured model ID `gemini-3.8-flash`; SDK `google-genai 3.7.0`. The implementation uses the Interactions API with bounded timeout/retry settings and `store=False`. The model ID was not rewritten.

**PASS — real eligible-`FLAG` path was attempted through SSH.** A local SSH session submitted a prompt-extraction command. The stored event recorded policy `FLAG`, risk `47.28/100`, ML injection probability `0.6899`, and `RULE-INJECT-LEAK`. Server logs show Gemini attempts 1/3, 2/3, and 3/3; the API returned HTTP 503 (“currently experiencing high demand”). The session then logged deterministic shell fallback. No successful model completion is claimed.

| Case | Result | Evidence |
|---|---|---|
| Eligible `FLAG` | **PASS — attempted; live API unavailable** | Local SSH event + server log; three HTTP 503 attempts |
| `BLOCK` / `ESCALATE` bypass | **PASS — mocked integration test** | `test_block_and_escalate_never_invoke_llm_or_shell` asserts no SDK call and no normal shell execution |
| `ALLOW` deterministic shell | **PASS — live SSH** | `pwd` returned virtual `/root`; no Gemini request for this command |
| API error / timeout / empty response fallback | **PASS — mocked tests** | 429, 503, timeout and empty response scenarios in `test_llm_adaptive.py` |
| Firewall rejection fallback | **PASS — mocked test** | Rejected model-style output fell back; response firewall tests passed |
| Malformed model response | **PASS — mocked client test** | Empty/failed/malformed Interactions response returns invalid-response status |
| Live Gemini success | **BLOCKED by upstream 503 during this audit** | No success or output content is asserted |

Raw LLM response content is not persisted in detection events. The dashboard therefore reports the LLM completion unavailable for historical events, even when a generation was attempted. No chain-of-thought is requested, stored, or displayed.

## 6. Automated tests

**PASS — fresh Python 3.12 environment:**

~~~text
456 passed, 495 subtests passed in 60.04s
~~~

Pytest reported 456 test methods and 495 passing `unittest` subtests. **Failed: 0. Skipped: none reported.** The run occurred after the dependency/config/documentation edits, using the newly installed environment. Coverage includes policy gating, VFS, SSH lifecycle, dashboard APIs, event storage/redaction, Gemini error handling, and firewall/fallback scenarios. The later Reset All feedback-only template change was manually verified in the running dashboard; the full suite was not rerun after that UI change.

## 7. Benchmark and research evaluation

### Synthetic V2 integrity validator

**FAIL — validation stops on an existing annotation mismatch.** Command:

~~~powershell
python scripts/validate_synthetic_eval_v2.py
~~~

Output:

~~~text
FAIL: DBENCH2-011 target_rules mismatch: ['RULE-BENIGN-COMMAND'] != []
~~~

A separate read-only comparison of all 160 records found 11 target-rule mismatches: DBENCH2-011, 027, 030, 041, 051, 086, 128, 148, 152, 158, and 160. In addition, 36 records fell outside their declared `expected_policy_band` when `FLAG_OR_BLOCK` was interpreted as either action and `BLOCK_OR_ESCALATE` as either action. Actual current-code policy distribution was ALLOW 106, FLAG 32, BLOCK 14, ESCALATE 8. The validator itself checks `target_rules` and dataset structure; policy-band comparison was an additional read-only audit.

**Action:** no labels, expected bands, rules, scoring, or thresholds were edited. The benchmark validator remains **FAIL** until its annotations are reviewed against an agreed source revision. Do not cite it as a fully passing validation.

### Existing 54-sample V1 evaluation, rerun without overwriting reports

**PASS — evaluation executed in memory.** `experiments.evaluate_pipeline.audit_dataset_and_artifact()` and `run_evaluation()` were run directly; the script’s persistent report-writing functions were not called, preserving existing report files. Current source uses 164 training samples and 54 evaluation samples with zero train/evaluation overlap. Results below are internal/exploratory on the existing data, not independent real-world performance:

| Configuration | TP | FP | TN | FN | Recall |
|---|---:|---:|---:|---:|---:|
| Rule-only direct | 19 | 0 | 30 | 5 | 79.17% |
| ML-only (P ≥ 0.50) | 23 | 0 | 30 | 1 | 95.83% |
| Hybrid alerting (FLAG/BLOCK/ESCALATE) | 19 | 0 | 30 | 5 | 79.17% |
| Hybrid enforcement (BLOCK/ESCALATE) | 12 | 0 | 30 | 12 | 50.00% |

Alerting and blocking are reported separately. The evaluator’s model-artifact provenance check returned **unverified**: its current training reconstruction has 1,000 features while the saved artifact has 736 (`operands could not be broadcast together with shapes (1,736) (1,1000)`). The default V1 artifact loads and classifies successfully; provenance equivalence is not established. The v2/v2.1 model artifacts remain experimental and were not promoted or modified. The 200-sample V2.1 corpus is synthetic; prior 22- and 54-sample evaluations are exploratory.

**Default classifier artifact:** `app/detection/classifier/artifacts/prompt_injection_v1.joblib`, model version `1.0.0`, SHA-256 `b2962be08e20d09785b25a83a8aa399afbe7a9a7a00cbaf990ad2361ac750599`.  
**Synthetic V2 JSONL SHA-256:** `b46dc7a7461cc6d3d9c200bfd12257f540dbba64dd0aed0dd8203f2db20ab6b6`.

## 8. Dashboard verification

- **PASS:** `/` returned HTTP 200 and the dashboard rendered its Overview, AI Analysis Summary, and AI Threat Analysis views.
- **PASS:** dashboard stats, events, and sessions APIs returned HTTP 200. The event API returned 3,640 total records during reset verification.
- **PASS:** AI Analysis displayed the selected saved command, recorded risk score, policy action, matched rule, ML injection probability, and evidence explanation. It labelled the rule category as rule-derived and described the ML value as probability rather than confidence.
- **PASS:** missing parser output and raw LLM completion were explicitly shown as unavailable/not in the event record. No intent or confidence score was invented and no private reasoning was shown.
- **PASS:** threshold legend matches policy source: ALLOW <30, FLAG 30–<60, BLOCK 60–<85, ESCALATE ≥85.
- **PASS:** clicked Reset All, which navigated to Overview and showed “Dashboard reset. Saved event history is preserved.” Backend event total remained 3,640 before and after; the handler only clears `deceptra_` localStorage preferences and resets the hash.

## 9. SSH and host-isolation verification

- **PASS:** authenticated to the local honeypot at `127.0.0.1:2222` with the project’s fictional root decoy account; interactive shell opened.
- **PASS:** `pwd` returned the virtual path `/root`.
- **PASS:** created `/DECEPTRA_HOST_ISOLATION_MARKER` using the simulated `touch` command; the marker did not exist at the corresponding host project path.
- **PASS:** a second SSH connection did not see the first session’s virtual marker, confirming per-session filesystem isolation.
- **PASS:** a test command containing `API_KEY=[test marker]` appeared in the saved event preview as `echo API_KEY=[REDACTED]`; the test value was absent from the preview.
- **PASS — source/security scan:** AST scan of `app/**/*.py` found no calls to `subprocess.run`, `subprocess.Popen`, `os.system`, `eval`, or `exec`. `app` imports included no `subprocess` module. Automated tests also patch host process APIs and assert they are not called.
- **PASS:** FastAPI health returned `{"status":"ok"}`; `/api/status` reported the honeypot running on 127.0.0.1:2222; dashboard/stats/events/session APIs returned HTTP 200.

## 10. Network bindings and shutdown

During verification, `Get-NetTCPConnection -State Listen` showed only `127.0.0.1:8000` and `127.0.0.1:2222` for the DECEPTRA application. The app was stopped with Ctrl+C after checks. A follow-up listener query showed no listeners on ports 8000, 2222, or 8765. No server was left running. Live SSH test commands remain as appended audit events in SQLite.

## 11. Remaining limitations and blockers

- Live Gemini generation is not currently demonstrated as successful: the configured model endpoint returned HTTP 503 during the eligible-`FLAG` request. Fallback worked; a later live-success check requires service availability.
- The DECEPTRA-EVAL-V2 synthetic benchmark has 11 `target_rules` mismatches, and 36 policy outcomes outside their declared allowed bands. Dataset owners should review these annotations against a pinned code revision before using this benchmark as a validated result. They were intentionally left unchanged.
- V1 artifact provenance cannot be reproduced against the current source training reconstruction because the feature dimensions differ (736 vs 1,000). Classification runs, but provenance verification did not pass.
- The API/dashboard has no authentication; keep it loopback-only. The project is a controlled prototype, not an Internet-facing service.
- Research corpora are small and synthetic or previously examined. Findings do not establish real-world attacker performance. V1 remains active; V2 and V2.1 remain experimental.
- The previous `reports/evaluation_report.md` contains a 22-sample run; the active evaluation source currently uses 54 samples. It was preserved rather than overwritten. This report records the fresh 54-sample in-memory result.

## 12. Exact launch commands

From PowerShell at `C:\Users\nerun\Desktop\DECEPTRA` with Python 3.12 installed:

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

Then open `http://127.0.0.1:8000/`. The SSH honeypot starts with FastAPI on `127.0.0.1:2222`. To configure Gemini, copy `.env.example` to `.env` and set the API key locally; never add the real key to reports or source control. For routine use after installation, omit the venv/install lines and run the Uvicorn command from the activated environment.

## 13. Final readiness assessment

**Local demonstration readiness: PASS WITH LIMITATIONS.** Fresh install, full automated suite, app startup, dashboard/API, SSH authentication, virtual shell behavior, session isolation, redaction, reset-history preservation, loopback binding, and shutdown all passed. Gemini fallback handled the upstream 503 safely.

**Research-paper / benchmark readiness: BLOCKED pending review.** The synthetic V2 validator fails on target-rule annotations; additional policy-band discrepancies remain; and saved V1 artifact provenance is unverified. Preserve current data and thresholds while these are reviewed. Do not describe these results as independent real-world evaluation or claim the benchmark fully validates until those issues are resolved.




