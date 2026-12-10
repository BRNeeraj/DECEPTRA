# DECEPTRA — Overall Project Report

**Prepared:** 4 December 2026  
**Project:** Explainable Multi-Layer Prompt-Injection Defence for an AI-Powered SSH Honeypot  
**Assessment basis:** Current source tree, project README, stored experiment reports, and dashboard/API smoke checks. The full automated test suite was not rerun for this report.

## 1. Executive Summary

DECEPTRA is a local research prototype for observing suspicious SSH activity and protecting an AI-assisted honeypot from prompt-injection attempts. It combines an interactive SSH honeypot, an in-memory simulated Linux filesystem, deterministic detection rules, a local text classifier, explainable risk scoring, policy decisions, optional Gemini-generated terminal responses behind a response firewall, SQLite forensic records, and a FastAPI monitoring dashboard.

The core architecture is implemented and can be run as an application. The project is best described as a **working prototype under active research**, rather than a production-ready security platform. Main remaining concerns are reproducible dependency installation, independent real-world evaluation, test and benchmark currency, operational hardening, and documentation that matches the current code.

## 2. Project Goals

- Capture SSH interactions safely without running attacker commands on the host.
- Detect prompt injection and related hostile behavior through multiple evidence sources.
- Explain risk and policy decisions with recorded rules, model signals, and risk details.
- Preserve a believable simulated shell for benign and lower-risk commands.
- Keep a searchable, redacted forensic history and provide a dashboard for analysis.

## 3. Architecture and Command Workflow

1. **SSH connection and authentication:** The Paramiko-based honeypot accepts interactive shell sessions. Non-interactive command execution and file-transfer or forwarding requests are rejected by the SSH interface.
2. **Virtual command handling:** Each session uses an in-memory virtual filesystem and a deterministic shell emulator. Attacker input is not passed to the host shell.
3. **Input normalization:** The detection pipeline canonicalizes input and extracts structural or encoding-related indicators.
4. **Rule detection:** Deterministic rules check for prompt injection, LLM manipulation, credential access, reconnaissance, and related behaviors.
5. **ML classification:** A local TF-IDF and Logistic Regression model can provide an injection probability. The currently configured default artifact is `prompt_injection_v1.joblib`; v2 and v2.1 artifacts are experimental candidates.
6. **Risk scoring:** Rule, ML, and contextual evidence are combined into a score from 0 to 100, with correlation damping applied by the scorer.
7. **Policy action:** Default boundaries are ALLOW below 30, FLAG from 30 to below 60, BLOCK from 60 to below 85, and ESCALATE at 85 or above. BLOCK and ESCALATE prevent normal command execution. Eligible FLAG commands may request adaptive LLM output.
8. **Adaptive response guard:** When available and eligible, the Gemini response is checked by a response firewall for prompt or implementation leakage, secrets, host paths, unsafe terminal controls, and excessive output. Rejected or unavailable generations fall back to deterministic shell output.
9. **Audit and monitoring:** Detection events are credential-redacted, hashed, and persisted in SQLite. The FastAPI API exposes dashboard statistics, event records, session timelines, and health/status data. The dashboard polls for updates and supports forensic inspection.

The current AI analysis page presents saved event evidence. Raw LLM completions are not persisted with the detection event, and the stored ML probability is not an independent confidence score.

## 4. Implemented Components

| Area | Current implementation |
|---|---|
| SSH honeypot | Paramiko listener, decoy authentication, bounded interactive sessions, rejection of non-interactive channels |
| Shell isolation | Per-session in-memory virtual filesystem and deterministic command emulator |
| Detection | Input normalization, rule engine, offline classifier, risk scorer, policy engine |
| Adaptive generation | Gemini client/configuration and FLAG-gated response generation |
| Output safety | Response firewall sanitizes/rejects unsafe generated terminal output; deterministic fallback is available |
| Persistence | SQLite event repository, redacted event previews, input hashes, filtering and aggregate queries |
| API and dashboard | FastAPI lifecycle, health/status endpoints, monitoring dashboard, event/session inspection, AI workflow view |
| Research artifacts | Versioned classifier artifacts, synthetic evaluation datasets, benchmark scripts and reports |

The dashboard has recently been updated with a clearer seven-step analysis workflow and a global **Reset All** control. Reset All clears `deceptra_` browser preferences, restores the overview and default filters, and preserves SQLite event history and backend configuration.

## 5. Research and Model Results

### Classifier experiments

The v2.1 report describes a 200-sample experimental training corpus and training-only repeated stratified cross-validation. The selected TF-IDF/Logistic Regression configuration reported **97.1% mean accuracy**, **98.65% recall**, **94.89% precision**, **0.9663 F1**, and **0.9921 ROC-AUC** in that cross-validation. These are internal validation results, not proof of production performance.

The same report compares model versions on 22- and 54-sample evaluation sets. For v2.1 it reports 95.45% accuracy / 90% recall on the 22-sample set and 98.15% accuracy / 95.83% recall on the 54-sample set, with zero false positives in both. The report explicitly labels these comparisons **exploratory** because those evaluation sets had already been examined. They should not be presented as independent held-out results. V2.1 is not the active default model.

### Hybrid pipeline benchmark

The earlier controlled pipeline report used a 22-sample corpus (10 injection and 12 benign/recon). Under its alerting criterion (FLAG or higher), the hybrid pipeline reported 50% attack recall and zero false positives. Under the stricter BLOCK/ESCALATE criterion, recall was 10% with zero false positives. This small, synthetic evaluation illustrates that the current policy is conservative; it does not establish effectiveness against real attacker traffic.

## 6. Strengths

- Defense is layered; the ML model is not the only decision mechanism.
- Attacker commands are handled by a virtual shell rather than the host shell.
- Policy decisions use explicit, auditable thresholds.
- Event records redact credentials and preserve command hashes for integrity checks.
- LLM-generated output is eligibility-gated and passes through a dedicated firewall.
- The experimental reports distinguish exploratory evaluation from training-only validation.
- The dashboard exposes actual backend risk, policy, rule, and ML fields without inventing confidence or stored LLM reasoning.

## 7. Risks, Gaps, and Limitations

1. **Evaluation scope:** The published comparisons rely on small or synthetic datasets. A larger, independently collected SSH corpus and a pre-registered untouched test set are needed before drawing broad effectiveness claims.
2. **Conservative enforcement:** The historic hybrid benchmark shows low recall at the blocking threshold. Alerting and blocking objectives should be evaluated separately and policy thresholds calibrated against operational costs.
3. **Model promotion:** v2/v2.1 candidates have reported experimental improvements, but v1 remains the configured production default. Promotion should follow fresh validation and a documented decision.
4. **Dependency reproducibility:** `requirements.txt` does not list every dependency imported by the current modules (including the Gemini SDK and dotenv support). During local verification, `.venv-2` could not import the app because `google-genai` was absent, while another existing environment contained it. A clean install from the declared requirements therefore needs attention.
5. **Documentation drift:** The README still describes an early scaffold and planned dependencies, so it does not represent the implemented application. Some progress-audit claims also conflict with the current source and should be reconciled before being used as status evidence.
6. **Operational security:** The current dashboard/API has no authentication layer visible in the application routes. Keep it bound to a trusted local interface until access control, deployment configuration, secret management, and monitoring are reviewed.
7. **LLM auditability:** Raw adaptive completions and separate confidence fields are not stored in event records. The dashboard therefore reports these as unavailable. If response audit is needed, add a privacy-reviewed, redacted audit contract rather than implying missing data exists.
8. **Test status:** The repository contains unit and integration test modules, but their current pass/fail status was not established during preparation of this report. Re-run the suite against the exact release candidate before release.

## 8. Recommended Next Steps

1. Update README and setup documentation to describe the current entry point, environment, modules, runtime configuration, and safe local launch procedure.
2. Pin and document all imported runtime and development dependencies; verify a clean environment can import and start the service.
3. Re-run the complete test suite and synthetic benchmark validator, resolve current failures, and record the commit and environment for each result.
4. Build a larger, strictly disjoint evaluation set with benign hard negatives and independently sourced attack examples; report precision, recall, FPR, latency, and uncertainty intervals.
5. Compare v1, v2, and v2.1 on an untouched test set before changing the active model.
6. Decide and document whether the product objective favors low false positives, high attack recall, or distinct alert/block thresholds.
7. Add authentication and deployment safeguards before exposing the API/dashboard beyond localhost.
8. Define a privacy-safe LLM audit record if analysts need to distinguish generation attempts, firewall rejection, and deterministic fallback.

## 9. Overall Assessment

DECEPTRA has a substantial functional foundation: SSH capture, virtualized command handling, layered detection, policy enforcement, optional guarded LLM responses, persistent forensic events, and an integrated dashboard. Its research model results are promising in controlled synthetic settings, but the evidence is not yet independent or broad enough to justify production effectiveness claims. The project’s immediate readiness work is reproducible setup, documentation alignment, current test/validator results, model promotion discipline, and operational access control.

## Source Files and Reports

- `app/main.py` — FastAPI application and lifecycle.
- `app/honeypot/` — SSH server, sessions, and authentication.
- `app/emulator/` — virtual filesystem and shell emulator.
- `app/detection/` — normalization, rules, scoring, policy, and classifier.
- `app/llm/` and `app/firewall/` — adaptive Gemini generation and response firewall.
- `app/storage/` and `app/dashboard/` — event persistence, API, and dashboard.
- `reports/ml_v2_1_evaluation.md` — model v2.1 training and exploratory comparisons.
- `reports/evaluation_report.md` — earlier controlled hybrid pipeline evaluation.
