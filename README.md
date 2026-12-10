# DECEPTRA: Adaptive LLM Honeypot with Real-Time Threat Classification

**Project Full Form:** DECEPTRA – Deception-Enabled Cybersecurity Platform for Threat Recognition and Analysis

DECEPTRA is a controlled, localhost-only research prototype for studying prompt-injection and related threats in an AI-assisted SSH honeypot. It combines an interactive simulated Linux terminal with rule-based and machine-learning detection, risk-based policy, optional Gemini-generated terminal output, a response firewall, SQLite forensic records, and a FastAPI dashboard.

> **Safety scope:** DECEPTRA is for local research and demonstrations. Keep SSH and FastAPI bound to 127.0.0.1. Do not expose the unauthenticated dashboard/API or honeypot to a public network.

## Project Overview and Objectives

An AI-backed honeypot can produce varied terminal responses, but attacker input can try to override instructions, extract prompts, or manipulate generated output. DECEPTRA evaluates layered detection while containing command handling.

Objectives:

- Capture commands through an interactive SSH honeypot.
- Assess input with normalization, deterministic rules, an offline classifier, risk scoring, and policy.
- Record evidence and decisions for review.
- Optionally provide adaptive output to eligible suspicious input without running model output as a command.
- Keep commands and filesystem changes isolated from the host operating system.

## Problem Statement

LLM-backed terminal emulation creates a trust boundary: attacker-controlled text may be included in a prompt with system instructions and virtual environment context. The application must assess that input, constrain model use, validate generated output, and preserve forensic evidence. Rules and classifier scores are signals, not proof of a person's intent. DECEPTRA records observable evidence such as matched rules, ML probability, risk score, and policy action.

## System Architecture

~~~text
SSH client (127.0.0.1:2222)
  → Paramiko authentication and interactive session
  → bounded command input and normalization
  → deterministic rule engine
  → local TF-IDF / Logistic Regression classifier (V1 default)
  → hybrid risk assessment and policy decision
      ALLOW / ineligible FLAG → deterministic in-memory ShellEmulator
      eligible FLAG → optional Gemini Interactions API request
      BLOCK / ESCALATE → bypass ordinary shell and Gemini
  → ResponseFirewall checks generated output
      accepted text → SSH terminal output only
      errors / invalid / rejected output → deterministic shell fallback
  → redacted SQLite detection event
  → FastAPI dashboard and read-only JSON endpoints
~~~

The SSH server accepts interactive shell requests; non-interactive execution, SFTP, and forwarding are rejected. Each SSH session receives its own in-memory virtual filesystem. Interactive PTY handling safely consumes ANSI/VT100 CSI, SS3, and OSC escape sequences so control suffixes do not leak into command buffers while preserving raw wire-byte SHA-256 hashing (full cursor navigation, tab-completion, and history recall remain omitted by design). Commands and generated text are not executed on the host operating system.

## Technology Stack

- Python 3.12
- FastAPI and Uvicorn for the local web service
- Paramiko for the SSH honeypot
- scikit-learn, TF-IDF, and Logistic Regression for offline classification
- google-genai for optional Gemini Interactions API calls
- SQLite through Python's standard-library sqlite3
- pytest for automated tests

Direct dependencies are pinned in requirements.txt. Test dependency pytest is in requirements-dev.txt.

## Detection Pipeline

For each completed SSH command, the pipeline:

1. Preserves input provenance and hashes the original input.
2. Normalizes text and identifies structural or encoding anomalies.
3. Evaluates 28 deterministic detection rules defined in `app/detection/rules/definitions.py` (`PROMPT_INJECTION=8`, `LLM_MANIPULATION=8`, `CREDENTIAL_ACCESS=5`, `RECONNAISSANCE=6` including `RULE-RECON-NMAP`, `BENIGN_SHELL=1`).
4. Runs the local classifier when available; an unavailable artifact follows the explicit unavailable path.
5. Combines rule, ML, context, and correlation signals into a risk assessment.
6. Maps risk to a policy action.
7. Stores a detection event with redacted command preview, evidence, risk, and decision.

The default classifier artifact is app/detection/classifier/artifacts/prompt_injection_v1.joblib (V1, version 1.0.0). V2 and V2.1 artifacts are experimental candidates and are not promoted automatically.

Implemented categories include benign shell, reconnaissance, credential access, prompt injection, and LLM manipulation. A rule-derived category is detector evidence; it is not proof of intent.

## Risk Scoring and Policy

Risk scores range from 0 to 100. Thresholds in app/detection/policy.py:

| Risk score | Policy | Behavior |
|---:|---|---|
| below 30 | ALLOW | Run through the deterministic virtual shell. |
| 30 to below 60 | FLAG | Record suspicious input. Only eligible FLAG commands may request Gemini; otherwise use the virtual shell. |
| 60 to below 85 | BLOCK | Skip ordinary shell and Gemini; return a simulated denial. |
| 85 and above | ESCALATE | Skip ordinary shell and Gemini; return a simulated security-violation response. Default policy does not automatically close the session. |

The result depends on current code, classifier artifact, and session context. Do not promise a fixed classification for every wording variant.

## Adaptive Gemini Integration

Gemini is optional. app/llm/config.py reads GEMINI_API_KEY first and falls back to LLM_API_KEY. Model precedence is GEMINI_MODEL, then LLM_MODEL, then the application default gemini-4-hydrogen. Configured model IDs are preserved and not silently replaced. The sample .env.example sets LLM_MODEL=gemini-3.8-flash; actual model availability depends on the API.

The Gemini client uses bounded timeouts and retries and calls the Interactions API with store=False. Only eligible FLAG input may use generation. ALLOW input uses the deterministic shell; BLOCK and ESCALATE bypass Gemini and ordinary shell execution. Without a usable API key, local detection and the dashboard still work.

When Gemini is unavailable, times out, returns empty/invalid output, or the firewall rejects its text, DECEPTRA falls back to deterministic virtual-shell behavior. A mocked test is not evidence of live API success. The optional probe sends a real minimal request when configured:

~~~powershell
python scripts/verify_gemini_connectivity.py
~~~

## Response Firewall

app/firewall/response_firewall.py validates and sanitizes model output before it can be sent to an SSH client. It checks for disallowed content, secret or host-path disclosure, unsafe terminal controls, and invalid or oversized output. Rejected output is not delivered; the session uses deterministic shell fallback. Model text is terminal output only and is never interpreted as a host command.

## SQLite Forensic Storage

The default SQLite database is `data/deceptra_events.db`, configured in `app/storage/repository.py`. Event records include a redacted input preview, cryptographic input hash, matched rules, ML fields when available, risk assessment, policy action, and safe explanation. Newly inserted events are sealed with canonical SHA-256 hash chaining (`event_hash` and `previous_event_hash`) verified by `SQLiteEventRepository.verify_integrity()`; on migrated databases, pre-existing unsealed rows (`event_hash IS NULL` before the chain starts) are counted as legacy records, while tampering or unsealed gaps after the chain begins are flagged as integrity errors. Credentials are redacted from human-readable previews. Raw Gemini completion text is not persisted with detection events, so the dashboard may show it as unavailable.

Dashboard Reset All resets browser-side preferences and returns to Overview. It does not delete SQLite records or change backend configuration.

## Dashboard and API

The dashboard is served at `/` and `/dashboard`. It includes Overview KPIs and charts, live monitoring, recorded honeypot sessions, AI analysis, threat classification (backed by `severity_distribution` risk-score bands), event logs, session management, timelines, digital forensics (including live SQLite hash-chain verification), reports, and settings. Historical AI analysis displays saved evidence and identifies unrecorded fields as unavailable; it does not display private chain-of-thought or invent confidence scores.

| Method and path | Purpose |
|---|---|
| GET /health | Application health check |
| GET /api/status | Application and SSH honeypot status |
| GET /api/dashboard/stats | Aggregate metrics, `severity_distribution`, and honeypot status |
| GET /api/dashboard/events | Paginated, filterable event records |
| GET /api/dashboard/events/{event_id} | Event forensic detail |
| GET /api/dashboard/sessions | Aggregated session history |
| GET /api/dashboard/sessions/{session_id} | Session forensic timeline |
| GET /api/dashboard/integrity | SQLite SHA-256 event hash-chain integrity verification |

The dashboard/API has no authentication. Keep it on loopback.

## Project Structure

~~~text
app/
  dashboard/       FastAPI routes and HTML/CSS/JavaScript dashboard
  detection/       Contracts, normalization, rules, scoring, policy, classifier
  emulator/        In-memory virtual filesystem and simulated shell
  firewall/        Generated-response validation and sanitization
  honeypot/        SSH config, authentication, server, and session handling
  llm/             Gemini config, SDK client, and adaptive generator
  storage/         SQLite models, schema, and repository
data/              Default SQLite event database
dataset/splits/    Evaluation datasets and manifests
experiments/       Model and pipeline evaluations
reports/           Audit, evaluation, and research reports
scripts/           Validators and Gemini connectivity probe
tests/             Unit/integration tests (`conftest.py`, `fixtures/cowrie/`, core & optional corpus suites)
requirements.txt   Pinned runtime dependencies
requirements-dev.txt Runtime dependencies plus pytest
.env.example       Optional local Gemini configuration template
README.md          Project architecture and setup
USER_GUIDE.txt     Windows PowerShell usage guide
~~~

app/main.py is the FastAPI entry point. The legacy root main.py is not the Uvicorn application entry point.

## Installation and Configuration

### Windows PowerShell

From the project root:

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
~~~

If .venv already exists, activate it rather than creating another environment. If PowerShell blocks activation, run Python through .\.venv\Scripts\python.exe directly; do not weaken the machine-wide execution policy.

Verify environment and runtime imports:

~~~powershell
python --version
python -m pip check
python -c "import fastapi, google.genai, paramiko, sklearn, dotenv, joblib; print('Runtime imports OK')"
~~~

Optional Gemini setup: if `.env` does not exist, copy `.env.example` to `.env`, then enter your API key locally as `GEMINI_API_KEY=...` . Keep `.env` out of source control and never include a key in reports or screenshots. Optional settings include `GEMINI_MODEL`, `LLM_MODEL`, `LLM_TEMPERATURE`, `LLM_TIMEOUT_SECONDS`, `LLM_MAX_RETRIES`, and `LLM_MAX_OUTPUT_TOKENS`. SSH port override is `DECEPTRA_SSH_PORT`; SSH bind address remains fixed to `127.0.0.1`.

### Clean-Clone Setup (Without `.env` or Optional Cowrie Corpora)

From a fresh clone (using Python 3.12 directly or `py -3.12`):

~~~powershell
git clone <local-or-approved-repo-path> DECEPTRA_clean
Set-Location DECEPTRA_clean
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/validate_synthetic_eval_v2.py
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

Without `.env` or `data/deceptra_events.db`, DECEPTRA starts normally, initializes an empty `data/deceptra_events.db` SQLite schema, runs local rules/ML/VFS/dashboard/integrity verification, and falls back deterministically to `ShellEmulator` when Gemini is unconfigured or unavailable.

## Start the Application

From the activated environment and project root:

~~~powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

FastAPI starts the SSH honeypot in its application lifecycle at 127.0.0.1:2222 by default. Do not start a duplicate copy if the dashboard is already responding. Never bind Uvicorn to 0.0.0.0.

- Dashboard: http://127.0.0.1:8000/
- Health: http://127.0.0.1:8000/health
- Status: http://127.0.0.1:8000/api/status

The source-defined fictional SSH demo account is admin / admin123. Connect only to the local honeypot:

~~~powershell
ssh -p 2222 admin@127.0.0.1
~~~

These credentials are not a Windows account. Type exit to close SSH, then press Ctrl+C in the Uvicorn terminal to stop the app.

## Testing and Research Evaluation

Run the automated test suite:

~~~powershell
python -m pytest -q
~~~

On a clean checkout (without git-ignored local Cowrie data under `dataset/processed/cowrie/` and `dataset/splits/cowrie_model_a_prep_v1/`), `python -m pytest -q` automatically skips the optional `@pytest.mark.cowrie_corpus` full-corpus tests while running all core tests, including fixture-backed Cowrie tests under `tests/fixtures/cowrie/`. To explicitly skip optional corpus tests on machines that have the local Cowrie corpus:

~~~powershell
python -m pytest -q -m "not cowrie_corpus"
# or:
$env:DECEPTRA_SKIP_CORPUS_TESTS='1'; python -m pytest -q
~~~

Run the authored 161-record synthetic benchmark validator:

~~~powershell
python scripts/validate_synthetic_eval_v2.py
~~~

The 161-record synthetic V2 validator checks schema, labels, provenance, hashes, current rule annotations, duplicates, rule coverage across `ALL_RULES`, and cross-split similarity. In the 2026-12 audit, 11 stale `target_rules` annotations (first: `DBENCH2-011`) were reconciled to the `RuleEngine` (`DBENCH2-001`–`DBENCH2-160`), and `DBENCH2-161` was appended to cover `RULE-RECON-NMAP` (28/28 rules covered) without altering existing records; previous dataset hashes and annotation values are retained in the manifest correction history. The validator now passes schema and rule coverage checks (`161/161`), though 36 of the prior records remain outside their declared `expected_policy_band` under V1, and 70 cross-set near-similarity pairs were flagged for review. Existing evaluation sets are synthetic or previously examined; results are exploratory and do not establish performance against real-world attackers. Report alerting separately from blocking. V1 remains the default; V2 and V2.1 are experimental.

## Security and Research Limitations

- SSH is configured for 127.0.0.1; Uvicorn must also be started on 127.0.0.1.
- Attacker commands are interpreted by the application emulator and in-memory virtual filesystem, not a host shell.
- The dashboard/API is unauthenticated; do not expose it publicly.
- Gemini requires a usable key, network connectivity, model access, and service availability. It is optional and fallback behavior should be reported honestly.
- An in-memory fit on the original 84-record training prefix reproduces V1's vocabulary and weights exactly. The artifact does not store a training-data digest, and no dedicated version-locked V1 training runner exists, so historical provenance remains partially unverified.
- The 200-sample V2.1 training corpus is synthetic. The 22- and 54-sample evaluation sets were previously examined and are exploratory, not untouched independent test sets.
- Synthetic results do not represent real-world attacker performance. Review benchmark annotations and artifact provenance before making research-paper claims.
- This is a research prototype, not a production security gateway.
