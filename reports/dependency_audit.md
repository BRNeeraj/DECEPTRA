# DECEPTRA Dependency Audit

**Project:** DECEPTRA: Adaptive LLM Honeypot with Real-Time Threat Classification  
**Audit date:** 2026-12-04  
**Python target:** 3.12

**Status summary:** PASS — clean installation, imports, startup, endpoints, and cleanup verified. FAIL — none. NOT TESTED — full test suite and live Gemini request. BLOCKED — none.

## 1. Previous dependency problems

- **PASS** — The version-controlled `requirements.txt` baseline contained planning comments rather than installable runtime dependencies. The working project now has explicit, pinned runtime dependencies.
- **PASS** — `requirements-dev.txt` separates pytest from runtime requirements and includes the runtime file with `-r requirements.txt`.
- **PASS** — A complete static scan of Python imports found the third-party import roots `dotenv`, `fastapi`, `google`, `httpx`, `joblib`, `numpy`, `paramiko`, and `sklearn`; each is covered by a declared distribution. The app launcher dependency Uvicorn and the test dependency pytest are also declared.
- **PASS** — There is no `pyproject.toml`; installation is requirements-file based, consistent with the README.
- **PASS** — README setup commands reference the same requirements files and the `app.main:app` Uvicorn entry point.
- **FIXED** — `.venv/` was ignored, but numbered local environments such as `.venv-1` and `.venv-2` were not. Added `.venv-*/` to `.gitignore`.

## 2. Dependencies added, removed, or changed

- **PASS** — No package pins needed changing during this audit. The existing working versions installed successfully in a new Python 3.12 environment, so they were preserved.
- **PASS** — Runtime and development dependencies remain split between `requirements.txt` and `requirements-dev.txt`.
- **PASS** — No packages were added beyond the declared app runtime requirements and pytest for development/testing.
- **PASS** — No dependency file contains a credential-like assignment.

## 3. Final direct dependency versions

| File | Distribution | Version |
|---|---|---:|
| `requirements.txt` | fastapi | 0.162.2 |
| `requirements.txt` | google-genai | 3.7.0 |
| `requirements.txt` | httpx | 0.28.1 |
| `requirements.txt` | joblib | 1.6.0 |
| `requirements.txt` | numpy | 2.5.4 |
| `requirements.txt` | paramiko | 5.1.0 |
| `requirements.txt` | python-dotenv | 1.2.4 |
| `requirements.txt` | scikit-learn | 1.9.1 |
| `requirements.txt` | uvicorn | 0.54.0 |
| `requirements-dev.txt` | pytest | 9.2.0 |

These direct requirements are pinned. Pip resolved and installed their transitive dependencies during the clean install; those transitive versions are not separately pinned in the requirements files.

## 4. Python version

- **PASS** — Fresh audit environment reported Python 3.12.0.
- **PASS** — The wheels for the pinned dependencies installed under Python 3.12.0.
- **NOT TESTED** — The Windows `py` launcher was not available in this shell. The fresh environment was created with the existing `.venv` Python 3.12 interpreter using `python.exe -m venv`; no existing environment was changed.

## 5. Fresh environment installation

- **PASS** — Created a new temporary virtual environment under the system temporary directory; it was separate from `.venv`, `.venv-1`, and `.venv-2`.
- **PASS** — Installed using `python -m pip install -r requirements-dev.txt` in that environment. Pip reported successful installation of all pinned requirements.
- **PASS** — `python -m pip check` reported: `No broken requirements found.`
- **PASS** — Removed the temporary environment and its audit pointer file after verification.
- **PASS** — Existing virtual environments were preserved.

## 6. Application import result

- **PASS** — Imported all discovered third-party runtime roots, `app.main:app`, and the actual `app.llm.client.GeminiClient` implementation.
- **PASS** — `google.genai`, `dotenv`, and the pinned supporting modules imported successfully.
- **PASS** — `GeminiClient` is the source's class name; no source change was required for the initial audit-script naming mismatch.
- **NOT TESTED** — The full pytest suite was not run as part of this installation and startup verification.

## 7. API health-check results

- **PASS** — Started Uvicorn on `127.0.0.1:8001` and the honeypot on `127.0.0.1:2224`, using alternate localhost ports so the existing service was not disturbed.
- **PASS** — `GET /health` returned HTTP 200.
- **PASS** — `GET /api/status` returned HTTP 200.
- **PASS** — The listener inspection showed both audit ports bound only to `127.0.0.1`.
- **PASS** — Uvicorn exited on Ctrl+C and the audit listeners were released.

## 8. Gemini configuration verification

- **PASS** — Installed `google-genai==3.7.0` and `python-dotenv==1.2.4`; Gemini SDK and client imports succeeded.
- **PASS** — Harmless dummy environment values confirmed precedence: `GEMINI_API_KEY` before `LLM_API_KEY`, and `GEMINI_MODEL` before `LLM_MODEL`.
- **PASS** — Environment-backed configuration loaded with a key present without printing or logging the key. The configured model identifier was `gemini-3.8-flash`; application normalization preserves configured identifiers. The source default, used only when no model is configured, is `gemini-4-hydrogen`.
- **NOT TESTED** — No live Gemini API request was made. Import and configuration compatibility do not verify that the configured model is currently available to the account or API endpoint.

## 9. Git ignore and secret checks

- **PASS** — `.env` is ignored by Git and is not tracked.
- **PASS** — `.env.example` API-key entries are placeholders only.
- **PASS** — No credential-like assignments were found in `requirements.txt` or `requirements-dev.txt`.
- **PASS** — `.venv`, `.venv-1`, and `.venv-2` are ignored after adding `.venv-*/`.
- **PASS** — The temporary environment and pointer file were removed.
- **PASS** — The classifier artifact's SHA-256 and file metadata matched before and after the audit.
- **PASS** — The SQLite database size and last-write timestamp matched before and after the audit; no API call that creates an event was made.
- **NOT TESTED** — The SQLite file's SHA-256 could not be read because the already-running application held it open. Its size and last-write timestamp were unchanged.

## 10. Remaining limitations

- **NOT TESTED** — Transitive dependency versions are resolved by pip and are not pinned in a full lock file. The tested installation is reproducible for the direct versions listed above, but future transitive releases may resolve differently.
- **NOT TESTED** — Gemini network/model availability and response behavior were not tested.
- **NOT TESTED** — Automated tests were not run; this audit verified installability, imports, app startup, required health endpoints, and shutdown.
- **NOT TESTED** — README's `py -3.12` launcher command could not be executed in this shell because the `py` launcher is unavailable here. The Python 3.12 interpreter in the existing project venv was used to create the isolated test environment instead.

## Files changed in this audit

- `.gitignore` — added `.venv-*/` to ignore numbered virtual environments.
- `reports/dependency_audit.md` — this audit report.

No application source, detection logic, thresholds, dashboard files, model artifacts, datasets, or database records were modified. No Git commit or push was made.
