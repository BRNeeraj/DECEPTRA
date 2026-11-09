# DECEPTRA

## Explainable Multi-Layer Prompt-Injection Defence for an AI-Powered SSH Honeypot

---

### 1. Project Overview
**DECEPTRA** is an advanced academic cybersecurity research project focused on securing Large Language Model (LLM)-driven deception systems against adversarial prompt-injection and jailbreak attacks.

Traditional low-interaction honeypots (e.g., Cowrie) use static or heuristic-based emulators that can quickly be fingerprinted and circumvented by seasoned attackers. Modern honeypots leverage generative AI to provide dynamic, convincing terminal interactions that emulate complex operating system environments. However, exposing an LLM directly to adversary-controlled input creates a critical attack surface: **indirect and direct prompt injection**, jailbreaking, system prompt extraction, and manipulation of deception state.

DECEPTRA designs, implements, and evaluates an **explainable multi-layer defense architecture** specifically tailored to safeguard AI-powered SSH honeypots while maintaining interaction fidelity.

---

### 2. Problem Statement
When attackers interact with an AI-driven SSH honeypot, terminal inputs are translated into contextual prompts for an underlying language model. Adversaries can exploit this translation by embedding prompt-injection payloads (e.g., instructions to ignore previous system constraints, simulate fictitious root privileges, extract system prompts, or induce hallucinations). Existing defenses either:
1. Act as black-box filters lacking interpretability and auditable forensic reasoning.
2. Rely on single-point heuristics that attackers readily bypass through obfuscation, multi-turn payload staging, or semantic encoding.
3. Degrade honeypot deception fidelity by failing or blocking typical administrative commands prematurely.

There is a critical need for a **layered defense mechanism** that detects adversarial intent, provides **interpretable forensic explanations** for security analysts, and preserves the believability of the deception environment.

---

### 3. Objectives
- **Multi-Layer Defensive Shielding:** Develop a pipeline incorporating pre-execution firewall validation, heuristic token analysis, contextual intent classification, and output sanitization.
- **Explainability & Attribution:** Generate transparent, feature-level attribution and forensic explanations (e.g., attribution scores, highlighted adversarial tokens) for every flagged input.
- **Deception Preservation:** Ensure benign administration commands pass through seamlessly to maintain high interactive fidelity.
- **Controlled Confinement:** Guarantee total containment so attacker commands cannot escape, manipulate the underlying model's core instructions, or execute on the host.
- **Empirical Evaluation:** Benchmark detection latency, precision, recall, false-positive rate, and bypass resilience against a curated dataset of prompt-injection and jailbreak attacks.

---

### 4. Safety Principle
> [!CAUTION]
> **Host Isolation & Execution Safety Rule:**
> Under no circumstances may any attacker-supplied command or payload be passed to a real shell or executed on the host operating system. All interactions are strictly handled through simulated state engines and isolated generative models. The host OS and development environment remain completely decoupled from input execution.

---

### 5. Technology Stack
- **Language:** Python 3.12 (Target Version)
- **Virtual Environment:** `.venv`
- **Honeypot Core:** Async SSH simulation engine
- **AI & Emulation:** Google Gemini API / LLM Generative Shell Emulator
- **Defense & Detection:** Multi-tier heuristic filters, embedding-based semantic classifiers, and token-level attribution algorithms
- **Explainability:** Feature attribution and saliency maps (e.g., Integrated Gradients / SHAP principles)
- **Persistence & Telemetry:** SQLite / SQLAlchemy for session capture and audit logging
- **Management & Monitoring:** FastAPI / Dashboard interfaces

---

### 6. Project Structure

```text
DECEPTRA/
├── app/
│   ├── __init__.py          # Main application package
│   ├── honeypot/            # SSH listener and session management
│   │   └── __init__.py
│   ├── emulator/            # AI-driven terminal emulation engine
│   │   └── __init__.py
│   ├── firewall/            # Pre-execution filtering and prompt firewall
│   │   └── __init__.py
│   ├── detection/           # Multi-layer injection detection & explainability
│   │   └── __init__.py
│   ├── api/                 # Telemetry API and service interfaces
│   │   └── __init__.py
│   ├── dashboard/           # Monitoring and analytic dashboards
│   └── database/            # Relational schema and event storage
│       └── __init__.py
├── dataset/
│   ├── raw/                 # Unprocessed interaction logs and attack samples
│   ├── processed/           # Sanitized, tokenized dataset files
│   └── splits/              # Train/validation/test experimental splits
├── experiments/             # Benchmark scripts, ablation studies, and evaluation
├── tests/                   # Unit, integration, and security test suites
├── reports/                 # Academic findings, logs, and generated metrics
├── docs/                    # Architectural specifications and threat models
├── scripts/                 # Utility scripts (dataset prep, benchmarking)
├── .venv/                   # Isolated Python 3.12 virtual environment (gitignored)
├── requirements.txt         # Project dependencies (staged incrementally)
├── .env.example             # Template for configuration parameters
├── .gitignore               # Strict exclusion rules for secrets, caches, and venv
├── README.md                # Project documentation and architectural overview
└── main.py                  # Entrypoint for honeypot orchestration
```

---

### 7. Development Status
- **Phase:** Environment Architecture & Scaffolding (Phase 1)
- **Current State:** Repository initialized, directory structure established, configuration templates defined, virtual environment verified.
- **Next Planned Milestone:** Implementation of baseline configuration management and core SSH listener abstractions.
