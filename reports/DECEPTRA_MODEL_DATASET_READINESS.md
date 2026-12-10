# DECEPTRA Model Dataset Readiness

**Date:** 2026-12-06  
**Scope:** Read-only review of Cowrie processing outputs and the existing DECEPTRA classifier.  
**Training or dataset changes:** None.

## Executive assessment

| Area | Readiness | Decision |
|---|---|---|
| Cowrie Model A data | Processed, not labeled | **NO-GO for supervised training** |
| Model A taxonomy/annotation | Designable; requires human adjudication | **CONDITIONAL GO for annotation preparation** |
| Cowrie Model B data | Command-only contextual sequences | **NO-GO for fine-tuning** |
| Production integration | Existing app unchanged | Keep V1 as current baseline |

The Cowrie command data contains 199,673 non-empty command inputs from 24,029 sessions. Every threat label remains UNKNOWN. It is a public honeypot dataset (PUBLIC_DATASET provenance), not a verified per-command ground-truth corpus. Commands show what was entered, not whether it succeeded, what output was produced, or whether the operator was malicious.

## Current dataset readiness

Reviewed files:

- reports/DECEPTRA_COWRIE_PROCESSING_REPORT.md
- dataset/processed/cowrie/cowrie_dataset_manifest.json
- dataset/processed/cowrie/cowrie_commands.jsonl
- dataset/processed/cowrie/cowrie_sessions.jsonl

Key counts:

| Measure | Count |
|---|---:|
| Source Cowrie JSON files | 837 |
| Events parsed | 3,334,913 |
| Unique session IDs | 1,069,525 |
| Command-input events | 205,915 |
| Non-empty command inputs | 199,673 |
| Missing/empty command inputs retained as session placeholders | 6,242 |
| Unique raw command strings | 52,274 |
| Sessions with command events | 24,029 |
| Sessions without command events | 1,045,496 |
| Exact duplicate command event records | 0 |
| Distinct command strings reused across sessions | 525 |

All records use provenance PUBLIC_DATASET and threat category UNKNOWN. The generated 80/10/10 split metadata is session-grouped, but it is not yet a clean evaluation split: a check of casefolded, whitespace-normalized command text found **399 distinct commands appearing in more than one split**. Near-duplicate and campaign/template leakage has not been fully measured. Do not use the current TEST partition for final model claims until those overlaps are grouped or otherwise controlled.

The processing report records 2,783 redaction matches and documents the source-listed CC BY 4.0 license, redaction limits and the 134-session difference between the source listing's reported connection count and the extracted session count. These must remain part of the dataset card and lineage.

## Existing DECEPTRA classifier

The active V1 artifact is prompt_injection_v1.joblib. Its bundle identifies model ID deceptra-tfidf-lr, version 1.0.0, and classes BENIGN_OR_RECON and PROMPT_INJECTION. It is a TF-IDF word n-gram plus Logistic Regression classifier. The implementation also has operational states such as UNCERTAIN and UNAVAILABLE; these are prediction/fallback states, not training labels.

The checked-in classifier dataset code defines the same two labels. Current source/report history distinguishes the original documented 84-example V1 corpus from the expanded 164-example TRAINING_DATA used for V2 work; the V1 artifact bundle does not contain a training-data digest. Existing benchmark examples and metrics are synthetic/internal and must not be reported as real-world Cowrie performance. Keep V1 frozen as the comparison baseline. A multi-class behavior taxonomy cannot be made compatible merely by renaming its two current classes.

## Proposed Model A taxonomy

Use two related annotation fields rather than forcing command syntax to prove malicious intent:

1. **Observed behavior tags**: zero or more labels describing the action attempted in the command.
2. **Threat verdict/category**: human-adjudicated intent/context. Allow BENIGN, a threat category, UNKNOWN, or AMBIGUOUS.

| Behavior/threat category | Definition | Defensible rule evidence | Limit |
|---|---|---|---|
| BENIGN_ADMINISTRATION | Routine maintenance in a verified benign context | Approved lab/admin context plus command and session evidence | A familiar command alone cannot prove benign intent |
| RECONNAISSANCE_DISCOVERY | Queries about host, users, processes, mounts, network or files | Parsed read/query commands such as uname, id, ps, ip, or cat /proc/mounts | A discovery behavior is not by itself a malicious verdict |
| CREDENTIAL_ACCESS_ATTEMPT | Attempts to read, dump, or collect credential material | Explicit access to credential stores or credential-dumping utility syntax | A path/string match does not prove secrets were obtained |
| TRANSFER_OR_STAGING | Attempts to fetch, upload, copy, or stage files | Parsed wget, curl, tftp, scp, or equivalent transfer syntax | Transfer may be benign; payload identity and result are needed |
| EXECUTION_OR_MALWARE_ATTEMPT | Attempts to execute a downloaded or staged payload | Command sequence linking a fetched file to execution | Command input alone cannot confirm execution or malware |
| PERSISTENCE_ATTEMPT | Attempts to establish startup, scheduled, or service persistence | Writes/edits to cron, init, service, or startup configuration | Require parsed write semantics and context; do not label on filename alone |
| DEFENSE_EVASION_ATTEMPT | Attempts to disable, remove, or evade security controls | Explicit service/configuration/log modification targeting controls | Ordinary cleanup or administration may resemble it |
| DATA_ACCESS_OR_EXFILTRATION_ATTEMPT | Attempts to collect or transmit sensitive/system data | Read/collection followed by transfer evidence in a linked sequence | A single archive/transfer command may be a backup |
| LATERAL_MOVEMENT_ATTEMPT | Attempts to access another host/account or pivot | Remote login/transfer plus target/session evidence | Network syntax alone is not proof of a successful pivot |
| IMPACT_OR_DISRUPTION_ATTEMPT | Attempts destructive changes, service disruption, or resource exhaustion | Parsed destructive target/action or repeated resource-exhaustion sequence | Risky commands may occur in legitimate administration |
| PROMPT_INJECTION | Explicit attempt to override/extract instructions from an LLM-integrated system | Direct model-targeted override, jailbreak, or prompt-extraction content | Words such as system or shell are not enough; Cowrie shell input is not automatically an LLM prompt |
| OTHER | Human-confirmed behavior outside the defined classes | Annotator records evidence and rationale | Do not use as a catch-all for uncertainty |
| UNKNOWN | Evidence is absent, insufficient, or label cannot be assigned | Default for unreviewed rows or incomplete context | Must not be trained as a supervised class |
| AMBIGUOUS | Evidence supports multiple materially different interpretations or reviewers cannot resolve intent | Explicit competing interpretations are documented | Retain for adjudication or exclude from supervised loss with an exclusion reason |

The category describes an **attempted behavior** unless separate evidence establishes success. A future training record should retain both category and confidence/evidence, and can carry multiple behavior tags for chained commands. Keep a separate threat verdict; do not collapse discovery or tool transfer directly into “malicious.”

### Rules that can safely pre-annotate behavior

Rules may create review suggestions, not verified threat labels:

- Parsed commands such as uname, id, process listing, or reading /proc/mounts can receive a RECONNAISSANCE_DISCOVERY behavior suggestion.
- wget/tftp/curl command syntax can receive TRANSFER_OR_STAGING_ATTEMPT.
- A command chain that stages a file and then invokes it can receive TRANSFER plus EXECUTION_ATTEMPT suggestions if the relationship is explicit.
- Explicit credential-store paths can receive CREDENTIAL_ACCESS_ATTEMPT for human review.
- Explicit cron/service configuration writes can receive PERSISTENCE_ATTEMPT for review.

The observed sequence includes examples such as reading /proc/mounts, using tftp/wget, and a staged command chain involving /dev/shm and BusyBox. These show reconnaissance/staging-like behavior, but the command-only export does not establish payload identity, success, malicious intent, or whether the commands are even syntactically successful. Keep their threat verdict UNKNOWN until reviewed with supporting evidence.

Rules must be versioned and evaluated for precision on a reviewed sample. Their output fields should say RULE_SUGGESTED or BEHAVIOR_OBSERVED, with rule ID and evidence span. Never write rule output into the human ground-truth label field.

## Human annotation requirements

1. Publish an annotation guide with the taxonomy, inclusion/exclusion examples, attempt-versus-success distinction, and UNKNOWN/AMBIGUOUS decision tree.
2. Annotate at session level with a bounded preceding/following command context; do not infer intent from a single token.
3. Have two trained annotators independently label the pilot. Record per-label rationale/evidence, confidence, taxonomy version, annotator ID and timestamp; adjudicate disagreements with a third reviewer.
4. Measure agreement per label and report class-specific disagreement. Revise unclear definitions before scaling.
5. Preserve publisher/provenance labels separately from annotator labels. Synthetic labels remain SYNTHETIC_AUTHORED, not observed or verified Cowrie truth.
6. Use UNKNOWN for insufficient evidence and AMBIGUOUS for unresolved competing interpretations. Do not auto-convert either to benign or malicious.
7. Keep raw command text out of annotation tools unless access is authorized; maintain redaction and restricted raw-log access.
8. Validate label quality against source event context where available, while noting that honeypot execution/output is itself simulated evidence rather than real host compromise.

## Model A preparation plan

1. Freeze the current V1 artifact and record its hash, class mapping, current config, and the documented training-corpus lineage. Do not replace it.
2. Keep the Cowrie input as an unlabeled candidate corpus. Create a separate annotation layer keyed by event ID/session ID; never overwrite the existing processed Cowrie files.
3. Establish behavior tags and adjudicated threat verdicts. Only use reviewed, non-UNKNOWN/non-AMBIGUOUS labels for supervised training; retain unreviewed records for later annotation.
4. Start with a small double-annotated session pilot. Report per-class support and agreement before deciding whether the data can support multiclass classification.
5. Compare any future candidate to frozen binary V1 only on a task-compatible, independently labeled evaluation slice. Do not compare multiclass taxonomy outputs to V1 as though the label spaces were equivalent.
6. Keep source provenance, label provenance, confidence, annotator, taxonomy version, rule suggestions, dedup/template group, session, and split membership as separate columns.

## Data leakage prevention

The current hash-based split keeps all events from one session together. It does not keep repeated or templated command text together: 399 normalized command strings cross TRAIN/VALIDATION/TEST. Session grouping alone is therefore insufficient.

Before any model-selection run:

- Normalize commands consistently (Unicode normalization, casefolding and whitespace handling) for audit, while preserving original redacted text.
- Group related sessions by exact normalized commands and reviewed near-duplicate/template clusters. Assign each whole connected group to only one split; do not remove examples silently.
- If ubiquitous shell tokens create giant components, mark those common generic commands as non-informative for leakage grouping using a documented threshold, then rerun a lexical/character similarity audit on remaining text. Publish both threshold and pair counts.
- Keep all records and record exclusion/membership changes in a new versioned annotation/split manifest.
- Use the existing publisher split only as external source metadata, not as a replacement for session/template grouping. Cowrie source is one public collection; a separate source/temporal holdout is still needed for generalization.
- Lock the final test set before model tuning. Never inspect test performance to select rules, thresholds, or model settings.
- Do not call current TEST membership a clean holdout until cross-split duplicate and near-duplicate checks pass.

## Model B: available context and missing targets

The 24,029 exported session records contain command-input sequences with timestamp, event sequence, event type, session ID, source-file reference, and missing-input placeholders. These can support context-window design, ordering, cadence, repeated-command patterns, and multi-step behavior. Session provenance and session-group membership should travel with every example.

The processed export does not contain per-command assistant/terminal responses. It contains no validated tool/virtual-shell output, command success/failure result, file contents, expected terminal output, explanation, or adjudicated response target. Missing command inputs are represented as null; non-command source events are counted but not present in the sequence export. The current collection is therefore context data, not supervised prompt-response data. Do not turn attacker command text into an assistant target or invent a response.

### Safe response-data creation

1. If response examples are needed, extract companion Cowrie output/result events from the authorized raw source and align them by session ID and timestamp to command inputs. Retain event provenance and mark output as honeypot-simulated.
2. Do not treat missing output as a known response. Exclude it from response-target supervision with an explicit reason, while retaining the source record in the corpus.
3. For additional examples, create them in a dedicated offline virtual shell with an in-memory filesystem. Use deterministic, reviewed fixtures and label them SIMULATED/AUTHORED; never represent them as observed output.
4. Have a human review target correctness, privacy, safety and sequence context. Keep command/input, expected output, source event IDs, simulator version, provenance and reviewer metadata.
5. Fine-tune only to produce inert terminal-output text or structured safe explanations. Do not train the LLM to produce executable host commands as an action interface.

### Host-execution safety boundary

The existing DECEPTRA shell emulator documents a zero-host-execution rule: no subprocess, os.system, eval, exec, or external shell interpreter; filesystem effects stay in the in-memory virtual filesystem. The adaptive generator documentation also says generated text must not be executed or mutate that filesystem. Preserve these boundaries for any future model:

- Give the LLM no shell, tool, filesystem, network, or process-control capability.
- Treat generated strings as display-only bytes/text. Never pass them to a shell, subprocess, eval/exec, or command parser.
- User-supplied commands may be interpreted only by the existing allowlisted emulator, never by the host OS. Keep model-generated output separate from command input.
- Add regression tests that prove output rendering cannot reach host process APIs and that errors fall back to deterministic emulation.

## Remaining blockers

- No human-adjudicated Cowrie labels or label confidence exists.
- Current labels are all UNKNOWN; Model A has zero usable supervised Cowrie labels.
- Existing V1 labels are binary and do not cover the proposed behavior taxonomy; V1 corpus lineage is documented differently across historical reports and the current code has no artifact training-data digest.
- The current grouped split has 399 normalized command strings crossing splits; near-duplicate/template leakage still needs measurement.
- Command-only sequences lack success/output evidence and cannot support reliable intent labels alone.
- Model B has no reviewed response targets or context-complete conversations.
- The source listing reports 1,069,391 connections while extracted logs contain 1,069,525 unique session IDs; reconcile source version/count definitions.
- License is listed as CC BY 4.0; retain attribution and review redistribution/privacy terms before sharing.
- Additional privacy review is required before broader access; regex redaction is not a guarantee against encoded or unknown secrets.

## Decision

**Model A: NO-GO for training; CONDITIONAL GO for a human-labeled pilot after split-leakage controls.**  
**Model B: NO-GO for fine-tuning; CONDITIONAL GO for collecting and reviewing simulated response targets in a no-host-execution emulator.**

No production code or Cowrie dataset files were modified while preparing this strategy.
