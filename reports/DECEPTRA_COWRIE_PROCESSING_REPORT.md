# Cowrie Dataset Processing Report

## Processing summary

- Source JSON files processed: 837 of 837.
- Source events parsed: 3,334,913.
- Unique source sessions: 1,069,525.
- cowrie.command.input events: 205,915.
- Valid non-empty command inputs exported: 199,673.
- Missing/empty command input events: 6,242; excluded from command-text JSONL/CSV and retained as placeholders in session records.
- Unique raw command strings: 52,274.
- Malformed JSON lines: 0.
- Per-file command-count mismatches against the supplied audit: 0.
- Exact duplicate command event records beyond first: 0; duplicate records are flagged, not removed.
- Distinct command strings reused across sessions: 525; repeated commands remain in the data.
- Redaction matches applied: 2,783 ({'private_key': 0, 'url_credentials': 0, 'bearer_token': 0, 'credential_assignment': 0, 'credential_option': 0, 'sshpass_password': 0, 'email': 1, 'ip_address': 2782}).
- Sessions with commands exported: 24,029; sessions with no command.input event: 1,045,496 and summarized in manifest.
- Command-session split assignment: sessions {'TRAIN': 19156, 'VALIDATION': 2423, 'TEST': 2450}; valid command rows {'TRAIN': 158595, 'VALIDATION': 20342, 'TEST': 20736}.

## Provenance and labels

Every emitted record uses provenance PUBLIC_DATASET and threat category UNKNOWN. No ground-truth labels were inferred from command content. Model A membership UNKNOWN is not a supervised category and must be excluded from training until independent annotation.

Source licensing is listed as CC BY 4.0 on the University of Canberra dataset record. Retain attribution to the source and review license/redistribution and privacy obligations before sharing derived data: https://researchdata.canberra.edu.au/datasets/5tvf5fjxxw/1

The public listing reports 1,069,391 connections, while the extracted source has 1,069,525 unique session IDs (a difference of +134). File-level event and command counts reconcile to the supplied local audit, but this source-listing/session-count difference remains unresolved and may reflect a release or counting-definition difference.

## Chronology, splits and duplicates

Command events within each session are sorted by parsed timestamp, then source path and source line for ties or unparseable timestamps. Event sequence numbers cover all command.input events, including missing-input placeholders; command-only exports can therefore contain sequence gaps. Each session receives a deterministic 80/10/10 TRAIN/VALIDATION/TEST bucket from its SHA-256 session ID; every event from a session stays in one bucket. No model was trained, and TEST remains reserved.

Exact raw-line SHA-256 duplicates are marked in output and counted; no event record is removed. Repeated command strings, especially across different sessions, are not deduplicated. IP/credential redaction can make distinct commands look the same after processing; source event hash and session metadata preserve identity without exporting raw IP.

## Privacy and quality limitations

Command input text is passed through regex and IP-address redaction for credential assignments/options, bearer tokens, URL credentials, private-key blocks, email addresses and IPv4/IPv6 addresses. Redaction is pattern based and cannot guarantee removal of all secrets, personal data, or encoded credentials. Inspect a controlled sample before broader sharing. Raw logs and both archives were not modified.

Non-command events are counted but not copied into command/session outputs. Sessions with no command.input event are represented by source and total-session counts in the manifest, rather than empty session records; command session output is therefore a command-context subset. All 6,242 missing-input command events remain represented as null-input entries in session sequences.

Model A export is a command-level CSV with UNKNOWN labels; UNKNOWN is explicitly not a supervised class, so it is not training-ready. Model B export is session context only with assistant_target null; no response targets were invented. The public source listing identifies CC BY 4.0; retain attribution and review the source terms before redistribution.

## Outputs

- dataset/processed/cowrie/cowrie_commands.jsonl
- dataset/processed/cowrie/cowrie_commands.csv
- dataset/processed/cowrie/cowrie_sessions.jsonl
- dataset/processed/cowrie/model_a/cowrie_model_a.csv
- dataset/processed/cowrie/model_b/cowrie_model_b_sessions.jsonl
- dataset/processed/cowrie/cowrie_dataset_manifest.json
