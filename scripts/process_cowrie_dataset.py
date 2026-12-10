"""Process Cowrie command-input events without changing source archives or logs."""
import argparse
import csv
import hashlib
import ipaddress
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "dataset/raw/cowrie/dolphins_with_lasers/cowrie_logs_extracted"
AUDIT = ROOT / "reports/dataset/cowrie_per_file_command_counts.csv"
OUT = ROOT / "dataset/processed/cowrie"

REDACTORS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S), "[REDACTED_PRIVATE_KEY]"),
    ("url_credentials", re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1[REDACTED]@"),
    ("bearer_token", re.compile(r"(?i)(\b(?:authorization:\s*)?bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    ("credential_assignment", re.compile(r"(?i)(\b(?:password|passwd|pwd|token|api[_-]?key|secret|access[_-]?key|client[_-]?secret)\s*[=:]\s*)(['\"]?)[^\s;&'\"]+\2"), r"\1[REDACTED]"),
    ("credential_option", re.compile(r"(?i)(--?(?:password|passwd|token|api[-_]?key|secret)(?:=|\s+))(['\"]?)[^\s;&'\"]+\2"), r"\1[REDACTED]"),
    ("sshpass_password", re.compile(r"(?i)(sshpass\s+-p\s+)(['\"]?)[^\s;&'\"]+\2"), r"\1[REDACTED]"),
    ("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I), "[REDACTED_EMAIL]"),
]
IPV4 = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])")
IPV6_CANDIDATE = re.compile(r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Fa-f0-9:])")

def redact(text, totals):
    for name, pattern, replacement in REDACTORS:
        text, n = pattern.subn(replacement, text)
        totals[name] += n
    def ipv4_sub(match):
        try:
            ipaddress.IPv4Address(match.group(0))
            totals["ip_address"] += 1
            return "[REDACTED_IP]"
        except ValueError:
            return match.group(0)
    text = IPV4.sub(ipv4_sub, text)
    def ipv6_sub(match):
        try:
            ipaddress.IPv6Address(match.group(0))
            totals["ip_address"] += 1
            return "[REDACTED_IP]"
        except ValueError:
            return match.group(0)
    text = IPV6_CANDIDATE.sub(ipv6_sub, text)
    return text[:16384]

def split_for_session(session_id):
    digest = hashlib.sha256(session_id.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big") % 100
    return "TRAIN" if bucket < 80 else ("VALIDATION" if bucket < 90 else "TEST")

def sortable_timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=__import__("datetime").timezone.utc)
        return parsed.timestamp()
    except Exception:
        return float("inf")

def write_jsonl(path, records):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for row in records:
            stream.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=SOURCE)
    parser.add_argument("--audit", type=Path, default=AUDIT)
    parser.add_argument("--output", type=Path, default=OUT)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    model_a_dir = args.output / "model_a"
    model_b_dir = args.output / "model_b"
    model_a_dir.mkdir(exist_ok=True)
    model_b_dir.mkdir(exist_ok=True)

    source_files = sorted(args.source.rglob("cowrie.json*"))
    if len(source_files) != 837:
        raise SystemExit(f"Expected 837 Cowrie JSON files; found {len(source_files)}")
    with args.audit.open(encoding="utf-8-sig", newline="") as stream:
        audit_rows = list(csv.DictReader(stream))
    expected = {r["File"]: int(r["Commands"]) for r in audit_rows}
    if len(expected) != 837 or set(expected) != {p.name for p in source_files}:
        raise SystemExit("Source files do not reconcile to the 837-row per-file audit.")

    total_events = command_events = missing_inputs = malformed = 0
    sessions_seen = set()
    session_event_counts = Counter()
    commands = []
    file_manifest = []
    file_mismatches = []
    exact_record_counts = Counter()
    raw_command_strings = set()
    event_type_counts = Counter()
    redaction_counts = Counter()
    missing_session_events = 0
    for path in source_files:
        relative = path.relative_to(args.source).as_posix()
        digest = hashlib.sha256()
        byte_count = file_commands = file_events = 0
        with path.open("rb") as stream:
            for line_number, raw in enumerate(stream, 1):
                digest.update(raw)
                byte_count += len(raw)
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    event = json.loads(stripped)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    malformed += 1
                    continue
                total_events += 1
                file_events += 1
                event_type = str(event.get("eventid") or "")
                event_type_counts[event_type] += 1
                raw_session = event.get("session")
                session_id = str(raw_session) if raw_session not in (None, "") else None
                if session_id is not None:
                    sessions_seen.add(session_id)
                    session_event_counts[session_id] += 1
                else:
                    missing_session_events += 1
                if event_type != "cowrie.command.input":
                    continue
                command_events += 1
                file_commands += 1
                raw_text = event.get("input")
                text = raw_text if isinstance(raw_text, str) else ("" if raw_text is None else str(raw_text))
                if not text.strip():
                    missing_inputs += 1
                exact_hash = hashlib.sha256(stripped).hexdigest()
                exact_record_counts[exact_hash] += 1
                if text.strip():
                    raw_command_strings.add(text)
                commands.append({
                    "timestamp": event.get("timestamp"),
                    "session_id": session_id,
                    "event_type": event_type,
                    "raw_command": text if text.strip() else None,
                    "source_file": relative,
                    "source_line": line_number,
                    "exact_record_hash": exact_hash,
                })
        if file_commands != expected[path.name]:
            file_mismatches.append({"file": relative, "expected": expected[path.name], "actual": file_commands})
        file_manifest.append({"path": relative, "bytes": byte_count, "sha256": digest.hexdigest(),
                              "events": file_events, "command_input_events": file_commands})

    if total_events != 3334913 or len(sessions_seen) != 1069525 or command_events != 205915 or missing_inputs != 6242 or malformed != 0:
        raise SystemExit(f"Input reconciliation failed: events={total_events}, sessions={len(sessions_seen)}, commands={command_events}, missing={missing_inputs}, malformed={malformed}")
    if file_mismatches:
        raise SystemExit(f"{len(file_mismatches)} per-file command counts do not match the supplied audit.")

    for item in commands:
        item["sort_timestamp"] = sortable_timestamp(str(item["timestamp"] or ""))
    commands.sort(key=lambda x: (x["session_id"] or "", x["sort_timestamp"], x["source_file"], x["source_line"]))
    exact_duplicate_extra = sum(n - 1 for n in exact_record_counts.values() if n > 1)
    duplicate_hashes = {key for key, n in exact_record_counts.items() if n > 1}
    sessions = {}
    redacted_total = 0
    for item in commands:
        sid = item["session_id"]
        key = sid if sid is not None else f"MISSING_SESSION:{item['source_file']}:{item['source_line']}"
        command_text = item["raw_command"]
        if command_text is not None:
            before = sum(redaction_counts.values())
            item["command_input"] = redact(command_text, redaction_counts)
            redacted_total += sum(redaction_counts.values()) - before
        else:
            item["command_input"] = None
        item["event_sequence"] = 1
        item["membership"] = split_for_session(sid) if sid is not None else "UNASSIGNED"
        item["provenance"] = "PUBLIC_DATASET"
        item["threat_category"] = "UNKNOWN"
        item["label_confidence"] = None
        item["annotation_status"] = "UNLABELED"
        item["exact_duplicate_record"] = item["exact_record_hash"] in duplicate_hashes
        item["event_id"] = f"{Path(item['source_file']).name}:{item['source_line']}"
        sessions.setdefault(key, []).append(item)
    # Reassign sequence after chronological order is established.
    for key, events in sessions.items():
        for index, item in enumerate(events, 1):
            item["event_sequence"] = index

    command_records = [x for x in commands if x["command_input"] is not None]
    fields = ["event_id", "timestamp", "session_id", "event_sequence", "event_type",
              "command_input", "threat_category", "label_confidence", "provenance",
              "annotation_status", "membership", "source_file", "source_line",
              "exact_duplicate_record", "exact_record_hash"]
    command_jsonl = args.output / "cowrie_commands.jsonl"
    command_csv = args.output / "cowrie_commands.csv"
    with command_jsonl.open("w", encoding="utf-8", newline="\n") as stream:
        for item in command_records:
            stream.write(json.dumps({k:item[k] for k in fields}, ensure_ascii=False, sort_keys=True)+"\n")
    with command_csv.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows({k:item[k] for k in fields} for item in command_records)

    def session_row(key, events):
        ordered = sorted(events, key=lambda x: (x["sort_timestamp"], x["source_file"], x["source_line"]))
        sid = ordered[0]["session_id"]
        command_events_out = []
        for item in ordered:
            command_events_out.append({
                "event_id": item["event_id"], "timestamp": item["timestamp"],
                "event_sequence": item["event_sequence"], "event_type": item["event_type"],
                "command_input": item["command_input"],
                "input_missing": item["command_input"] is None,
                "source_file": item["source_file"], "source_line": item["source_line"],
                "exact_duplicate_record": item["exact_duplicate_record"],
                "exact_record_hash": item["exact_record_hash"],
            })
        return {"session_id": sid, "provenance": "PUBLIC_DATASET",
                "threat_category": "UNKNOWN", "annotation_status": "UNLABELED",
                "membership": split_for_session(sid) if sid is not None else "UNASSIGNED",
                "source_event_count": session_event_counts.get(sid, len(ordered)) if sid else len(ordered),
                "command_input_event_count": len(ordered),
                "missing_command_input_count": sum(e["input_missing"] for e in command_events_out),
                "commands": command_events_out}
    session_records = [session_row(key, events) for key, events in sessions.items()]
    session_records.sort(key=lambda x: x["session_id"] or "")
    write_jsonl(args.output / "cowrie_sessions.jsonl", session_records)
    # Model A: command rows, unknown label explicitly retained but never a supervised target.
    model_a_path = model_a_dir / "cowrie_model_a.csv"
    with model_a_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows({k:item[k] for k in fields} for item in command_records)
    # Model B: command-only session contexts, with no assistant targets.
    model_b_records = []
    for record in session_records:
        model_b_records.append({**record, "assistant_target": None,
                                "context_type": "cowrie_command_sequence"})
    model_b_path = model_b_dir / "cowrie_model_b_sessions.jsonl"
    write_jsonl(model_b_path, model_b_records)

    file_audit_path = args.audit
    audit_digest = hashlib.sha256(file_audit_path.read_bytes()).hexdigest()
    split_sessions = Counter(x["membership"] for x in session_records)
    split_commands = Counter(x["membership"] for x in command_records)
    text_sessions = defaultdict(set)
    for item in commands:
        if item["raw_command"] and item["session_id"]:
            text_sessions[item["raw_command"]].add(item["session_id"])
    repeated_across_sessions = sum(1 for group in text_sessions.values() if len(group) > 1)
    manifest = {
        "manifest_version": "1.0.0",
        "dataset_version": "1.0.0",
        "source": {
            "path": "dataset/raw/cowrie/dolphins_with_lasers/cowrie_logs_extracted",
            "dataset_name": "Dolphins with Lasers: Cowrie Honeypot Cyber Threat Dataset",
            "source_url": "https://researchdata.canberra.edu.au/datasets/5tvf5fjxxw/1",
            "provenance": "PUBLIC_DATASET",
            "license_listed": "CC BY 4.0",
            "listing_reported_connections": 1069391,
            "extracted_unique_session_delta_vs_listing": len(sessions_seen) - 1069391,
            "raw_archives_modified": False,
            "per_file_audit": "reports/dataset/cowrie_per_file_command_counts.csv",
            "per_file_audit_sha256": audit_digest,
        },
        "counts": {
            "source_files_expected": 837, "source_files_processed": len(file_manifest),
            "total_events": total_events, "unique_sessions": len(sessions_seen),
            "command_input_events": command_events, "valid_command_inputs": len(command_records),
            "missing_or_empty_command_inputs": missing_inputs,
            "unique_raw_command_strings": len(raw_command_strings),
            "sessions_with_command_events": len(session_records),
            "sessions_without_command_events": len(sessions_seen) - len(session_records),
            "events_missing_session_id": missing_session_events,
            "malformed_json_lines": malformed, "per_file_audit_mismatches": len(file_mismatches),
            "exact_duplicate_command_records_beyond_first": exact_duplicate_extra,
            "exact_duplicate_command_record_groups": sum(1 for n in exact_record_counts.values() if n > 1),
            "unique_command_strings_reused_across_sessions": repeated_across_sessions,
            "redaction_matches": dict(redaction_counts),
            "redaction_matches_total": redacted_total,
            "session_split_counts": dict(split_sessions),
            "command_split_counts": dict(split_commands),
        },
        "label_policy": {"threat_category": "UNKNOWN", "label_confidence": None,
                         "model_a_supervised_use": "Prohibited until independent annotation; UNKNOWN is not a supervised class."},
        "filtering": {"event_type": "cowrie.command.input",
                      "empty_command_inputs": "excluded from cowrie_commands.jsonl/csv; retained as null-input placeholders in session sequence exports",
                      "non_command_events": "counted for reconciliation and per-session source_event_count; not exported as command records"},
        "deduplication": {"records_removed": 0, "rule": "exact raw line SHA-256 over command-input event rows; repeats are flagged, not removed. Repeated command strings across sessions are retained."},
        "splitting": {"method": "SHA-256(session_id) first 32 bits modulo 100; 80 TRAIN / 10 VALIDATION / 10 TEST buckets",
                      "grouping": "all records for a session use the same membership",
                      "test_split": "reserved, not used for training"},
        "redaction": {"policy": "Redact IPs, email addresses, credential assignments/options, bearer tokens, URL user/password credentials, and private key blocks from command_input. Original raw logs remain unchanged.",
                      "categories": dict(redaction_counts)},
        "per_file": file_manifest,
        "audit_mismatches": file_mismatches,
        "outputs": [
            "dataset/processed/cowrie/cowrie_commands.jsonl",
            "dataset/processed/cowrie/cowrie_commands.csv",
            "dataset/processed/cowrie/cowrie_sessions.jsonl",
            "dataset/processed/cowrie/model_a/cowrie_model_a.csv",
            "dataset/processed/cowrie/model_b/cowrie_model_b_sessions.jsonl",
        ],
    }
    (args.output / "cowrie_dataset_manifest.json").write_text(json.dumps(manifest, indent=2)+"\n", encoding="utf-8")
    report = f"""# Cowrie Dataset Processing Report

## Processing summary

- Source JSON files processed: {len(file_manifest)} of 837.
- Source events parsed: {total_events:,}.
- Unique source sessions: {len(sessions_seen):,}.
- cowrie.command.input events: {command_events:,}.
- Valid non-empty command inputs exported: {len(command_records):,}.
- Missing/empty command input events: {missing_inputs:,}; excluded from command-text JSONL/CSV and retained as placeholders in session records.
- Unique raw command strings: {len(raw_command_strings):,}.
- Malformed JSON lines: {malformed}.
- Per-file command-count mismatches against the supplied audit: {len(file_mismatches)}.
- Exact duplicate command event records beyond first: {exact_duplicate_extra:,}; duplicate records are flagged, not removed.
- Distinct command strings reused across sessions: {repeated_across_sessions:,}; repeated commands remain in the data.
- Redaction matches applied: {redacted_total:,} ({dict(redaction_counts)}).
- Sessions with commands exported: {len(session_records):,}; sessions with no command.input event: {len(sessions_seen)-len(session_records):,} and summarized in manifest.
- Command-session split assignment: sessions {dict(split_sessions)}; valid command rows {dict(split_commands)}.

## Provenance and labels

Every emitted record uses provenance PUBLIC_DATASET and threat category UNKNOWN. No ground-truth labels were inferred from command content. Model A membership UNKNOWN is not a supervised category and must be excluded from training until independent annotation.

Source licensing is listed as CC BY 4.0 on the University of Canberra dataset record. Retain attribution to the source and review license/redistribution and privacy obligations before sharing derived data: https://researchdata.canberra.edu.au/datasets/5tvf5fjxxw/1

The public listing reports 1,069,391 connections, while the extracted source has {len(sessions_seen):,} unique session IDs (a difference of {len(sessions_seen)-1069391:+,}). File-level event and command counts reconcile to the supplied local audit, but this source-listing/session-count difference remains unresolved and may reflect a release or counting-definition difference.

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
"""
    (args.output / "cowrie_processing_report.md").write_text(report, encoding="utf-8")
    final_report = ROOT / "reports/DECEPTRA_COWRIE_PROCESSING_REPORT.md"
    final_report.parent.mkdir(parents=True, exist_ok=True)
    final_report.write_text(report, encoding="utf-8")
    print(json.dumps(manifest["counts"], indent=2))

if __name__ == "__main__":
    main()
