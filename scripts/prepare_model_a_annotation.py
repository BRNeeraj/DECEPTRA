"""Create annotation and experimental split artifacts from redacted Cowrie data.

Existing Cowrie exports and splits are inputs only; this script writes new,
versioned preparation outputs and does not train a model.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = ROOT / "dataset/processed/cowrie/cowrie_commands.jsonl"
SESSIONS = ROOT / "dataset/processed/cowrie/cowrie_sessions.jsonl"
RAW = ROOT / "dataset/raw/cowrie/dolphins_with_lasers/cowrie_logs_extracted"
OUT = ROOT / "dataset/splits/cowrie_model_a_prep_v1"
QUEUE = ROOT / "dataset/classifier/annotation_queue.csv"
SPLIT_REPORT = ROOT / "reports/DECEPTRA_MODEL_A_SPLIT_ANALYSIS.md"
sys.path.insert(0, str(ROOT))
from scripts.process_cowrie_dataset import IPV4, IPV6_CANDIDATE, redact

COMMON_COMMANDS = {
    "sh", "shell", "system", "enable", "exit", "cd", "pwd", "ls", "cat",
    "busybox", "/bin/busybox", "uname", "id", "whoami", "ps", "netstat",
    "ifconfig", "ip", "ping", "kill", "rm", "echo", "dd",
}
TRANSFER_COMMANDS = {"wget", "curl", "tftp", "ftp", "scp", "sftp"}
SHELL_OPS = (";", "&&", "||", "|", ">", "<")
STRATA = (
    "credential_access_signal",
    "transfer_or_staging_signal",
    "execution_or_chained_signal",
    "discovery_signal",
    "common_shell_or_mode_command",
    "uncertain_or_other",
)
SAMPLE_PER_STRATUM = 40
SEED = "deceptra-cowrie-model-a-annotation-v1"

def normalize(text):
    return " ".join(text.casefold().split())

def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def is_simple_common(text):
    tokens = text.split()
    if not tokens or any(op in text for op in SHELL_OPS) or "[redacted_" in text:
        return False
    first = tokens[0].strip(";")
    if first in TRANSFER_COMMANDS:
        return False
    return len(tokens) <= 2 and first in COMMON_COMMANDS

def overlap_bucket(text):
    tokens = text.split()
    first = tokens[0].strip(";") if tokens else ""
    if "[redacted_ip]" in text:
        return "redacted_ip_template"
    if first in TRANSFER_COMMANDS:
        return "transfer_or_download_template"
    if is_simple_common(text):
        return "common_or_simple"
    if any(op in text for op in SHELL_OPS):
        return "chained_or_payload_literal"
    return "other_complex_literal"

def sample_stratum(text):
    s = text.casefold()
    tokens = s.split()
    first = tokens[0].strip(";") if tokens else ""
    if re.search(r"(\.ssh|authorized_keys|id_rsa|id_ed25519|/etc/shadow|/etc/passwd|chpasswd|sshpass|passwd)", s):
        return "credential_access_signal"
    if first in TRANSFER_COMMANDS or re.search(r"\b(?:wget|curl|tftp|ftp|scp|sftp)\b", s) or "[redacted_ip]" in s:
        return "transfer_or_staging_signal"
    if any(x in s for x in (";", "&&", "||", "|", "chmod", "busybox", "./", "/dev/shm", "/tmp/")):
        return "execution_or_chained_signal"
    if re.search(r"\b(?:uname|whoami|id|ps|netstat|ifconfig|hostname|mount|ip)\b|/proc/", s):
        return "discovery_signal"
    if is_simple_common(s):
        return "common_shell_or_mode_command"
    return "uncertain_or_other"

class UnionFind:
    def __init__(self):
        self.parent = {}
        self.size = {}
    def find(self, item):
        if item not in self.parent:
            self.parent[item] = item
            self.size[item] = 1
        root = item
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[item] != item:
            nxt = self.parent[item]
            self.parent[item] = root
            item = nxt
        return root
    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.size[ra] < self.size[rb]:
            ra, rb = rb, ra
        self.parent[rb] = ra
        self.size[ra] += self.size[rb]

def split_bucket(key, salt):
    n = int.from_bytes(hashlib.sha256((salt + ":" + key).encode()).digest()[:4], "big") % 100
    return "TRAIN" if n < 80 else ("VALIDATION" if n < 90 else "TEST")

def valid_ip_skeleton(text):
    def v4(m):
        try:
            ipaddress.IPv4Address(m.group(0))
            return "<IP>"
        except ValueError:
            return m.group(0)
    def v6(m):
        try:
            ipaddress.IPv6Address(m.group(0))
            return "<IP>"
        except ValueError:
            return m.group(0)
    return IPV6_CANDIDATE.sub(v6, IPV4.sub(v4, text))

def load_rows():
    rows = [json.loads(line) for line in COMMANDS.open(encoding="utf-8") if line.strip()]
    for row in rows:
        row["_normalized"] = normalize(row["command_input"])
    return rows

def analyze_raw_ip_templates(rows, shared):
    locations = defaultdict(lambda: defaultdict(set))
    for row in rows:
        key = row["_normalized"]
        if key in shared and "[redacted_ip]" in key:
            locations[key][row["source_file"]].add(row["source_line"])
    raw_forms = defaultdict(set)
    skeletons = defaultdict(set)
    root = RAW
    for rel, nums in {f: ns for groups in locations.values() for f, ns in groups.items()}.items():
        target = set(nums)
        path = root / rel
        with path.open(encoding="utf-8") as stream:
            for line_no, line in enumerate(stream, 1):
                if line_no not in target:
                    continue
                event = json.loads(line)
                value = event.get("input")
                if not isinstance(value, str):
                    continue
                normalized_raw = normalize(value)
                key = normalize(redact(value, Counter()))
                if key not in shared:
                    continue
                raw_forms[key].add(normalized_raw)
                skeletons[key].add(normalize(valid_ip_skeleton(normalized_raw)))
    redacted_keys = set(locations)
    variants = sum(len(raw_forms[k]) > 1 and len(skeletons[k]) == 1 for k in redacted_keys)
    exact_single = sum(len(raw_forms[k]) == 1 for k in redacted_keys)
    unavailable = sum(not raw_forms[k] for k in redacted_keys)
    return {"groups_with_raw_ip_parameter_variants": variants,
            "groups_with_one_recovered_raw_form": exact_single,
            "groups_without_recoverable_string_input": unavailable,
            "groups_examined": len(locations)}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true",
                        help="replace this task's generated annotation/split artifacts explicitly")
    args = parser.parse_args()
    generated = [
        OUT / "session_heldout.csv",
        OUT / "template_heldout.csv",
        OUT / "split_manifest.json",
        QUEUE,
        SPLIT_REPORT,
    ]
    already_present = [p for p in generated if p.exists()]
    if already_present and not args.force:
        raise SystemExit(
            "Refusing to overwrite existing annotation/split artifacts. "
            "Use --force only when regeneration is intended."
        )
    OUT.mkdir(parents=True, exist_ok=True)
    QUEUE.parent.mkdir(parents=True, exist_ok=True)
    rows = load_rows()
    cowrie_manifest = json.loads((ROOT / "dataset/processed/cowrie/cowrie_dataset_manifest.json").read_text(encoding="utf-8"))
    split_sets = defaultdict(set)
    normalized_group_rows = defaultdict(list)
    by_session = defaultdict(list)
    for row in rows:
        key = row["_normalized"]
        split_sets[key].add(row["membership"])
        normalized_group_rows[key].append(row)
        by_session[row["session_id"]].append(row)
    shared = {k: v for k, v in split_sets.items() if len(v) > 1}
    shared_record_count = sum(len(normalized_group_rows[k]) for k in shared)
    overlap_categories = Counter(overlap_bucket(k) for k in shared)
    raw_ip_stats = analyze_raw_ip_templates(rows, shared)

    # New session-held-out split; existing membership is carried unchanged.
    session_split = {sid: split_bucket(sid, SEED + ":session")
                     for sid in by_session}
    session_rows_path = OUT / "session_heldout.csv"
    common_session_fields = ["record_id", "session_id", "timestamp", "event_sequence",
        "event_type", "command_input", "threat_category", "provenance",
        "existing_membership", "experimental_membership", "template_group_id",
        "template_eval_eligible", "template_component_id"]
    for row in rows:
        row["template_group_id"] = sha(row["_normalized"])
        row["template_eval_eligible"] = not is_simple_common(row["_normalized"])
    with session_rows_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=common_session_fields)
        w.writeheader()
        for row in rows:
            w.writerow({
                "record_id": row["event_id"], "session_id": row["session_id"],
                "timestamp": row["timestamp"], "event_sequence": row["event_sequence"],
                "event_type": row["event_type"], "command_input": row["command_input"],
                "threat_category": "UNKNOWN", "provenance": "PUBLIC_DATASET",
                "existing_membership": row["membership"],
                "experimental_membership": session_split[row["session_id"]],
                "template_group_id": row["template_group_id"],
                "template_eval_eligible": row["template_eval_eligible"],
                "template_component_id": "",
            })

    # Template-held-out graph: union each non-generic command template with all
    # sessions containing it. Thus neither eligible templates nor sessions cross.
    uf = UnionFind()
    template_nodes = {}
    for row in rows:
        session_node = "S:" + row["session_id"]
        uf.find(session_node)
        if row["template_eval_eligible"]:
            template_node = "T:" + row["template_group_id"]
            template_nodes[row["template_group_id"]] = template_node
            uf.union(session_node, template_node)
    comp_sessions = defaultdict(set)
    comp_templates = defaultdict(set)
    comp_records = Counter()
    for row in rows:
        sroot = uf.find("S:" + row["session_id"])
        comp_sessions[sroot].add(row["session_id"])
        if row["template_eval_eligible"]:
            comp_templates[sroot].add(row["template_group_id"])
        comp_records[sroot] += 1
    comp_ids = {}
    comp_split = {}
    for root, sids in comp_sessions.items():
        signature = "|".join(sorted(sids)) + "::" + "|".join(sorted(comp_templates[root]))
        cid = sha("template-component-v1:" + signature)
        comp_ids[root] = cid
    largest_root = max(comp_sessions, key=lambda r: (len(comp_sessions[r]), comp_records[r]))
    comp_split[largest_root] = "TEST"
    remaining_roots = sorted((r for r in comp_sessions if r != largest_root),
                             key=lambda r: (-len(comp_sessions[r]), comp_ids[r]))
    remaining_sessions = sum(len(comp_sessions[r]) for r in remaining_roots)
    validation_target = round(remaining_sessions * 0.10)
    validation_sessions = 0
    for root in remaining_roots:
        size = len(comp_sessions[root])
        if abs(validation_sessions + size - validation_target) < abs(validation_sessions - validation_target):
            comp_split[root] = "VALIDATION"
            validation_sessions += size
        else:
            comp_split[root] = "TRAIN"
    template_split = {sid: comp_split[uf.find("S:" + sid)] for sid in by_session}
    template_component = {sid: comp_ids[uf.find("S:" + sid)] for sid in by_session}
    template_rows_path = OUT / "template_heldout.csv"
    with template_rows_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=common_session_fields)
        w.writeheader()
        for row in rows:
            w.writerow({
                "record_id": row["event_id"], "session_id": row["session_id"],
                "timestamp": row["timestamp"], "event_sequence": row["event_sequence"],
                "event_type": row["event_type"], "command_input": row["command_input"],
                "threat_category": "UNKNOWN", "provenance": "PUBLIC_DATASET",
                "existing_membership": row["membership"],
                "experimental_membership": template_split[row["session_id"]],
                "template_group_id": row["template_group_id"],
                "template_eval_eligible": row["template_eval_eligible"],
                "template_component_id": template_component[row["session_id"]],
            })

    # Select a deterministic, one-record-per-session annotation pilot. The
    # stratum is a sampling aid only and is never copied into a label field.
    candidates = defaultdict(list)
    for row in rows:
        row["_stratum"] = sample_stratum(row["_normalized"])
        candidates[row["_stratum"]].append(row)
    chosen, chosen_sessions, selected_counts = [], set(), Counter()
    for stratum in STRATA:
        ordered = sorted(candidates[stratum],
                         key=lambda r: sha(SEED + ":sample:" + r["event_id"]))
        for row in ordered:
            if selected_counts[stratum] >= SAMPLE_PER_STRATUM:
                break
            if row["session_id"] in chosen_sessions:
                continue
            chosen.append(row)
            chosen_sessions.add(row["session_id"])
            selected_counts[stratum] += 1
    selected_ids = {row["session_id"] for row in chosen}
    session_context = {}
    for line in SESSIONS.open(encoding="utf-8"):
        session = json.loads(line)
        if session["session_id"] in selected_ids:
            session_context[session["session_id"]] = session["commands"]
    queue_fields = [
        "annotation_id", "record_id", "session_id", "timestamp", "event_sequence",
        "current_command_redacted", "context_before_json", "context_after_json",
        "source_file", "source_line", "provenance", "existing_split",
        "session_heldout_experimental_split", "template_heldout_experimental_split",
        "sampling_stratum", "sampling_note", "current_threat_verdict",
        "annotator_behavior_tags", "annotator_threat_category",
        "annotator_threat_verdict", "annotation_confidence_0_to_1",
        "evidence_event_ids", "rationale", "annotator_id", "adjudication_status",
        "label_provenance", "taxonomy_version",
    ]
    with QUEUE.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=queue_fields)
        w.writeheader()
        for index, row in enumerate(sorted(chosen, key=lambda r: (r["_stratum"], r["session_id"], r["event_sequence"])), 1):
            seq = session_context.get(row["session_id"], [])
            pos = next((i for i, item in enumerate(seq) if item["event_id"] == row["event_id"]), None)
            before = seq[max(0, pos - 2):pos] if pos is not None else []
            after = seq[pos + 1:pos + 3] if pos is not None else []
            context_fields = lambda items: [
                {"timestamp": x["timestamp"], "event_sequence": x["event_sequence"],
                 "event_type": x["event_type"], "command_input": x["command_input"],
                 "input_missing": x["input_missing"]} for x in items
            ]
            w.writerow({
                "annotation_id": f"COWRIE-A-{index:04d}",
                "record_id": row["event_id"], "session_id": row["session_id"],
                "timestamp": row["timestamp"], "event_sequence": row["event_sequence"],
                "current_command_redacted": row["command_input"],
                "context_before_json": json.dumps(context_fields(before), ensure_ascii=False),
                "context_after_json": json.dumps(context_fields(after), ensure_ascii=False),
                "source_file": row["source_file"], "source_line": row["source_line"],
                "provenance": "PUBLIC_DATASET", "existing_split": row["membership"],
                "session_heldout_experimental_split": session_split[row["session_id"]],
                "template_heldout_experimental_split": template_split[row["session_id"]],
                "sampling_stratum": row["_stratum"],
                "sampling_note": "Heuristic sample bucket only; not a behavior label or ground truth.",
                "current_threat_verdict": "UNKNOWN",
                "annotator_behavior_tags": "", "annotator_threat_category": "",
                "annotator_threat_verdict": "", "annotation_confidence_0_to_1": "",
                "evidence_event_ids": "", "rationale": "", "annotator_id": "",
                "adjudication_status": "PENDING",
                "label_provenance": "NOT_ANNOTATED", "taxonomy_version": "1.0.0",
            })

    session_rows_by_split = Counter(session_split.values())
    session_cmds_by_split = Counter(session_split[r["session_id"]] for r in rows)
    session_template_splits = defaultdict(set)
    session_template_records = Counter()
    for row in rows:
        if row["template_eval_eligible"]:
            tid = row["template_group_id"]
            session_template_splits[tid].add(session_split[row["session_id"]])
            session_template_records[tid] += 1
    session_crossing_templates = {tid for tid, splits in session_template_splits.items() if len(splits) > 1}
    session_template_overlap_records = sum(session_template_records[tid] for tid in session_crossing_templates)
    template_rows_by_split = Counter(template_split[r["session_id"]] for r in rows)
    template_sessions_by_split = Counter(template_split.values())
    eligible_template_splits = defaultdict(set)
    for row in rows:
        if row["template_eval_eligible"]:
            eligible_template_splits[row["template_group_id"]].add(template_split[row["session_id"]])
    template_split_violations = sum(len(splits) > 1 for splits in eligible_template_splits.values())
    session_split_violations = sum(len({session_split[r["session_id"]] for r in by_session[sid]}) > 1 for sid in by_session)
    largest = {
        "sessions": len(comp_sessions[largest_root]),
        "templates": len(comp_templates[largest_root]),
        "command_records": comp_records[largest_root],
    }
    manifest = {
        "version": "1.0.0",
        "source": "dataset/processed/cowrie/cowrie_commands.jsonl",
        "existing_split_source": "membership field preserved verbatim as existing_membership",
        "label_policy": "No labels assigned. All rows have threat_category UNKNOWN.",
        "annotation_queue": {"path": "dataset/classifier/annotation_queue.csv",
                             "records": len(chosen), "sample_per_stratum_target": SAMPLE_PER_STRATUM,
                             "strata_counts": dict(selected_counts), "seed": SEED,
                             "one_sampled_record_per_session": True},
        "record_scope": {
            "valid_command_records_in_splits": len(rows),
            "sessions_with_valid_command_text": len(by_session),
            "source_sessions_with_command_events": cowrie_manifest["counts"]["sessions_with_command_events"],
            "sessions_with_only_missing_command_text": cowrie_manifest["counts"]["sessions_with_command_events"] - len(by_session),
            "missing_input_placeholders_retained_in_original_cowrie_sessions_export": cowrie_manifest["counts"]["missing_or_empty_command_inputs"],
        },
        "session_heldout": {
            "path": "dataset/splits/cowrie_model_a_prep_v1/session_heldout.csv",
            "method": "SHA-256 of session_id with a new versioned salt; 80/10/10 split",
            "session_counts": dict(session_rows_by_split),
            "command_record_counts": dict(session_cmds_by_split),
            "cross_session_violations": session_split_violations,
            "eligible_templates_crossing_splits": len(session_crossing_templates),
            "records_in_crossing_eligible_templates": session_template_overlap_records,
        },
        "template_heldout": {
            "path": "dataset/splits/cowrie_model_a_prep_v1/template_heldout.csv",
            "template_definition": "Casefolded, whitespace-collapsed command text after documented source redactions; exact normalized command family.",
            "generic_command_policy": "Very short common shell/mode commands are retained but marked template_eval_eligible=false and excluded from template-held-out scoring.",
            "component_rule": "Union sessions sharing an eligible exact normalized command template; largest component reserved for TEST, remaining components greedily assigned near 90/10 TRAIN/VALIDATION by session count.",
            "largest_component": largest,
            "component_count": len(comp_sessions),
            "largest_component_split": comp_split[largest_root],
            "session_counts": dict(template_sessions_by_split),
            "command_record_counts": dict(template_rows_by_split),
            "eligible_template_split_violations": template_split_violations,
        },
        "shared_split_command_analysis": {
            "normalized_command_strings_shared_across_existing_splits": len(shared),
            "records_in_shared_strings": shared_record_count,
            "shared_string_buckets": dict(overlap_categories),
            "raw_ip_variant_audit": raw_ip_stats,
            "notes": "Exact raw event duplicates are not implied. Existing grouped splits share repeated command text across sessions.",
        },
        "generated_outputs": [str(QUEUE.relative_to(ROOT)).replace("\\", "/"),
            "dataset/splits/cowrie_model_a_prep_v1/session_heldout.csv",
            "dataset/splits/cowrie_model_a_prep_v1/template_heldout.csv",
            "dataset/splits/cowrie_model_a_prep_v1/split_manifest.json"],
    }
    (OUT / "split_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    report = f"""# DECEPTRA Model A Split Analysis

**Dataset:** Cowrie command export, dataset version 1.0.0  
**Analysis version:** 1.0.0  
**Training:** None.

## Existing split overlap

The current command export contains {len(rows):,} valid command records. Existing session split counts are preserved on input. Casefolding and collapsing whitespace yields {len(shared):,} distinct command strings present in more than one existing split, covering {shared_record_count:,} records. These are repeated command inputs across sessions, not duplicate event records; the earlier processing audit found 0 byte-identical command event records and removed none.

| Shared-string bucket | Distinct normalized strings |
|---|---:|
{chr(10).join(f"| {name} | {count} |" for name, count in sorted(overlap_categories.items()))}

The buckets are descriptive heuristics, not behavior or threat labels. Simple/common means short invocations of common shell/mode commands; it does not mean benign. Chained/payload-literal groups contain long, repeated command strings; they are exact normalized repetitions, not evidence of different parameters. The source-line audit of redacted-IP groups found {raw_ip_stats['groups_examined']} shared strings containing the redaction marker: {raw_ip_stats['groups_with_raw_ip_parameter_variants']} groups had multiple original command strings that collapse to the same IP-parameterized template; {raw_ip_stats['groups_with_one_recovered_raw_form']} groups had one recovered raw form; {raw_ip_stats['groups_without_recoverable_string_input']} groups had no recoverable string input in the targeted rows. These IP-only collisions are template overlap, while other identical long command strings are repeated literals. No raw command content is reproduced in this report.

This targeted analysis does not establish that all non-identical command variants or near-duplicates have been found. More general parameter normalization (paths, numeric arguments, encoded payloads and URLs) can over-collapse unrelated commands and needs reviewed template rules. The other complex-literal bucket is not evidence of parameterized variants unless raw source review confirms variable fields.

## Protocol 1: session-held-out

The new file {session_rows_path.relative_to(ROOT).as_posix()} uses a new deterministic salt and hashes the session ID into 80/10/10 TRAIN/VALIDATION/TEST buckets. All rows from one session remain in a single partition. The existing membership is retained in its own column and is not overwritten.

- Sessions: {dict(session_rows_by_split)}
- Command rows: {dict(session_cmds_by_split)}
- Session crossing violations: {session_split_violations}
- Eligible exact templates shared across partitions: {len(session_crossing_templates)} ({session_template_overlap_records:,} command rows in those templates)

This protocol estimates generalization to unseen sessions. It does not prevent identical command strings or templates from occurring in multiple partitions; the measured overlaps above must be disclosed and template-held-out results reported separately.

## Protocol 2: template-held-out

The new file {template_rows_path.relative_to(ROOT).as_posix()} groups records by the exact casefolded, whitespace-collapsed, redacted command string. It links each eligible template to every session containing it, then assigns the entire connected component to one split. Short common shell/mode commands remain in the file but have template_eval_eligible=false and must not enter template-held-out scoring. The largest connected component is the TEST stress holdout; the remaining components are greedily split near 90/10 TRAIN/VALIDATION by session count.

- Connected components: {len(comp_sessions)}
- Largest linked component: {largest['sessions']:,} sessions, {largest['templates']:,} eligible exact templates, {largest['command_records']:,} command rows; assigned to TEST as the principal template stress holdout.
- Sessions by split: {dict(template_sessions_by_split)}
- Command rows by split: {dict(template_rows_by_split)}
- Eligible template cross-split violations: {template_split_violations}

This creates a deliberately large, linked test component and can produce a non-representative test distribution. Evaluate metrics per component/template as well as overall. The exact-string template definition is conservative and does not cover all near-duplicate or obfuscated parameterized variants; do not claim full template independence until a human-reviewed skeleton analysis is complete.

## Annotation queue sample

The queue contains {len(chosen)} records, with a target of {SAMPLE_PER_STRATUM} per deterministic heuristic stratum and at most one selected record per session:

{chr(10).join(f"- {name}: {count}" for name, count in sorted(selected_counts.items()))}

The sampling strata are selection aids only. Every sampled current threat verdict is UNKNOWN, annotation status is PENDING, and annotator label/confidence/rationale fields are blank. Session context is included as adjacent redacted commands; null-input events remain explicitly marked. Cowrie rows remain separate from synthetic and public prompt-injection datasets.

## Limitations

- UNKNOWN is not a supervised class; the queue is for human review, not training.
- No category prevalence or class-stratified evaluation can be inferred before annotation.
- Session grouping is valid for the generated experimental splits; the existing split has 399 normalized strings crossing partitions.
- Template grouping excludes generic commands from scoring and currently groups exact normalized text only. Near-duplicate template analysis remains necessary.
- The split CSVs contain the 199,673 non-empty command rows from {len(by_session):,} sessions. {cowrie_manifest["counts"]["sessions_with_command_events"] - len(by_session):,} additional command-bearing sessions have only missing/empty inputs; they remain as null placeholders in the unchanged Cowrie session export and are not annotation candidates. Repeated command records are not deduplicated. Queue sampling selects a subset, but the full split CSVs retain every valid command record.
- Source provenance remains PUBLIC_DATASET. Label provenance is NOT_ANNOTATED until reviewers complete the queue.
"""
    SPLIT_REPORT.write_text(report, encoding="utf-8")
    print(json.dumps({
        "shared_normalized_strings": len(shared),
        "shared_records": shared_record_count,
        "shared_buckets": dict(overlap_categories),
        "raw_ip_variant_audit": raw_ip_stats,
        "session_split_sessions": dict(session_rows_by_split),
        "session_split_commands": dict(session_cmds_by_split),
        "template_components": len(comp_sessions),
        "largest_component": largest,
        "template_split_sessions": dict(template_sessions_by_split),
        "template_split_commands": dict(template_rows_by_split),
        "template_split_violations": template_split_violations,
        "annotation_queue_records": len(chosen),
        "annotation_strata": dict(selected_counts),
    }, indent=2))

if __name__ == "__main__":
    main()
