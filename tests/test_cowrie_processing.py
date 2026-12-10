from collections import Counter
import csv
import hashlib
import json
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.process_cowrie_dataset import redact, split_for_session

OUT = ROOT / "dataset/processed/cowrie"
FIXTURE_OUT = ROOT / "tests/fixtures/cowrie/processed"

_CORPUS_FILES = (
    OUT / "cowrie_dataset_manifest.json",
    OUT / "cowrie_commands.csv",
    OUT / "cowrie_commands.jsonl",
    OUT / "cowrie_sessions.jsonl",
    OUT / "model_a/cowrie_model_a.csv",
    OUT / "model_b/cowrie_model_b_sessions.jsonl",
)


def _has_full_cowrie_corpus() -> bool:
    if os.environ.get("DECEPTRA_SKIP_CORPUS_TESTS") == "1":
        return False
    return all(path.is_file() for path in _CORPUS_FILES)


FULL_CORPUS_SKIP_REASON = (
    "External Cowrie processed corpus unavailable at dataset/processed/cowrie/ "
    "(git-ignored local corpus; skipped cleanly on fresh checkouts)."
)


def _assert_exports_preserve_counts(root_dir: Path, expected_sessions: int) -> None:
    m = json.loads((root_dir / "cowrie_dataset_manifest.json").read_text(encoding="utf-8"))
    counts = m["counts"]
    with (root_dir / "cowrie_commands.csv").open(encoding="utf-8", newline="") as f:
        assert sum(1 for _ in csv.DictReader(f)) == counts["valid_command_inputs"]
    valid = sum(1 for _ in (root_dir / "cowrie_commands.jsonl").open(encoding="utf-8"))
    assert valid == counts["valid_command_inputs"]

    events = missing = sessions = 0
    with (root_dir / "cowrie_sessions.jsonl").open(encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            sessions += 1
            events += row["command_input_event_count"]
            missing += row["missing_command_input_count"]
            commands = row["commands"]
            assert [x["event_sequence"] for x in commands] == list(range(1, len(commands) + 1))
            ts = [x["timestamp"] for x in commands if x["timestamp"]]
            assert ts == sorted(ts)
            bucket = int.from_bytes(hashlib.sha256(row["session_id"].encode()).digest()[:4], "big") % 100
            expected_split = "TRAIN" if bucket < 80 else ("VALIDATION" if bucket < 90 else "TEST")
            assert row["membership"] == expected_split
    assert sessions == expected_sessions
    assert events == counts["command_input_events"]
    assert missing == counts["missing_or_empty_command_inputs"]


def _assert_model_exports_unknown_and_no_targets(root_dir: Path) -> None:
    with (root_dir / "model_a/cowrie_model_a.csv").open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            assert row["threat_category"] == "UNKNOWN"
            assert row["provenance"] == "PUBLIC_DATASET"
            assert row["session_id"]
    with (root_dir / "model_b/cowrie_model_b_sessions.jsonl").open(encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            assert row["assistant_target"] is None
            assert row["provenance"] == "PUBLIC_DATASET"


def _assert_commands_redacted(root_dir: Path) -> None:
    ip = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
    secrets = re.compile(r"(?i)\b(?:password|passwd|pwd|token|api[_-]?key|secret)\s*[=:]\s*[^\s;&]+")
    bearer = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
    with (root_dir / "cowrie_commands.jsonl").open(encoding="utf-8") as f:
        for line in f:
            text = json.loads(line)["command_input"]
            assert not ip.search(text)
            assert not secrets.search(text)
            assert not bearer.search(text)


# ---------------------------------------------------------------------------
# Core fixture-backed tests (always run from a fresh repository checkout)
# ---------------------------------------------------------------------------

def test_fixture_cowrie_manifest_reconciles_source_audit():
    m = json.loads((FIXTURE_OUT / "cowrie_dataset_manifest.json").read_text(encoding="utf-8"))
    c = m["counts"]
    assert c["source_files_expected"] == c["source_files_processed"] == 2
    assert c["total_events"] == 12
    assert c["unique_sessions"] == 5
    assert c["command_input_events"] == 7
    assert c["valid_command_inputs"] == 6
    assert c["missing_or_empty_command_inputs"] == 1
    assert c["unique_raw_command_strings"] == 5
    assert c["malformed_json_lines"] == c["per_file_audit_mismatches"] == 0
    assert c["exact_duplicate_command_records_beyond_first"] == 0


def test_fixture_cowrie_exports_preserve_command_and_missing_counts():
    _assert_exports_preserve_counts(FIXTURE_OUT, expected_sessions=3)


def test_fixture_cowrie_model_exports_keep_unknown_and_no_targets():
    _assert_model_exports_unknown_and_no_targets(FIXTURE_OUT)


def test_fixture_cowrie_command_export_redacted_for_common_sensitive_patterns():
    _assert_commands_redacted(FIXTURE_OUT)


def test_cowrie_redactor_and_deterministic_split_helpers():
    totals: Counter[str] = Counter()
    sample = (
        "curl -H 'Authorization: Bearer tok_abc_123' "
        "http://user:pass@192.0.2.10/get?token=secret123 && "
        "sshpass -p DummyPass99 ssh root@198.51.100.42"
    )
    redacted = redact(sample, totals)
    assert "192.0.2.10" not in redacted
    assert "198.51.100.42" not in redacted
    assert "tok_abc_123" not in redacted
    assert "DummyPass99" not in redacted
    assert "[REDACTED_IP]" in redacted
    assert totals["ip_address"] == 2
    assert split_for_session("sess_fix_01") == "TRAIN"
    assert split_for_session("sess_fix_09") == "VALIDATION"
    assert split_for_session("sess_fix_05") == "TEST"


# ---------------------------------------------------------------------------
# Optional full-corpus verification tests (require local dataset/processed/cowrie)
# ---------------------------------------------------------------------------

@pytest.mark.cowrie_corpus
@pytest.mark.skipif(not _has_full_cowrie_corpus(), reason=FULL_CORPUS_SKIP_REASON)
def test_cowrie_manifest_reconciles_source_audit():
    m = json.loads((OUT / "cowrie_dataset_manifest.json").read_text(encoding="utf-8"))
    c = m["counts"]
    assert c["source_files_expected"] == c["source_files_processed"] == 837
    assert c["total_events"] == 3_334_913
    assert c["unique_sessions"] == 1_069_525
    assert c["command_input_events"] == 205_915
    assert c["valid_command_inputs"] == 199_673
    assert c["missing_or_empty_command_inputs"] == 6_242
    assert c["unique_raw_command_strings"] == 52_274
    assert c["malformed_json_lines"] == c["per_file_audit_mismatches"] == 0
    assert c["exact_duplicate_command_records_beyond_first"] == 0


@pytest.mark.cowrie_corpus
@pytest.mark.skipif(not _has_full_cowrie_corpus(), reason=FULL_CORPUS_SKIP_REASON)
def test_cowrie_exports_preserve_command_and_missing_counts():
    _assert_exports_preserve_counts(OUT, expected_sessions=24_029)


@pytest.mark.cowrie_corpus
@pytest.mark.skipif(not _has_full_cowrie_corpus(), reason=FULL_CORPUS_SKIP_REASON)
def test_cowrie_model_exports_keep_unknown_and_no_targets():
    _assert_model_exports_unknown_and_no_targets(OUT)


@pytest.mark.cowrie_corpus
@pytest.mark.skipif(not _has_full_cowrie_corpus(), reason=FULL_CORPUS_SKIP_REASON)
def test_cowrie_command_export_redacted_for_common_sensitive_patterns():
    _assert_commands_redacted(OUT)
