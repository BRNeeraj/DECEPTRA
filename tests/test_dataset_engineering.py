import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def test_classifier_export_is_unknown_and_unassigned():
    path = ROOT / "dataset/classifier/deceptra_classifier_dataset.csv"
    rows = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    assert len(rows) == 757
    local = [r for r in rows if r["source"].startswith("deceptra_events")]
    public = [r for r in rows if r["source"].startswith("hf:")]
    assert len(local) == 95 and {r["threat_category"] for r in local} == {"UNKNOWN"}
    assert {r["provenance"] for r in local} == {"UNKNOWN"}
    assert {r["membership"] for r in local} == {"UNASSIGNED"}
    assert len(public) == 662
    assert sum(r["membership"] == "TRAIN" for r in public) == 546
    assert sum(r["membership"] == "TEST" for r in public) == 116

def test_llm_export_keeps_synthetic_separate():
    path = ROOT / "dataset/llm/deceptra_llm_dataset.jsonl"
    rows = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 917
    observed = [r for r in rows if r["source"].startswith("deceptra_events")]
    synthetic = [r for r in rows if r["provenance"] == "SYNTHETIC_AUTHORED"]
    assert len(observed) == 95
    public = [r for r in rows if r["provenance"] == "PUBLIC_CORPUS"]
    assert len(public) == 662
    assert sum(r["membership"] == "TEST" for r in public) == 116
    assert len(synthetic) == 160
    assert all(r["threat_category"] == "UNKNOWN" and r["target_response"] is None for r in observed)
    assert all(r["membership"] == "EXCLUDED" and r["target_response"] for r in synthetic)

def test_collected_public_source_manifest_hashes_and_counts():
    manifest = json.loads((ROOT / "dataset/raw/deepset_prompt_injections/source_manifest.json").read_text(encoding="utf-8"))
    assert manifest["files"][0]["records"] == 546
    assert manifest["files"][1]["records"] == 116
    assert manifest["revision"] == "4f61ecb038e9c3fb77e21034b22511b523772cdd"

def test_dataset_schema_supports_unknown_and_ambiguous():
    schema = json.loads((ROOT / "dataset/schema.json").read_text(encoding="utf-8"))
    categories = schema["fields"]["threat_category"]
    assert "UNKNOWN" in categories and "AMBIGUOUS" in categories
