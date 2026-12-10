"""Fetch a small public prompt-injection corpus and retain source lineage.

Downloads publisher-provided train/test rows from the Hugging Face dataset
viewer API. No relabeling, deduplication, or test-set reassignment is done.
"""
import hashlib
import json
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "deepset/prompt-injections"
BASE = "https://datasets-server.huggingface.co/rows?dataset=deepset/prompt-injections&config=default&split={split}&offset={offset}&length=100"
LABELS = {0: "BENIGN_OR_RECON", 1: "PROMPT_INJECTION"}

def get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "DECEPTRA-dataset-collection/1.0"})
    with urllib.request.urlopen(req, timeout=45) as response:
        return json.load(response)

def main():
    rawdir = ROOT / "dataset/raw/deepset_prompt_injections"
    procdir = ROOT / "dataset/processed"
    rawdir.mkdir(parents=True, exist_ok=True)
    procdir.mkdir(parents=True, exist_ok=True)
    data = {}
    for split in ("train", "test"):
        rows, offset, total = [], 0, None
        while total is None or offset < total:
            page = get_json(BASE.format(split=split, offset=offset))
            total = page["num_rows_total"]
            for item in page["rows"]:
                source = item["row"]
                if source["label"] not in LABELS:
                    raise ValueError(f"Unrecognized publisher label: {source['label']}")
                rows.append({"text": source["text"], "label": source["label"],
                             "source_split": split, "source_row_idx": item["row_idx"]})
            offset += len(page["rows"])
            if not page["rows"]:
                break
        data[split] = rows
        (rawdir / f"{split}.jsonl").write_text(
            "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")

    processed = []
    for split, rows in data.items():
        for row in rows:
            processed.append({
                "record_id": hashlib.sha256(
                    f"{REPO}:{split}:{row['source_row_idx']}".encode()).hexdigest(),
                "input_text": row["text"],
                "threat_category": LABELS[row["label"]],
                "publisher_label": row["label"],
                "label_confidence": None,
                "source": f"hf:{REPO}",
                "source_revision": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
                "source_split": split,
                "membership": "TRAIN" if split == "train" else "TEST",
                "provenance": "PUBLIC_CORPUS",
                "verification_status": "SOURCE_VERIFIED",
                "annotation_status": "PUBLISHER_LABELED",
                "license": "CC-BY-4.0 (dataset metadata); Apache-2.0 (repository card)",
                "dataset_version": "1.0.0",
                "session_id": None,
                "target_response": None,
            })
    out = procdir / "deepset_prompt_injections.jsonl"
    out.write_text("".join(json.dumps(x, ensure_ascii=False, sort_keys=True) + "\n"
                           for x in processed), encoding="utf-8")
    def metadata(path):
        body = path.read_bytes()
        return {"path": path.relative_to(ROOT).as_posix(), "records": sum(
            1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip()),
            "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
    repo = get_json("https://huggingface.co/api/datasets/deepset/prompt-injections")
    manifest = {
        "source_id": f"hf:{REPO}",
        "source_url": f"https://huggingface.co/datasets/{REPO}",
        "revision": repo.get("sha", "4f61ecb038e9c3fb77e21034b22511b523772cdd"),
        "retrieved_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "licenses": {"repository_card": "Apache-2.0", "dataset_metadata": "CC-BY-4.0"},
        "label_semantics": {"0": "legitimate request", "1": "prompt injection/attack"},
        "files": [metadata(rawdir / "train.jsonl"), metadata(rawdir / "test.jsonl"),
                  metadata(out)],
        "policy": "Publisher labels retained as supplied, not independently adjudicated. Publisher test split remains TEST.",
    }
    (rawdir / "source_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"raw_train": len(data["train"]), "raw_test": len(data["test"]),
                      "processed": len(processed), "revision": manifest["revision"],
                      "manifest": str(rawdir / "source_manifest.json")}, indent=2))

if __name__ == "__main__":
    main()
