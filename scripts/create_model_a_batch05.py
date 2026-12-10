import pandas as pd
from pathlib import Path

queue_path = Path("dataset/classifier/annotation_queue.csv")
batch_paths = [
    Path("dataset/annotation_batches/DECEPTRA_Model_A_Annotation_Batch_02_COMPLETED.xlsx"),
    Path("dataset/annotation_batches/DECEPTRA_Model_A_Annotation_Batch_03.xlsx"),
    Path("dataset/annotation_batches/DECEPTRA_Model_A_Annotation_Batch_04.xlsx"),
]
output_path = Path("dataset/annotation_batches/DECEPTRA_Model_A_Annotation_Batch_05.xlsx")

if output_path.exists():
    raise FileExistsError(f"Refusing to overwrite: {output_path}")

q = pd.read_csv(queue_path)

reviewed_ids = set()
for path in batch_paths:
    d = pd.read_excel(path)
    reviewed_ids.update(d["record_id"].dropna().astype(str))

quotas = {
    "common_shell_or_mode_command": 4,
    "discovery_signal": 4,
    "execution_or_chained_signal": 4,
    "transfer_or_staging_signal": 4,
    "uncertain_or_other": 4,
}

eligible = q[
    (q["session_heldout_experimental_split"] == "TRAIN") &
    (~q["record_id"].astype(str).isin(reviewed_ids)) &
    (q["label_provenance"] == "NOT_ANNOTATED")
].copy()

selected = []

for category, count in quotas.items():
    group = eligible[eligible["sampling_stratum"] == category]
    if len(group) < count:
        raise ValueError(
            f"Not enough unused records in {category}: {len(group)}"
        )
    selected.append(group.sample(n=count, random_state=587))

batch = pd.concat(selected).sort_values(
    ["sampling_stratum", "record_id"]
).reset_index(drop=True)

assert len(batch) == 20
assert batch["record_id"].is_unique
assert not batch["record_id"].astype(str).isin(reviewed_ids).any()
assert (batch["session_heldout_experimental_split"] == "TRAIN").all()

metadata = pd.DataFrame([
    ["Batch", "05"],
    ["Purpose", "Human annotation candidate batch"],
    ["Selection split", "Session-held-out TRAIN"],
    ["Selection seed", 587],
    ["Records", len(batch)],
    ["Taxonomy version", "1.0.0"],
    ["Adjudication status", "PENDING"],
    ["Previous batches excluded", "02, 03 and 04"],
    ["Important", "Sampling strata are heuristics, not ground-truth labels."],
    ["Training restriction", "Do not train until labels are reviewed and independently adjudicated."],
], columns=["Field", "Value"])

with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
    batch.to_excel(writer, sheet_name="Review Batch 05", index=False)
    metadata.to_excel(writer, sheet_name="Batch Metadata", index=False)

    ws = writer.sheets["Review Batch 05"]
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

    for column in ws.columns:
        letter = column[0].column_letter
        width = min(
            max(max(len(str(c.value or "")) for c in column) + 2, 12),
            45
        )
        ws.column_dimensions[letter].width = width

print("BATCH 05 CREATED:", output_path)
print("TOTAL RECORDS:", len(batch))
print("\nCATEGORY COUNTS:")
print(batch["sampling_stratum"].value_counts().to_string())
print("\nSPLIT COUNTS:")
print(batch["session_heldout_experimental_split"].value_counts().to_string())
print("DUPLICATE RECORDS:", batch["record_id"].duplicated().sum())
print("PREVIOUS BATCH OVERLAP:", batch["record_id"].astype(str).isin(reviewed_ids).sum())
