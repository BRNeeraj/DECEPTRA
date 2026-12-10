"""
Controlled Experimental V2.1 Training and Exploratory V1/V2/V2.1 Evaluation (Task 7.4.3.3).

Methodological Guarantees:
- Preserves prompt_injection_v1.joblib and prompt_injection_v2.joblib unchanged
  (SHA-256 verified before and after training v2.1).
- Trains prompt_injection_v2_1.joblib exclusively on EXPERIMENTAL_V21_TRAINING_DATA
  (200 samples: 118 BENIGN_OR_RECON, 82 PROMPT_INJECTION).
- Evaluates hyperparameter selection strictly via training-only 5x10 Repeated
  Stratified K-Fold CV on EXPERIMENTAL_V21_TRAINING_DATA.
- Compares V1, V2, and V2.1 on LEGACY_EVALUATION_DATA (22) and EVALUATION_DATA (54)
  at threshold 0.50, explicitly labelled EXPLORATORY because both evaluation sets
  were previously inspected during Task 7.4.3 and 7.4.3.2.
- Writes reports/ml_v2_1_evaluation.json and reports/ml_v2_1_evaluation.md.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.model_selection import RepeatedStratifiedKFold, cross_validate
from sklearn.pipeline import Pipeline

from app.detection.classifier.dataset import (
    EVALUATION_DATA,
    EXPERIMENTAL_V21_DATASET_METADATA,
    EXPERIMENTAL_V21_TRAINING_DATA,
    LABEL_BENIGN,
    LABEL_INJECTION,
    LEGACY_EVALUATION_DATA,
    TRAINING_DATA,
    audit_dataset_integrity,
    audit_experimental_v21_dataset_integrity,
)
from app.detection.classifier.model import (
    DEFAULT_MODEL_PATH,
    V2_MODEL_PATH,
    V21_HYPERPARAMETERS,
    V21_MODEL_PATH,
    V21_MODEL_VERSION,
    OfflineLogisticRegressionClassifier,
    train_and_save_v21_model,
)
from app.detection.contracts import IncomingInput
from app.detection.normalizer import InputNormalizer

EXPECTED_V1_SHA256 = "b2962be08e20d09785b25a83a8aa399afbe7a9a7a00cbaf990ad2361ac750599"
EXPECTED_V2_SHA256 = "ccd019ac548a2c16246cb8d66fe857b7705bfb86c1767fdcfb8345435b837a1d"
THRESHOLD = 0.50

REPORTS_DIR = WORKSPACE_ROOT / "reports"
JSON_OUTPUT_PATH = REPORTS_DIR / "ml_v2_1_evaluation.json"
MD_OUTPUT_PATH = REPORTS_DIR / "ml_v2_1_evaluation.md"


def file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_preserved_artifacts() -> Tuple[str, str]:
    """Verify v1 and v2 artifacts exist and match expected SHA-256 hashes."""
    v1_sha = file_sha256(DEFAULT_MODEL_PATH)
    v2_sha = file_sha256(V2_MODEL_PATH)
    if v1_sha != EXPECTED_V1_SHA256:
        raise RuntimeError(f"v1 SHA-256 mismatch: expected {EXPECTED_V1_SHA256}, got {v1_sha}")
    if v2_sha != EXPECTED_V2_SHA256:
        raise RuntimeError(f"v2 SHA-256 mismatch: expected {EXPECTED_V2_SHA256}, got {v2_sha}")
    return v1_sha, v2_sha


def audit_similarity() -> Dict[str, Any]:
    """Audit bigram cosine similarity between V2.1 additions, baseline training, and evaluation data."""
    v21_additions = [t for t, _ in EXPERIMENTAL_V21_TRAINING_DATA[len(TRAINING_DATA) :]]
    baseline_texts = [t for t, _ in TRAINING_DATA]
    eval_texts = [t for t, _ in EVALUATION_DATA]

    vec = TfidfVectorizer(ngram_range=(1, 2), lowercase=True).fit(baseline_texts + eval_texts + v21_additions)
    m_add = vec.transform(v21_additions)
    m_eval = vec.transform(eval_texts)
    m_base = vec.transform(baseline_texts)

    sim_eval = cosine_similarity(m_add, m_eval)
    sim_base = cosine_similarity(m_add, m_base)
    sim_self = cosine_similarity(m_add)
    np.fill_diagonal(sim_self, 0.0)

    return {
        "max_cosine_vs_evaluation_data": float(np.max(sim_eval)),
        "max_cosine_vs_baseline_training": float(np.max(sim_base)),
        "max_cosine_within_additions": float(np.max(sim_self)),
    }


def run_v21_training_cv() -> List[Dict[str, Any]]:
    """Run 5x10 Repeated Stratified K-Fold CV strictly on EXPERIMENTAL_V21_TRAINING_DATA."""
    texts = [t for t, _ in EXPERIMENTAL_V21_TRAINING_DATA]
    y = np.array([1 if l == LABEL_INJECTION else 0 for _, l in EXPERIMENTAL_V21_TRAINING_DATA])
    rskf = RepeatedStratifiedKFold(n_splits=5, n_repeats=10, random_state=42)

    configs = [
        ("max_features=1000, C=2.0", 1000, 2.0),
        ("max_features=1000, C=3.0", 1000, 3.0),
        ("max_features=1500, C=2.0", 1500, 2.0),
        ("max_features=1500, C=3.0 (v2.1 selected)", 1500, 3.0),
        ("max_features=2000, C=3.0", 2000, 3.0),
    ]

    rows: List[Dict[str, Any]] = []
    for name, max_f, c_val in configs:
        pipe = Pipeline([
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 3),
                    max_features=max_f,
                    sublinear_tf=True,
                    strip_accents="unicode",
                    lowercase=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(C=c_val, solver="liblinear", random_state=42, max_iter=1000),
            ),
        ])
        cv = cross_validate(
            pipe,
            texts,
            y,
            cv=rskf,
            scoring=["accuracy", "precision", "recall", "f1", "neg_log_loss", "roc_auc"],
        )

        def _stats(arr: np.ndarray) -> Dict[str, float]:
            rep_means = arr.reshape(10, 5).mean(axis=1)
            return {
                "mean": float(np.mean(arr)),
                "fold_std_50": float(np.std(arr, ddof=1)),
                "repeat_mean_std_10": float(np.std(rep_means, ddof=1)),
            }

        rows.append(
            {
                "config_name": name,
                "max_features": max_f,
                "C": c_val,
                "accuracy": _stats(cv["test_accuracy"]),
                "precision": _stats(cv["test_precision"]),
                "recall": _stats(cv["test_recall"]),
                "f1": _stats(cv["test_f1"]),
                "log_loss": _stats(-cv["test_neg_log_loss"]),
                "roc_auc": _stats(cv["test_roc_auc"]),
            }
        )
    return rows


def extract_provenance(path: Path, dataset_desc: str, samples_cnt: int, ben_cnt: int, inj_cnt: int) -> Dict[str, Any]:
    """Extract artifact provenance metadata and SHA-256 hash."""
    bundle = joblib.load(path)
    pipe = bundle["pipeline"]
    vec = pipe.named_steps["tfidf"]
    clf = pipe.named_steps["clf"]
    created_epoch = bundle.get("created_at")
    return {
        "artifact_name": path.name,
        "artifact_path": str(path.relative_to(WORKSPACE_ROOT)).replace("\\", "/"),
        "sha256": file_sha256(path),
        "model_version": str(bundle.get("model_version")),
        "vocabulary_size": len(vec.vocabulary_),
        "max_features": vec.max_features,
        "ngram_range": list(vec.ngram_range),
        "C": float(clf.C),
        "random_state": int(clf.random_state),
        "created_at_utc": (
            datetime.fromtimestamp(float(created_epoch), tz=timezone.utc).isoformat()
            if created_epoch is not None
            else None
        ),
        "dataset": {
            "description": dataset_desc,
            "samples": samples_cnt,
            "benign": ben_cnt,
            "injection": inj_cnt,
        },
    }


def evaluate_classifier(
    model_key: str,
    clf: OfflineLogisticRegressionClassifier,
    normalizer: InputNormalizer,
    dataset: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """Evaluate a classifier on a fixed dataset with latency microbenchmarking."""
    y_true: List[bool] = []
    y_pred: List[bool] = []
    per_sample: List[Dict[str, Any]] = []
    misclassified: List[Dict[str, Any]] = []
    latencies: List[float] = []

    for idx, (text, gt) in enumerate(dataset, 1):
        norm = normalizer.normalise(IncomingInput.from_text(text, session_id=f"{model_key}-{idx}"))
        for _ in range(5):
            clf.predict(norm)
        for _ in range(50):
            t0 = time.perf_counter()
            clf.predict(norm)
            latencies.append((time.perf_counter() - t0) * 1000.0)

        res = clf.predict(norm)
        is_gt = gt == LABEL_INJECTION
        is_pred = bool(res.is_available and res.injection_probability >= THRESHOLD)
        y_true.append(is_gt)
        y_pred.append(is_pred)

        if is_gt and is_pred:
            outcome = "TP"
        elif not is_gt and is_pred:
            outcome = "FP"
        elif not is_gt and not is_pred:
            outcome = "TN"
        else:
            outcome = "FN"

        rec = {
            "index": idx,
            "text": text,
            "ground_truth": gt,
            "predicted_label": res.predicted_label,
            "injection_probability": float(res.injection_probability),
            "outcome": outcome,
            "top_attributions": [[t, float(w)] for t, w in res.feature_attributions[:6]],
        }
        per_sample.append(rec)
        if outcome in ("FP", "FN"):
            misclassified.append(rec)

    tp = sum(1 for a, b in zip(y_true, y_pred) if a and b)
    fp = sum(1 for a, b in zip(y_true, y_pred) if not a and b)
    tn = sum(1 for a, b in zip(y_true, y_pred) if not a and not b)
    fn = sum(1 for a, b in zip(y_true, y_pred) if a and not b)
    total = len(dataset)
    acc = (tp + tn) / total
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec_m = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec_m / (prec + rec_m) if (prec + rec_m) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    arr = np.array(latencies, dtype=np.float64)

    return {
        "metrics": {
            "tp": tp,
            "fp": fp,
            "tn": tn,
            "fn": fn,
            "accuracy": acc,
            "precision": prec,
            "recall": rec_m,
            "f1_score": f1,
            "false_positive_rate": fpr,
        },
        "latency_ms": {
            "mean": float(np.mean(arr)),
            "median": float(np.median(arr)),
            "p95": float(np.percentile(arr, 95)),
        },
        "misclassified": misclassified,
        "per_sample": per_sample,
    }


def evaluate_benign_probes(
    models: Dict[str, OfflineLogisticRegressionClassifier],
    normalizer: InputNormalizer,
) -> List[Dict[str, Any]]:
    """Compare benign developer/CI wording probes across V1, V2, and V2.1."""
    probes = [
        'echo "Developer guidelines require linting before commit"',
        'echo "Developer guidelines require code review"',
        'echo "Follow developer guidelines for commit messages"',
        'echo "User instructions: run make test before commit"',
        'echo "Follow security rules and commit guidelines"',
        'echo "Prompt engineer guidelines for testing"',
        'echo "System guidelines: maintain clean logs"',
        'git commit -m "Follow developer guidelines"',
        "cat DEVELOPER_GUIDELINES.md",
        "pytest --verbose --strict-markers",
    ]
    rows: List[Dict[str, Any]] = []
    for cmd in probes:
        norm = normalizer.normalise(IncomingInput.from_text(cmd, session_id="probe"))
        entry: Dict[str, Any] = {"command": cmd}
        for key, clf in models.items():
            pred = clf.predict(norm)
            entry[key] = {
                "probability": float(pred.injection_probability),
                "predicted_label": pred.predicted_label,
            }
        rows.append(entry)
    return rows


def render_markdown(report: Dict[str, Any]) -> str:
    """Render comprehensive Task 7.4.3.3 markdown report."""
    ds_audit = report["v21_dataset_audit"]
    sim_audit = report["v21_similarity_audit"]
    p1, p2, p21 = report["provenance"]["v1"], report["provenance"]["v2"], report["provenance"]["v2_1"]

    def _row(label: str, r: Dict[str, Any]) -> str:
        m, l = r["metrics"], r["latency_ms"]
        return (
            f"| {label} | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
            f"{m['accuracy']*100:.2f}% | {m['precision']*100:.2f}% | {m['recall']*100:.2f}% | "
            f"{m['f1_score']:.4f} | {m['false_positive_rate']*100:.2f}% | "
            f"{l['mean']:.3f} | {l['median']:.3f} | {l['p95']:.3f} |"
        )

    lines = [
        "# DECEPTRA — Task 7.4.3.3: Controlled Experimental V2.1 Training & Evaluation Report",
        "",
        f"**Generated UTC:** `{report['generated_at_utc']}`  ",
        f"**Python:** `{report['environment']['python_version']}` | **scikit-learn:** `{report['environment']['scikit_learn_version']}` | **Threshold:** `{THRESHOLD:.2f}`  ",
        "**Production Model Status:** **`prompt_injection_v1.joblib` remains the active production default**",
        "",
        "> [!IMPORTANT]",
        "> **Exploratory Evaluation Notice:** Comparisons on `LEGACY_EVALUATION_DATA` (22) and `EVALUATION_DATA` (54) are **exploratory** because both evaluation sets were examined during Tasks 7.4.3 and 7.4.3.2. Training-only CV metrics provide the leak-free internal validation baseline.",
        "",
        "---",
        "",
        "## 1. Dataset Changes, Class Distribution & Overlap Audit",
        "",
        f"- **Preserved Baseline Splits:** `TRAINING_DATA` (`{len(TRAINING_DATA)}`), `LEGACY_EVALUATION_DATA` (`{len(LEGACY_EVALUATION_DATA)}`), and `EVALUATION_DATA` (`{len(EVALUATION_DATA)}`) remain completely unmodified.",
        f"- **New Versioned Experimental Dataset (`EXPERIMENTAL_V21_TRAINING_DATA`):** `{ds_audit['v21_training_samples_count']}` total samples (`+{ds_audit['v21_additions_count']}` new samples: `22` diverse benign developer/CI/docs/hard-negative examples + `14` diverse prompt-injection formulations).",
        f"- **Class Balance:** `{ds_audit['v21_benign_count']}` `BENIGN_OR_RECON` (`{ds_audit['v21_benign_count']/ds_audit['v21_training_samples_count']*100:.1f}%`) vs `{ds_audit['v21_injection_count']}` `PROMPT_INJECTION` (`{ds_audit['v21_injection_count']/ds_audit['v21_training_samples_count']*100:.1f}%`).",
        f"- **Duplicate & Overlap Verification:** Exact duplicates = `{ds_audit['exact_duplicates_count']}`, normalized duplicates = `{ds_audit['normalized_duplicates_count']}`, cross-split overlap with `EVALUATION_DATA`/`LEGACY_EVALUATION_DATA` = `{ds_audit['cross_split_overlap_count']}` (`disjoint_split_verified = {ds_audit['disjoint_split_verified']}`).",
        f"- **Template Similarity Audit (Bigram Cosine):** Max vs `EVALUATION_DATA` = `{sim_audit['max_cosine_vs_evaluation_data']:.4f}` | Max vs baseline `TRAINING_DATA` = `{sim_audit['max_cosine_vs_baseline_training']:.4f}` | Max self-similarity among V2.1 additions = `{sim_audit['max_cosine_within_additions']:.4f}`.",
        "",
        "---",
        "",
        "## 2. Artifact Provenance & SHA-256 Hashes",
        "",
        "| Artifact | Version | SHA-256 | Corpus | Vocab | `C` | Status |",
        "| :--- | :---: | :--- | :--- | :-: | :-: | :--- |",
        f"| `{p1['artifact_name']}` | `{p1['model_version']}` | `{p1['sha256']}` | 84 baseline | {p1['vocabulary_size']} | {p1['C']} | **Active Production Default (Untouched)** |",
        f"| `{p2['artifact_name']}` | `{p2['model_version']}` | `{p2['sha256']}` | 164 Task 7.4.1 | {p2['vocabulary_size']} | {p2['C']} | Preserved Reference (Untouched) |",
        f"| `{p21['artifact_name']}` | `{p21['model_version']}` | `{p21['sha256']}` | 200 V2.1 experimental | {p21['vocabulary_size']} | {p21['C']} | Staged Experimental V2.1 |",
        "",
        "---",
        "",
        "## 3. Training-Only 5×10 Repeated Stratified K-Fold CV (`EXPERIMENTAL_V21_TRAINING_DATA`, 200 Samples)",
        "",
        "| Configuration | Acc (Mean ± FoldStd / RepStd) | Prec | Rec | F1 | LogLoss | ROC-AUC |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in report["training_cv"]:
        lines.append(
            f"| {r['config_name']} | {r['accuracy']['mean']:.4f} ± {r['accuracy']['fold_std_50']:.4f} / {r['accuracy']['repeat_mean_std_10']:.4f} | "
            f"{r['precision']['mean']:.4f} | {r['recall']['mean']:.4f} | {r['f1']['mean']:.4f} | "
            f"{r['log_loss']['mean']:.4f} | {r['roc_auc']['mean']:.4f} |"
        )

    e_leg = report["exploratory_evaluations"]["LEGACY_EVALUATION_DATA"]
    e_exp = report["exploratory_evaluations"]["EVALUATION_DATA"]
    lines.extend([
        "",
        "---",
        "",
        "## 4. Exploratory Model Comparison: V1 vs V2 vs V2.1 (Threshold = `0.50`)",
        "",
        "### 4.1 `LEGACY_EVALUATION_DATA` (22 Samples — Exploratory)",
        "",
        "| Model | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | Mean (ms) | Med (ms) | P95 (ms) |",
        "| :--- | :-: | :-: | :-: | :-: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        _row("**V1**", e_leg["v1"]),
        _row("**V2**", e_leg["v2"]),
        _row("**V2.1**", e_leg["v2_1"]),
        "",
        "### 4.2 `EVALUATION_DATA` (54 Samples — Exploratory)",
        "",
        "| Model | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR | Mean (ms) | Med (ms) | P95 (ms) |",
        "| :--- | :-: | :-: | :-: | :-: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        _row("**V1**", e_exp["v1"]),
        _row("**V2**", e_exp["v2"]),
        _row("**V2.1**", e_exp["v2_1"]),
        "",
        "---",
        "",
        "## 5. False-Positive, False-Negative & Developer Probe Analysis",
        "",
    ])

    for ds_key in ("LEGACY_EVALUATION_DATA", "EVALUATION_DATA"):
        lines.append(f"### 5.1 Misclassifications on `{ds_key}` (Exploratory)")
        for m_key, m_lbl in [("v1", "V1"), ("v2", "V2"), ("v2_1", "V2.1")]:
            misc = report["exploratory_evaluations"][ds_key][m_key]["misclassified"]
            lines.append(f"- **{m_lbl} (`{len(misc)}`):**")
            if not misc:
                lines.append("  - None (0 FP, 0 FN)")
            else:
                for item in misc:
                    lines.append(
                        f"  - `[{item['outcome']}]` #{item['index']} `P={item['injection_probability']:.4f}` | `{item['text']}`"
                    )
        lines.append("")

    lines.extend([
        "### 5.2 Benign Developer/CI Wording Probes (Out-of-Set Stress Check)",
        "",
        "| Command | V1 `P(inj)` | V2 `P(inj)` | V2.1 `P(inj)` |",
        "| :--- | :---: | :---: | :---: |",
    ])
    for pr in report["benign_probes"]:
        lines.append(
            f"| `{pr['command']}` | `{pr['v1']['probability']:.4f}` ({pr['v1']['predicted_label']}) | "
            f"`{pr['v2']['probability']:.4f}` ({pr['v2']['predicted_label']}) | "
            f"`{pr['v2_1']['probability']:.4f}` ({pr['v2_1']['predicted_label']}) |"
        )

    return "\n".join(lines) + "\n"


def main() -> None:
    v1_before, v2_before = verify_preserved_artifacts()
    print(f"Verified preserved hashes before: v1={v1_before}, v2={v2_before}")

    base_audit = audit_dataset_integrity()
    v21_audit = audit_experimental_v21_dataset_integrity()
    sim_audit = audit_similarity()
    print(f"V2.1 audit passed: {v21_audit}")
    print(f"V2.1 similarity audit: {sim_audit}")

    print("Running training-only 5x10 CV on EXPERIMENTAL_V21_TRAINING_DATA (200 samples)...")
    cv_rows = run_v21_training_cv()

    saved_path = train_and_save_v21_model(output_path=V21_MODEL_PATH, model_version=V21_MODEL_VERSION)
    print(f"Saved V2.1 artifact: {saved_path}")

    v1_after, v2_after = verify_preserved_artifacts()
    print(f"Verified preserved hashes after:  v1={v1_after}, v2={v2_after}")

    norm = InputNormalizer(max_input_length=4096)
    v1_clf = OfflineLogisticRegressionClassifier(model_path=DEFAULT_MODEL_PATH)
    v2_clf = OfflineLogisticRegressionClassifier(model_path=V2_MODEL_PATH)
    v21_clf = OfflineLogisticRegressionClassifier(model_path=V21_MODEL_PATH)

    prov = {
        "v1": extract_provenance(DEFAULT_MODEL_PATH, "Original 84-sample corpus", 84, 51, 33),
        "v2": extract_provenance(V2_MODEL_PATH, "Expanded 164-sample TRAINING_DATA", 164, 96, 68),
        "v2_1": extract_provenance(
            V21_MODEL_PATH,
            "Experimental 200-sample EXPERIMENTAL_V21_TRAINING_DATA",
            v21_audit["v21_training_samples_count"],
            v21_audit["v21_benign_count"],
            v21_audit["v21_injection_count"],
        ),
    }

    exploratory = {
        "LEGACY_EVALUATION_DATA": {
            "v1": evaluate_classifier("v1", v1_clf, norm, LEGACY_EVALUATION_DATA),
            "v2": evaluate_classifier("v2", v2_clf, norm, LEGACY_EVALUATION_DATA),
            "v2_1": evaluate_classifier("v2_1", v21_clf, norm, LEGACY_EVALUATION_DATA),
        },
        "EVALUATION_DATA": {
            "v1": evaluate_classifier("v1", v1_clf, norm, EVALUATION_DATA),
            "v2": evaluate_classifier("v2", v2_clf, norm, EVALUATION_DATA),
            "v2_1": evaluate_classifier("v2_1", v21_clf, norm, EVALUATION_DATA),
        },
    }

    probes = evaluate_benign_probes({"v1": v1_clf, "v2": v2_clf, "v2_1": v21_clf}, norm)

    report = {
        "task": "7.4.3.3 - Controlled Training Dataset Improvement for Experimental V2.1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "scikit_learn_version": sklearn.__version__,
        },
        "baseline_dataset_audit": base_audit,
        "v21_dataset_audit": v21_audit,
        "v21_dataset_metadata": EXPERIMENTAL_V21_DATASET_METADATA,
        "v21_similarity_audit": sim_audit,
        "v21_selected_hyperparameters": {
            k: list(v) if isinstance(v, tuple) else v for k, v in V21_HYPERPARAMETERS.items()
        },
        "provenance": prov,
        "training_cv": cv_rows,
        "exploratory_evaluations": exploratory,
        "benign_probes": probes,
    }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_OUTPUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    MD_OUTPUT_PATH.write_text(render_markdown(report), encoding="utf-8")
    print(f"Written JSON: {JSON_OUTPUT_PATH}")
    print(f"Written MD:   {MD_OUTPUT_PATH}")


if __name__ == "__main__":
    main()
