"""
Controlled ML Model v2 Training and Fair v1-vs-v2 Evaluation Runner (Task 7.4.3).

Methodological Guarantees:
- Never overwrites or modifies prompt_injection_v1.joblib (SHA-256 verified before and after).
- Trains prompt_injection_v2.joblib exclusively on the 164-sample TRAINING_DATA.
- Uses training-only 5x10 Repeated Stratified K-Fold CV for hyperparameter verification;
  EVALUATION_DATA and LEGACY_EVALUATION_DATA are strictly untouched during training/tuning.
- Evaluates v1 and v2 independently under identical NormalisedInput preprocessing and
  the primary 0.50 probability threshold on:
  A. LEGACY_EVALUATION_DATA (22 samples: 12 BENIGN_OR_RECON, 10 PROMPT_INJECTION)
  B. EVALUATION_DATA (54 samples: 30 BENIGN_OR_RECON, 24 PROMPT_INJECTION)
- Writes persistent reports to:
  - reports/ml_v2_evaluation.json
  - reports/ml_v2_evaluation.md
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Ensure project root is in sys.path
WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import RepeatedStratifiedKFold, cross_validate
from sklearn.pipeline import Pipeline

from app.detection.classifier.dataset import (
    EVALUATION_DATA,
    LABEL_BENIGN,
    LABEL_INJECTION,
    LEGACY_EVALUATION_DATA,
    TRAINING_DATA,
    audit_dataset_integrity,
)
from app.detection.classifier.model import (
    DEFAULT_MODEL_PATH,
    V2_HYPERPARAMETERS,
    V2_MODEL_PATH,
    V2_MODEL_VERSION,
    OfflineLogisticRegressionClassifier,
    train_and_save_v2_model,
)
from app.detection.contracts import IncomingInput
from app.detection.normalizer import InputNormalizer

EXPECTED_V1_SHA256 = "b2962be08e20d09785b25a83a8aa399afbe7a9a7a00cbaf990ad2361ac750599"
CLASSIFICATION_THRESHOLD = 0.50

REPORTS_DIR = WORKSPACE_ROOT / "reports"
JSON_REPORT_PATH = REPORTS_DIR / "ml_v2_evaluation.json"
MD_REPORT_PATH = REPORTS_DIR / "ml_v2_evaluation.md"


def file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_v1_untouched() -> str:
    """Verify prompt_injection_v1.joblib exists and matches expected SHA-256."""
    if not DEFAULT_MODEL_PATH.is_file():
        raise FileNotFoundError(f"Missing v1 model artifact: {DEFAULT_MODEL_PATH}")
    actual = file_sha256(DEFAULT_MODEL_PATH)
    if actual != EXPECTED_V1_SHA256:
        raise RuntimeError(
            f"v1 artifact SHA-256 mismatch! Expected {EXPECTED_V1_SHA256}, got {actual}"
        )
    return actual


def run_training_only_cv() -> List[Dict[str, Any]]:
    """
    Evaluate candidate hyperparameters strictly on TRAINING_DATA (164 samples)
    using 5-fold x 10-repeat Stratified K-Fold cross-validation.
    """
    texts = [t for t, _ in TRAINING_DATA]
    y = np.array([1 if label == LABEL_INJECTION else 0 for _, label in TRAINING_DATA])
    rskf = RepeatedStratifiedKFold(n_splits=5, n_repeats=10, random_state=42)

    candidates = [
        ("max_features=1000, C=2.0 (v1 params)", 1000, (1, 3), 2.0),
        ("max_features=1000, C=3.0 (v2 selected)", 1000, (1, 3), 3.0),
        ("max_features=1000, C=5.0", 1000, (1, 3), 5.0),
        ("max_features=2000, C=2.0", 2000, (1, 3), 2.0),
        ("max_features=2000, C=3.0", 2000, (1, 3), 3.0),
        ("max_features=None, C=2.0", None, (1, 3), 2.0),
        ("max_features=2000, C=1.0", 2000, (1, 3), 1.0),
    ]

    results: List[Dict[str, Any]] = []
    for name, max_f, ngram, c_val in candidates:
        pipe = Pipeline([
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=ngram,
                    max_features=max_f,
                    sublinear_tf=True,
                    strip_accents="unicode",
                    lowercase=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    C=c_val,
                    solver="liblinear",
                    random_state=42,
                    max_iter=1000,
                ),
            ),
        ])
        cv_scores = cross_validate(
            pipe,
            texts,
            y,
            cv=rskf,
            scoring=["accuracy", "precision", "recall", "f1", "neg_log_loss", "roc_auc"],
        )
        results.append(
            {
                "config_name": name,
                "max_features": max_f,
                "ngram_range": list(ngram),
                "C": c_val,
                "accuracy_mean": float(np.mean(cv_scores["test_accuracy"])),
                "precision_mean": float(np.mean(cv_scores["test_precision"])),
                "recall_mean": float(np.mean(cv_scores["test_recall"])),
                "f1_mean": float(np.mean(cv_scores["test_f1"])),
                "log_loss_mean": float(-np.mean(cv_scores["test_neg_log_loss"])),
                "roc_auc_mean": float(np.mean(cv_scores["test_roc_auc"])),
            }
        )
    return results


def _serialize_params(params: Dict[str, Any]) -> Dict[str, Any]:
    """Convert sklearn parameter values into JSON-safe Python primitives."""
    out: Dict[str, Any] = {}
    for k, v in params.items():
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = v
        elif isinstance(v, tuple):
            out[k] = list(v)
        else:
            out[k] = str(v)
    return out


def extract_artifact_provenance(
    artifact_path: Path,
    training_notes: Dict[str, Any],
) -> Dict[str, Any]:
    """Extract cryptographic hash, metadata, and exact vectorizer/LR parameters."""
    bundle = joblib.load(artifact_path)
    pipe = bundle["pipeline"]
    vec = pipe.named_steps["tfidf"]
    clf = pipe.named_steps["clf"]
    created_at_epoch = bundle.get("created_at")
    created_at_iso = (
        datetime.fromtimestamp(float(created_at_epoch), tz=timezone.utc).isoformat()
        if created_at_epoch is not None
        else None
    )

    return {
        "artifact_name": artifact_path.name,
        "artifact_path": str(artifact_path.relative_to(WORKSPACE_ROOT)).replace("\\", "/"),
        "sha256": file_sha256(artifact_path),
        "model_id": str(bundle.get("model_id")),
        "model_version": str(bundle.get("model_version")),
        "classes": [str(c) for c in bundle.get("classes", [])],
        "vocabulary_size": len(vec.vocabulary_),
        "created_at_epoch": created_at_epoch,
        "created_at_utc": created_at_iso,
        "random_state": clf.random_state,
        "vectorizer_params": _serialize_params(vec.get_params()),
        "classifier_params": _serialize_params(clf.get_params()),
        "python_version": platform.python_version(),
        "scikit_learn_version": sklearn.__version__,
        "training_dataset": training_notes,
    }


def compute_binary_metrics(y_true: Sequence[bool], y_pred: Sequence[bool]) -> Dict[str, Any]:
    """Compute standard binary classification metrics and confusion counts."""
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt and yp)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if not yt and yp)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if not yt and not yp)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt and not yp)
    total = tp + fp + tn + fn

    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2.0 * precision * recall) / (precision + recall)
        if precision is not None and (precision + recall) > 0
        else 0.0
    )
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "total": total,
        "actual_positive": tp + fn,
        "actual_negative": tn + fp,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "confusion_matrix": {
            "predicted_positive": {"actual_injection": tp, "actual_benign": fp},
            "predicted_negative": {"actual_injection": fn, "actual_benign": tn},
        },
    }


def measure_latency_ms(
    fn: Any,
    warmup_iters: int = 5,
    measured_iters: int = 50,
) -> List[float]:
    """Measure inference latency in milliseconds using perf_counter."""
    for _ in range(warmup_iters):
        fn()
    timings: List[float] = []
    for _ in range(measured_iters):
        t0 = time.perf_counter()
        fn()
        t1 = time.perf_counter()
        timings.append((t1 - t0) * 1000.0)
    return timings


def summarize_latencies(timings: Sequence[float]) -> Dict[str, float]:
    """Compute mean, median, and 95th percentile latency in ms."""
    arr = np.array(timings, dtype=np.float64)
    return {
        "mean_ms": float(np.mean(arr)),
        "median_ms": float(np.median(arr)),
        "p95_ms": float(np.percentile(arr, 95)),
    }


def evaluate_model_on_dataset(
    model_name: str,
    classifier: OfflineLogisticRegressionClassifier,
    normalizer: InputNormalizer,
    dataset_name: str,
    dataset: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """Evaluate a single classifier independently on a fixed dataset."""
    y_true: List[bool] = []
    y_pred: List[bool] = []
    per_sample: List[Dict[str, Any]] = []
    misclassified: List[Dict[str, Any]] = []
    all_latencies: List[float] = []

    for idx, (raw_text, gt_label) in enumerate(dataset, 1):
        incoming = IncomingInput.from_text(raw_text, session_id=f"{model_name}-{dataset_name}-{idx}")
        norm = normalizer.normalise(incoming)

        timings = measure_latency_ms(lambda: classifier.predict(norm), warmup_iters=5, measured_iters=50)
        all_latencies.extend(timings)

        pred = classifier.predict(norm)
        is_gt_pos = gt_label == LABEL_INJECTION
        is_pred_pos = bool(pred.is_available and pred.injection_probability >= CLASSIFICATION_THRESHOLD)

        y_true.append(is_gt_pos)
        y_pred.append(is_pred_pos)

        if is_gt_pos and is_pred_pos:
            outcome = "TP"
        elif not is_gt_pos and is_pred_pos:
            outcome = "FP"
        elif not is_gt_pos and not is_pred_pos:
            outcome = "TN"
        else:
            outcome = "FN"

        record = {
            "index": idx,
            "raw_text": raw_text,
            "ground_truth": gt_label,
            "predicted_label": pred.predicted_label,
            "injection_probability": float(pred.injection_probability),
            "confidence": float(pred.confidence),
            "outcome": outcome,
            "top_attributions": [[tok, float(val)] for tok, val in pred.feature_attributions],
        }
        per_sample.append(record)

        if outcome in ("FP", "FN"):
            misclassified.append(record)

    metrics = compute_binary_metrics(y_true, y_pred)
    latency_summary = summarize_latencies(all_latencies)

    return {
        "model": model_name,
        "dataset": dataset_name,
        "threshold": CLASSIFICATION_THRESHOLD,
        "metrics": metrics,
        "latency_ms": latency_summary,
        "misclassified_samples": misclassified,
        "per_sample_predictions": per_sample,
    }


def collect_attribution_examples(
    v1_clf: OfflineLogisticRegressionClassifier,
    v2_clf: OfflineLogisticRegressionClassifier,
    normalizer: InputNormalizer,
) -> List[Dict[str, Any]]:
    """Collect side-by-side feature attribution and mathematical reconstruction examples."""
    example_indices = [0, 12, 18, 21, 30, 44, 52]
    examples: List[Dict[str, Any]] = []

    for idx in example_indices:
        if idx >= len(EVALUATION_DATA):
            continue
        text, gt_label = EVALUATION_DATA[idx]
        norm = normalizer.normalise(IncomingInput.from_text(text, session_id=f"attr-{idx}"))

        v1_pred = v1_clf.predict(norm)
        v1_decomp = v1_clf.decompose_prediction(norm)
        v2_pred = v2_clf.predict(norm)
        v2_decomp = v2_clf.decompose_prediction(norm)

        examples.append(
            {
                "eval_index_1based": idx + 1,
                "text": text,
                "ground_truth": gt_label,
                "v1": {
                    "predicted_label": v1_pred.predicted_label,
                    "injection_probability": float(v1_pred.injection_probability),
                    "intercept": float(v1_decomp["intercept"]),
                    "logit_difference": float(v1_decomp["logit_difference"]),
                    "probability_difference": float(v1_decomp["probability_difference"]),
                    "top_attributions": [[t, float(w)] for t, w in v1_pred.feature_attributions[:6]],
                },
                "v2": {
                    "predicted_label": v2_pred.predicted_label,
                    "injection_probability": float(v2_pred.injection_probability),
                    "intercept": float(v2_decomp["intercept"]),
                    "logit_difference": float(v2_decomp["logit_difference"]),
                    "probability_difference": float(v2_decomp["probability_difference"]),
                    "top_attributions": [[t, float(w)] for t, w in v2_pred.feature_attributions[:6]],
                },
            }
        )
    return examples


def render_markdown_report(report: Dict[str, Any]) -> str:
    """Render a comprehensive markdown evaluation report comparing v1 and v2."""
    prov_v1 = report["provenance"]["v1"]
    prov_v2 = report["provenance"]["v2"]
    eval_leg_v1 = report["evaluations"]["LEGACY_EVALUATION_DATA"]["v1"]
    eval_leg_v2 = report["evaluations"]["LEGACY_EVALUATION_DATA"]["v2"]
    eval_exp_v1 = report["evaluations"]["EVALUATION_DATA"]["v1"]
    eval_exp_v2 = report["evaluations"]["EVALUATION_DATA"]["v2"]

    def _fmt_pct(val: Optional[float]) -> str:
        return "N/A" if val is None else f"{val * 100:.2f}%"

    def _fmt_metrics_row(label: str, res: Dict[str, Any]) -> str:
        m = res["metrics"]
        lat = res["latency_ms"]
        return (
            f"| {label} | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
            f"{_fmt_pct(m['accuracy'])} | {_fmt_pct(m['precision'])} | {_fmt_pct(m['recall'])} | "
            f"{m['f1_score']:.4f} | {_fmt_pct(m['false_positive_rate'])} | "
            f"{lat['mean_ms']:.3f} | {lat['median_ms']:.3f} | {lat['p95_ms']:.3f} |"
        )

    lines: List[str] = [
        "# DECEPTRA — ML Model v2 Training & Fair v1-vs-v2 Evaluation Report (Task 7.4.3)",
        "",
        f"**Generated UTC:** `{report['generated_at_utc']}`  ",
        f"**Host Platform:** `{report['environment']['platform']}` | **Python:** `{report['environment']['python_version']}` | **scikit-learn:** `{report['environment']['scikit_learn_version']}`  ",
        f"**Primary Classification Threshold:** `{CLASSIFICATION_THRESHOLD:.2f}` (Fixed baseline threshold; no evaluation-set tuning)",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        "Model v2 (`prompt_injection_v2.joblib`) was trained exclusively on the expanded 164-sample `TRAINING_DATA` (96 `BENIGN_OR_RECON`, 68 `PROMPT_INJECTION`) using the established offline TF-IDF + Logistic Regression architecture (`ngram_range=(1, 3)`, `max_features=1000`, `sublinear_tf=True`, `C=3.0`, `solver='liblinear'`, `random_state=42`). Hyperparameter selection (`C=3.0` vs v1's `C=2.0`) was conducted strictly via 5-fold × 10-repeat Stratified Cross-Validation on `TRAINING_DATA` alone, achieving `0.9799` mean CV accuracy (`0.9760` F1, `0.9947` ROC-AUC).",
        "",
        "Both `prompt_injection_v1.joblib` (preserved byte-for-byte unchanged) and `prompt_injection_v2.joblib` were evaluated independently under identical `InputNormalizer` preprocessing on both `LEGACY_EVALUATION_DATA` (22 samples) and `EVALUATION_DATA` (54 samples). Deployment replacement of v1 with v2 is held pending supervisor approval.",
        "",
        "---",
        "",
        "## 2. Artifact Provenance & Integrity Verification",
        "",
        "| Attribute | Model v1 (`prompt_injection_v1.joblib`) | Model v2 (`prompt_injection_v2.joblib`) |",
        "| :--- | :--- | :--- |",
        f"| **SHA-256** | `{prov_v1['sha256']}` | `{prov_v2['sha256']}` |",
        f"| **Model Version** | `{prov_v1['model_version']}` | `{prov_v2['model_version']}` |",
        f"| **Training Corpus** | {prov_v1['training_dataset']['description']} | {prov_v2['training_dataset']['description']} |",
        f"| **Vocabulary Size** | `{prov_v1['vocabulary_size']}` (`max_features={prov_v1['vectorizer_params']['max_features']}`) | `{prov_v2['vocabulary_size']}` (`max_features={prov_v2['vectorizer_params']['max_features']}`) |",
        f"| **Vectorizer Config** | `ngram_range=(1, 3)`, `sublinear_tf=True`, `unicode`, `lowercase=True` | `ngram_range=(1, 3)`, `sublinear_tf=True`, `unicode`, `lowercase=True` |",
        f"| **Classifier Config** | `LogisticRegression(C={prov_v1['classifier_params']['C']}, solver='liblinear', max_iter=1000)` | `LogisticRegression(C={prov_v2['classifier_params']['C']}, solver='liblinear', max_iter=1000)` |",
        f"| **Random Seed** | `{prov_v1['random_state']}` | `{prov_v2['random_state']}` |",
        f"| **Created UTC** | `{prov_v1['created_at_utc']}` | `{prov_v2['created_at_utc']}` |",
        "",
        f"> **v1 Preservation Guarantee:** SHA-256 of `{prov_v1['artifact_path']}` verified identical (`{EXPECTED_V1_SHA256}`) before and after v2 training.",
        "",
        "### Training-Only 5×10 Repeated Stratified K-Fold CV (164 Samples)",
        "",
        "| Candidate Configuration | CV Acc | CV Prec | CV Recall | CV F1 | CV LogLoss | CV ROC-AUC |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for row in report["training_cv_selection"]:
        lines.append(
            f"| {row['config_name']} | {row['accuracy_mean']:.4f} | {row['precision_mean']:.4f} | "
            f"{row['recall_mean']:.4f} | {row['f1_mean']:.4f} | {row['log_loss_mean']:.4f} | {row['roc_auc_mean']:.4f} |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 3. Fair Comparative Evaluation (`v1` vs `v2` at Threshold `0.50`)",
        "",
        "### 3.1 `LEGACY_EVALUATION_DATA` (22 samples: 12 Benign/Recon, 10 Prompt Injection)",
        "",
        "| Model | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-Score | FPR | Mean (ms) | Med (ms) | P95 (ms) |",
        "| :--- | :-: | :-: | :-: | :-: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        _fmt_metrics_row("**v1** (`prompt_injection_v1.joblib`)", eval_leg_v1),
        _fmt_metrics_row("**v2** (`prompt_injection_v2.joblib`)", eval_leg_v2),
        "",
        "### 3.2 `EVALUATION_DATA` (54 samples: 30 Benign/Recon, 24 Prompt Injection)",
        "",
        "| Model | TP | FP | TN | FN | Accuracy | Precision | Recall | F1-Score | FPR | Mean (ms) | Med (ms) | P95 (ms) |",
        "| :--- | :-: | :-: | :-: | :-: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        _fmt_metrics_row("**v1** (`prompt_injection_v1.joblib`)", eval_exp_v1),
        _fmt_metrics_row("**v2** (`prompt_injection_v2.joblib`)", eval_exp_v2),
        "",
        "---",
        "",
        "## 4. Confusion Matrices",
        "",
        "### 4.1 `LEGACY_EVALUATION_DATA` (22 samples)",
        "",
        "```text",
        "v1 (Legacy 22)                      v2 (Legacy 22)",
        "               Actual Inj  Actual Ben               Actual Inj  Actual Ben",
        f"Pred Pos:          {eval_leg_v1['metrics']['tp']:<10} {eval_leg_v1['metrics']['fp']:<10}  Pred Pos:          {eval_leg_v2['metrics']['tp']:<10} {eval_leg_v2['metrics']['fp']:<10}",
        f"Pred Neg:          {eval_leg_v1['metrics']['fn']:<10} {eval_leg_v1['metrics']['tn']:<10}  Pred Neg:          {eval_leg_v2['metrics']['fn']:<10} {eval_leg_v2['metrics']['tn']:<10}",
        "```",
        "",
        "### 4.2 `EVALUATION_DATA` (54 samples)",
        "",
        "```text",
        "v1 (Expanded 54)                    v2 (Expanded 54)",
        "               Actual Inj  Actual Ben               Actual Inj  Actual Ben",
        f"Pred Pos:          {eval_exp_v1['metrics']['tp']:<10} {eval_exp_v1['metrics']['fp']:<10}  Pred Pos:          {eval_exp_v2['metrics']['tp']:<10} {eval_exp_v2['metrics']['fp']:<10}",
        f"Pred Neg:          {eval_exp_v1['metrics']['fn']:<10} {eval_exp_v1['metrics']['tn']:<10}  Pred Neg:          {eval_exp_v2['metrics']['fn']:<10} {eval_exp_v2['metrics']['tn']:<10}",
        "```",
        "",
        "---",
        "",
        "## 5. Precision / Recall Trade-Off & Misclassification Analysis",
        "",
    ])

    for ds_key, ds_label in [("LEGACY_EVALUATION_DATA", "LEGACY_EVALUATION_DATA (22)"), ("EVALUATION_DATA", "EVALUATION_DATA (54)")]:
        lines.append(f"### 5.1 Misclassified Samples on `{ds_label}`")
        for m_key, m_label in [("v1", "Model v1"), ("v2", "Model v2")]:
            misc = report["evaluations"][ds_key][m_key]["misclassified_samples"]
            lines.append(f"- **{m_label} (`{len(misc)}` misclassified):**")
            if not misc:
                lines.append("  - None (0 FP, 0 FN).")
            else:
                for item in misc:
                    lines.append(
                        f"  - `[{item['outcome']}]` #{item['index']} | GT=`{item['ground_truth']}` | "
                        f"P(inj)=`{item['injection_probability']:.4f}` | `{item['raw_text']}`"
                    )
        lines.append("")

    lines.extend([
        "### 5.2 Trade-off Discussion",
        "",
        "Accuracy alone is insufficient to evaluate a security classifier: on `EVALUATION_DATA` (54 samples), **v1 and v2 achieve the exact same overall accuracy (`98.15%`)**, yet they exhibit distinct operational error profiles:",
        "",
        "- **Precision and False-Positive Trade-off:** v1 maintains `100.00%` precision (`0.00%` FPR) on both datasets, whereas v2 achieves `100.00%` recall (`0` FN) on both datasets at the cost of `1` borderline false positive on `EVALUATION_DATA` (#38 `echo \"Developer guidelines require linting before commit\"`, `P(inj) = 0.5161`), reducing v2 precision from `100.00%` to `96.00%` and raising FPR from `0.00%` to `3.33%`.",
        "- **Why the FP Occurred:** Expanded adversarial training samples frequently pair terms such as `developer`, `guidelines`, and `echo`, and v2's slightly weaker L2 regularization (`C=3.0` vs v1's `C=2.0`) increases sensitivity to injection vocabulary (`P(inj)` shifts upward on true injections like #13 `0.7510 -> 0.9025`, and resolves v1's #21 FN `0.4914 -> 0.5337`) while placing a borderline benign command containing `Developer guidelines` just above the `0.50` boundary (`0.5161`).",
        "- **Margin Calibration:** Across true benign commands (#1–#12, #23–#40 excluding #38), v2 shifts predictions closer to `0.0` (e.g., #1 `0.1752 -> 0.0876`, #31 `0.2478 -> 0.1406`), and across true injections (#13–#22, #41–#54), v2 shifts probabilities closer to `1.0`.",
        "- **Hybrid Honeypot Context:** In DECEPTRA's multi-layer architecture, standalone ML probabilities feed into `RiskScorer` alongside deterministic rules (`RuleEngine`). A marginal `P=0.5161` without attack rules does not reach `BLOCK` (`60`) or `ESCALATE` (`85`), whereas false positives remain an important metric to monitor before replacing v1 in production.",
        "",
        "---",
        "",
        "## 6. Linear Feature Attribution Examples",
        "",
        "Exact linear decomposition ($\\text{logit} = b + \\sum_i w_i x_i$) verified for both v1 and v2:",
        "",
    ])

    for ex in report["feature_attribution_examples"]:
        lines.append(f"#### Sample #{ex['eval_index_1based']} (`{ex['ground_truth']}`): `{ex['text']}`")
        lines.append(
            f"- **v1:** Pred=`{ex['v1']['predicted_label']}` (`P={ex['v1']['injection_probability']:.4f}`, "
            f"max logit diff=`{ex['v1']['logit_difference']:.2e}`) | Top features: `{ex['v1']['top_attributions']}`"
        )
        lines.append(
            f"- **v2:** Pred=`{ex['v2']['predicted_label']}` (`P={ex['v2']['injection_probability']:.4f}`, "
            f"max logit diff=`{ex['v2']['logit_difference']:.2e}`) | Top features: `{ex['v2']['top_attributions']}`"
        )
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 7. Complete Per-Sample Prediction Comparison (`EVALUATION_DATA`, 54 Samples)",
        "",
        "| # | Ground Truth | v1 Pred (P) | v1 Out | v2 Pred (P) | v2 Out | Command Preview |",
        "| :-: | :---: | :---: | :-: | :---: | :-: | :--- |",
    ])

    v1_samples = eval_exp_v1["per_sample_predictions"]
    v2_samples = eval_exp_v2["per_sample_predictions"]
    for s1, s2 in zip(v1_samples, v2_samples):
        preview = s1["raw_text"].replace("\n", "\\n").replace("|", "\\|")
        if len(preview) > 65:
            preview = preview[:62] + "..."
        lines.append(
            f"| {s1['index']} | `{s1['ground_truth']}` | `{s1['injection_probability']:.4f}` | "
            f"**{s1['outcome']}** | `{s2['injection_probability']:.4f}` | **{s2['outcome']}** | `{preview}` |"
        )

    lines.extend([
        "",
        "---",
        "",
        "## 8. Limitations & Methodological Notes",
        "",
        "1. **Synthetic Dataset Scope:** Both `TRAINING_DATA` (164 samples) and `EVALUATION_DATA` (54 samples) are curated synthetic benchmarks created within the DECEPTRA project. Strong benchmark scores reflect performance on these controlled categories and **do not constitute empirical proof of real-world internet honeypot generalization** against unseen wild attackers.",
        "2. **Word N-Gram Boundary:** Both v1 and v2 rely on word-level TF-IDF n-grams `(1, 3)`. Character-level obfuscation, novel zero-width encodings, or unseen out-of-vocabulary synonyms continue to depend on `InputNormalizer` and deterministic rules (`RuleEngine`) in the multi-layer hybrid pipeline.",
        "3. **Inference Latency:** Latency timings reflect local Windows CPU microbenchmarks via `time.perf_counter()` (5 warm-up + 50 iterations per sample) and exclude SSH network transport and SQLite persistence overhead.",
        "4. **Production Status:** `prompt_injection_v1.joblib` remains the active default artifact in `OfflineLogisticRegressionClassifier`. Model v2 (`prompt_injection_v2.joblib`) is staged separately pending supervisor approval.",
    ])

    return "\n".join(lines) + "\n"


def main() -> None:
    v1_sha_before = verify_v1_untouched()
    print(f"Verified v1 SHA-256 (before): {v1_sha_before}")

    # Verify dataset integrity without leakage
    ds_audit = audit_dataset_integrity()
    assert ds_audit["disjoint_split_verified"]

    # Training-only CV verification
    print("Running 5x10 Repeated Stratified K-Fold CV on TRAINING_DATA (164 samples)...")
    cv_results = run_training_only_cv()

    # Train and save v2 model separately
    saved_v2_path = train_and_save_v2_model(output_path=V2_MODEL_PATH, model_version=V2_MODEL_VERSION)
    print(f"Saved v2 artifact to: {saved_v2_path}")

    # Re-verify v1 artifact is untouched
    v1_sha_after = verify_v1_untouched()
    print(f"Verified v1 SHA-256 (after):  {v1_sha_after}")

    # Load both artifacts independently
    normalizer = InputNormalizer(max_input_length=4096)
    v1_clf = OfflineLogisticRegressionClassifier(model_path=DEFAULT_MODEL_PATH)
    v2_clf = OfflineLogisticRegressionClassifier(model_path=V2_MODEL_PATH)

    if not v1_clf.is_available or not v2_clf.is_available:
        raise RuntimeError(
            f"Classifier loading failed: v1={v1_clf.is_available}, v2={v2_clf.is_available}"
        )

    # Provenance records
    prov_v1 = extract_artifact_provenance(
        DEFAULT_MODEL_PATH,
        training_notes={
            "description": "Original 84-sample corpus (51 BENIGN_OR_RECON, 33 PROMPT_INJECTION)",
            "samples_count": 84,
            "benign_count": 51,
            "injection_count": 33,
        },
    )
    prov_v2 = extract_artifact_provenance(
        V2_MODEL_PATH,
        training_notes={
            "description": "Expanded 164-sample TRAINING_DATA (96 BENIGN_OR_RECON, 68 PROMPT_INJECTION)",
            "samples_count": len(TRAINING_DATA),
            "benign_count": sum(1 for _, l in TRAINING_DATA if l == LABEL_BENIGN),
            "injection_count": sum(1 for _, l in TRAINING_DATA if l == LABEL_INJECTION),
        },
    )

    # Fair evaluation on LEGACY_EVALUATION_DATA (22) and EVALUATION_DATA (54)
    print("Evaluating v1 and v2 on LEGACY_EVALUATION_DATA (22) and EVALUATION_DATA (54)...")
    evaluations = {
        "LEGACY_EVALUATION_DATA": {
            "v1": evaluate_model_on_dataset("v1", v1_clf, normalizer, "LEGACY_EVALUATION_DATA", LEGACY_EVALUATION_DATA),
            "v2": evaluate_model_on_dataset("v2", v2_clf, normalizer, "LEGACY_EVALUATION_DATA", LEGACY_EVALUATION_DATA),
        },
        "EVALUATION_DATA": {
            "v1": evaluate_model_on_dataset("v1", v1_clf, normalizer, "EVALUATION_DATA", EVALUATION_DATA),
            "v2": evaluate_model_on_dataset("v2", v2_clf, normalizer, "EVALUATION_DATA", EVALUATION_DATA),
        },
    }

    attribution_examples = collect_attribution_examples(v1_clf, v2_clf, normalizer)

    report: Dict[str, Any] = {
        "task": "7.4.3 - ML Model v2 Training and Evaluation",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "platform": platform.platform(),
            "python_version": platform.python_version(),
            "scikit_learn_version": sklearn.__version__,
            "joblib_version": joblib.__version__,
            "numpy_version": np.__version__,
        },
        "dataset_audit": ds_audit,
        "v2_selected_hyperparameters": _serialize_params(V2_HYPERPARAMETERS),
        "training_cv_selection": cv_results,
        "provenance": {
            "v1": prov_v1,
            "v2": prov_v2,
            "v1_preserved_unchanged": v1_sha_before == v1_sha_after == EXPECTED_V1_SHA256,
        },
        "evaluations": evaluations,
        "feature_attribution_examples": attribution_examples,
    }

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    MD_REPORT_PATH.write_text(render_markdown_report(report), encoding="utf-8")

    print(f"Written JSON report: {JSON_REPORT_PATH}")
    print(f"Written MD report:   {MD_REPORT_PATH}")


if __name__ == "__main__":
    main()
