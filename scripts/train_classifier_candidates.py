"""Opt-in candidate training entry point; refuses unlabeled or unsplit data.

This is research tooling only. It does not touch the production V1 artifact.
Not invoked during dataset validation.
"""
import argparse
import csv
from pathlib import Path

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, default=Path("dataset/classifier/deceptra_classifier_dataset.csv"))
    p.add_argument("--model", choices=["logistic_regression", "random_forest", "xgboost"], required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    with a.data.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    usable = [r for r in rows if r.get("threat_category") not in {"", "UNKNOWN", "AMBIGUOUS"}
              and r.get("membership") in {"TRAIN", "VALIDATION"}]
    if not usable:
        raise SystemExit("Refusing training: no human-labeled TRAIN/VALIDATION records.")
    if any(not r.get("session_id") or not r.get("source") for r in usable):
        raise SystemExit("Refusing training: source/session grouping metadata is incomplete.")
    if a.model == "xgboost":
        try:
            from xgboost import XGBClassifier
        except ImportError as exc:
            raise SystemExit("XGBoost is not installed; it is optional and not justified yet.") from exc
        estimator = XGBClassifier(random_state=42, eval_metric="mlogloss")
    else:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.pipeline import make_pipeline
        if a.model == "logistic_regression":
            from sklearn.linear_model import LogisticRegression
            clf = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
        else:
            from sklearn.ensemble import RandomForestClassifier
            clf = RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample",
                                         random_state=42, n_jobs=-1)
        estimator = make_pipeline(TfidfVectorizer(ngram_range=(1, 3), max_features=30000), clf)
    estimator.fit([r["input_text"] for r in usable], [r["threat_category"] for r in usable])
    a.output.parent.mkdir(parents=True, exist_ok=True)
    import joblib
    joblib.dump({"pipeline": estimator, "training_records": [r["record_id"] for r in usable],
                 "model_type": a.model}, a.output)

if __name__ == "__main__":
    main()
