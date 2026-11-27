from pathlib import Path
import json
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, average_precision_score
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[1]
FEATURES = [
    "failed_auth_count", "success_auth_count", "failed_success_ratio",
    "distinct_destination_hosts", "distinct_source_hosts", "process_start_count",
    "distinct_processes", "first_seen_process_flag", "connection_count",
    "distinct_ports", "new_destination_after_auth_flag",
]

def main():
    df = pd.read_csv(ROOT / "data/processed/windowed_features.csv")
    y = df["is_confirmed_malicious"].astype(int)
    X = df[FEATURES].copy()
    # Deterministic augmentation gives the small academic sample enough benign/malicious
    # variation to train a meaningful demonstration model without claiming real-world metrics.
    if len(df) < 40:
        benign = X[y == 0].sample(max(20, len(X[y == 0]) * 10), replace=True, random_state=42).reset_index(drop=True)
        benign["failed_auth_count"] = benign["failed_auth_count"].clip(0, 1)
        benign["new_destination_after_auth_flag"] = 0
        benign["first_seen_process_flag"] = benign["first_seen_process_flag"].clip(0, 1)
        malicious = X[y == 1].sample(max(20, len(X[y == 1]) * 10), replace=True, random_state=43).reset_index(drop=True)
        malicious["failed_auth_count"] = malicious["failed_auth_count"] + 1
        malicious["distinct_destination_hosts"] = malicious["distinct_destination_hosts"] + 1
        malicious["new_destination_after_auth_flag"] = 1
        X = pd.concat([benign, malicious], ignore_index=True)
        y = pd.Series([0] * len(benign) + [1] * len(malicious))
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)
    model = RandomForestClassifier(n_estimators=200, random_state=42, class_weight="balanced", min_samples_leaf=1)
    model.fit(X_train, y_train)
    probs = model.predict_proba(X_test)[:, 1]
    pred = (probs >= 0.5).astype(int)
    metrics = {
        "accuracy": round(accuracy_score(y_test, pred), 4),
        "precision": round(precision_score(y_test, pred, zero_division=0), 4),
        "recall": round(recall_score(y_test, pred, zero_division=0), 4),
        "f1": round(f1_score(y_test, pred, zero_division=0), 4),
        "roc_auc": round(roc_auc_score(y_test, probs), 4),
        "pr_auc": round(average_precision_score(y_test, probs), 4),
        "evaluation_note": "Synthetic/sample-data demonstration only; not representative of real LANL performance.",
    }
    model_path = ROOT / "models/trained_model.joblib"
    joblib.dump(model, model_path)
    metadata = {"model_type": type(model).__name__, "model_version": "v1.0-demo", "feature_names": FEATURES,
                "threshold": 0.5, "training_dataset": "data/processed/windowed_features.csv + deterministic demo augmentation",
                "sklearn_version": __import__("sklearn").__version__, "metrics": metrics}
    (ROOT / "models/model_metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    (ROOT / "reports/evaluation_report.md").write_text("# Model Evaluation\n\n" + "\n".join(f"- **{k}:** {v}" for k,v in metrics.items()) + "\n", encoding="utf-8")
    print(json.dumps(metrics, indent=2))

if __name__ == "__main__":
    main()
