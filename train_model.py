"""
train_model.py
----------------
Trains and EVALUATES the models on a labelled dataset, then saves them to /models:

  isolation_forest.pkl  unsupervised outlier detector (never sees labels)
  random_forest.pkl     supervised binary classifier  (Normal vs Attack) -> probability
  attack_classifier.pkl supervised multi-class classifier (Port Scan / DoS / Brute Force / ...)
  scaler.pkl            StandardScaler (fitted on the TRAINING split only - no leakage)
  metrics.json          everything the Evaluation page shows (held-out TEST split)

Run from the project root:
    python train_model.py                                   # bundled labelled dataset
    python train_model.py --data my.csv --format native
    python train_model.py --data Friday.csv --format cic2017 --max-rows 100000
"""

import argparse
import json
import os
from datetime import datetime

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from dataset_adapters import load_labeled, NORMAL
from preprocessing import clean_data, extract_features, FEATURE_COLUMNS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATA = os.path.join(BASE_DIR, "data", "labeled_network_traffic.csv")
MODELS_DIR = os.path.join(BASE_DIR, "models")
RANDOM_STATE = 42


def _binary_metrics(y_true, y_pred):
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
    }


def _roc(y_true, scores, max_points=80):
    fpr, tpr, _ = roc_curve(y_true, scores)
    if len(fpr) > max_points:  # downsample for the chart
        idx = np.linspace(0, len(fpr) - 1, max_points).astype(int)
        fpr, tpr = fpr[idx], tpr[idx]
    return {"fpr": [round(float(x), 4) for x in fpr], "tpr": [round(float(x), 4) for x in tpr]}


def main(data_path=None, fmt="native", max_rows=None, dataset_name=None, real_data=False):
    data_path = data_path or DEFAULT_DATA
    dataset_name = dataset_name or os.path.basename(data_path)
    is_synthetic = not (real_data or fmt == "cic2017")

    print(f"1) Loading labelled dataset ({fmt}): {data_path}")
    df = load_labeled(data_path, fmt, max_rows)

    print("2) Cleaning data...")
    df = clean_data(df)
    features = extract_features(df)
    y_type = df["attack_type"].astype(str).to_numpy(dtype=object)   # plain numpy (pandas 3 + pyarrow returns an Arrow array that sklearn cannot index)
    y_bin = (y_type != NORMAL).astype(int)
    if y_bin.sum() == 0 or y_bin.sum() == len(y_bin):
        raise ValueError("The dataset must contain both Normal and attack rows.")
    print(f"   -> {len(df)} rows | classes: { {c: int((y_type == c).sum()) for c in sorted(set(y_type))} }")

    print("3) Train/test split (80/20, stratified) + scaling (fit on train only)...")
    counts = {c: int((y_type == c).sum()) for c in set(y_type)}
    strat = y_type if min(counts.values()) >= 2 else None
    X_tr, X_te, yt_tr, yt_te, yb_tr, yb_te = train_test_split(
        features.values, y_type, y_bin, test_size=0.2, random_state=RANDOM_STATE, stratify=strat)
    scaler = StandardScaler().fit(X_tr)
    X_tr_s, X_te_s = scaler.transform(X_tr), scaler.transform(X_te)

    print("4) Isolation Forest (unsupervised - labels not used)...")
    contamination = float(np.clip(yb_tr.mean(), 0.01, 0.5))
    iso = IsolationForest(n_estimators=150, contamination=contamination, random_state=RANDOM_STATE).fit(X_tr_s)

    print("5) Random Forest (binary: Normal vs Attack)...")
    rf = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=RANDOM_STATE,
                                class_weight="balanced", n_jobs=-1).fit(X_tr_s, yb_tr)

    print("6) Random Forest (multi-class: attack type)...")
    clf = RandomForestClassifier(n_estimators=250, max_depth=14, random_state=RANDOM_STATE,
                                 class_weight="balanced", n_jobs=-1).fit(X_tr_s, yt_tr)

    print("7) Evaluating on the held-out test split...")
    iso_pred = (iso.predict(X_te_s) == -1).astype(int)
    iso_score = -iso.decision_function(X_te_s)
    rf_prob = rf.predict_proba(X_te_s)[:, 1]
    rf_pred = (rf_prob >= 0.5).astype(int)
    combined_pred = ((iso_pred == 1) | (rf_pred == 1)).astype(int)  # same rule the app uses

    labels = sorted(set(y_type), key=lambda c: (c != NORMAL, c))   # Normal first
    type_pred = clf.predict(X_te_s)
    report = classification_report(yt_te, type_pred, labels=labels, output_dict=True, zero_division=0)
    cm = confusion_matrix(yt_te, type_pred, labels=labels)

    metrics = {
        "trained_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "dataset": {
            "name": dataset_name, "format": fmt, "synthetic": is_synthetic,
            "rows_total": int(len(df)), "rows_train": int(len(X_tr)), "rows_test": int(len(X_te)),
            "class_counts": {c: counts[c] for c in labels},
        },
        "binary": {
            "isolation_forest": {**_binary_metrics(yb_te, iso_pred), "roc_auc": round(float(roc_auc_score(yb_te, iso_score)), 4)},
            "random_forest": {**_binary_metrics(yb_te, rf_pred), "roc_auc": round(float(roc_auc_score(yb_te, rf_prob)), 4)},
            "combined_system": _binary_metrics(yb_te, combined_pred),
            "roc": {"isolation_forest": _roc(yb_te, iso_score), "random_forest": _roc(yb_te, rf_prob)},
        },
        "attack_type": {
            "labels": labels,
            "accuracy": round(float(accuracy_score(yt_te, type_pred)), 4),
            "macro_f1": round(float(f1_score(yt_te, type_pred, average="macro", zero_division=0)), 4),
            "per_class": {c: {k: round(float(report[c][k]), 4) for k in ("precision", "recall", "f1-score")}
                          | {"support": int(report[c]["support"])} for c in labels if c in report},
            "confusion_matrix": cm.tolist(),
            "feature_importance": sorted(
                [{"feature": f, "importance": round(float(i), 4)} for f, i in zip(FEATURE_COLUMNS, clf.feature_importances_)],
                key=lambda d: -d["importance"]),
        },
    }

    print("8) Saving models + metrics to /models ...")
    os.makedirs(MODELS_DIR, exist_ok=True)
    joblib.dump(iso, os.path.join(MODELS_DIR, "isolation_forest.pkl"))
    joblib.dump(rf, os.path.join(MODELS_DIR, "random_forest.pkl"))
    joblib.dump(clf, os.path.join(MODELS_DIR, "attack_classifier.pkl"))
    joblib.dump(scaler, os.path.join(MODELS_DIR, "scaler.pkl"))
    with open(os.path.join(MODELS_DIR, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)

    print(f"   Attack-type accuracy {metrics['attack_type']['accuracy']:.3f} | macro-F1 {metrics['attack_type']['macro_f1']:.3f}")
    print(f"   Binary RF F1 {metrics['binary']['random_forest']['f1']:.3f} | IsolationForest F1 {metrics['binary']['isolation_forest']['f1']:.3f}")
    print("Done.")
    return metrics


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Train + evaluate the anomaly/attack models.")
    ap.add_argument("--data", default=None, help="labelled CSV (default: data/labeled_network_traffic.csv)")
    ap.add_argument("--format", default="native", choices=["native", "cic2017"])
    ap.add_argument("--max-rows", type=int, default=None, help="stratified cap on rows (use for big datasets)")
    ap.add_argument("--real-data", action="store_true", help="mark a native-format file as real (non-synthetic)")
    a = ap.parse_args()
    main(a.data, a.format, a.max_rows, real_data=a.real_data)