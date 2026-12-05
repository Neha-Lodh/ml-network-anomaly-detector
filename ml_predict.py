"""
ml_predict.py
--------------
Loads the trained models (joblib .pkl files) and runs predictions on cleaned
traffic data. For every row it produces:
    is_anomaly, attack_type, risk_score, risk_level, explanation

Decision logic
  * is_anomaly  = Isolation Forest says outlier  OR  binary Random Forest prob >= 0.5
  * attack_type = multi-class classifier's prediction when the row is an anomaly.
                  If the row is an anomaly but the classifier says "Normal", it is
                  reported as "Unknown Anomaly" (an outlier we can't name).
"""

import os

import joblib
import numpy as np
import pandas as pd

from preprocessing import extract_features
from risk_scoring import (normalize_isolation_score, compute_risk_score, risk_level_from_score,
                          explain_row, NORMAL_LABEL, UNKNOWN_ANOMALY_LABEL)

MODELS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")
_FILES = {"iso": "isolation_forest.pkl", "rf": "random_forest.pkl",
          "clf": "attack_classifier.pkl", "scaler": "scaler.pkl"}
_cache = {"stamp": None, "models": None}


class ModelNotTrainedError(Exception):
    pass


def _paths():
    return {k: os.path.join(MODELS_DIR, v) for k, v in _FILES.items()}


def models_exist() -> bool:
    return all(os.path.exists(p) for p in _paths().values())


def load_models():
    """Load models, re-reading from disk only if the files changed (e.g. after retraining)."""
    if not models_exist():
        raise ModelNotTrainedError("ML models not found. Train them first (ML Model page or `python train_model.py`).")
    paths = _paths()
    stamp = tuple(os.path.getmtime(p) for p in paths.values())
    if _cache["stamp"] != stamp:
        _cache["models"] = {k: joblib.load(p) for k, p in paths.items()}
        _cache["stamp"] = stamp
    m = _cache["models"]
    return m["iso"], m["rf"], m["clf"], m["scaler"]


def predict(df_clean: pd.DataFrame) -> pd.DataFrame:
    iso, rf, clf, scaler = load_models()

    features = extract_features(df_clean)
    X = scaler.transform(features.values)

    iso_raw = iso.decision_function(X)
    iso_flag = iso.predict(X) == -1
    rf_prob = rf.predict_proba(X)[:, 1]
    type_pred = clf.predict(X)

    results = df_clean.copy()
    scores, levels, explanations, anomalies, types = [], [], [], [], []

    for i in range(len(results)):
        score = compute_risk_score(normalize_isolation_score(iso_raw[i]), float(rf_prob[i]))
        is_anomaly = bool(iso_flag[i] or rf_prob[i] >= 0.5)

        if not is_anomaly:
            attack = NORMAL_LABEL
        else:
            attack = str(type_pred[i])
            if attack == NORMAL_LABEL:
                attack = UNKNOWN_ANOMALY_LABEL

        scores.append(score)
        levels.append(risk_level_from_score(score))
        anomalies.append(is_anomaly)
        types.append(attack)
        explanations.append(
            explain_row(features.iloc[i].to_dict(), score, attack) if is_anomaly else "Normal traffic pattern."
        )

    results["is_anomaly"] = anomalies
    results["attack_type"] = types
    results["risk_score"] = scores
    results["risk_level"] = levels
    results["explanation"] = explanations
    return results
