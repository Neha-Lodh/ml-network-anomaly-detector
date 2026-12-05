"""
risk_scoring.py
-----------------
Converts raw ML outputs into:
  - a simple 0-100 "risk_score" and a Low / Medium / High level
  - a short human-readable explanation (now including the attack type)

The scoring scheme is project-defined (not a real-world standard) and kept
simple on purpose so it is easy to explain in a viva.
"""

import numpy as np

from preprocessing import COMMON_PORTS

HIGH_FAILED_CONN_THRESHOLD = 3
HIGH_PACKET_COUNT_THRESHOLD = 400
HIGH_BYTES_THRESHOLD = 100000
SHORT_DURATION_THRESHOLD = 0.15

NORMAL_LABEL = "Normal"
UNKNOWN_ANOMALY_LABEL = "Unknown Anomaly"

ATTACK_DESCRIPTIONS = {
    "Port Scan": "probing many ports with tiny, short, mostly failed connections",
    "DoS": "flooding a service with a very high packet/byte volume",
    "Brute Force": "repeated failed logins against a login service (SSH/RDP/FTP)",
    "Data Exfiltration": "long-lived, high-volume outbound transfer",
    "Other Attack": "matches an attack class from the training data",
    UNKNOWN_ANOMALY_LABEL: "statistically unusual, but does not match a known attack class",
}


def normalize_isolation_score(raw_score: float) -> float:
    """IsolationForest.decision_function: lower = more anomalous. Flip to a 0-1 likelihood."""
    clipped = np.clip(raw_score, -0.5, 0.5)
    return float(np.clip(0.5 - clipped, 0, 1))


def compute_risk_score(iso_anomaly_likelihood: float, rf_anomaly_probability: float) -> int:
    """60% Isolation Forest + 40% Random Forest, scaled to 0-100."""
    combined = (0.6 * iso_anomaly_likelihood) + (0.4 * rf_anomaly_probability)
    return max(0, min(100, int(round(combined * 100))))


def risk_level_from_score(score: int) -> str:
    if score < 40:
        return "Low"
    elif score < 70:
        return "Medium"
    return "High"


def explain_row(row: dict, score: int, attack_type: str = None) -> str:
    """Plain-English explanation from simple rule checks (not the model internals)."""
    reasons = []

    if row.get("failed_connections", 0) >= HIGH_FAILED_CONN_THRESHOLD:
        reasons.append(f"{int(row['failed_connections'])} failed connection attempts")
    if row.get("packet_count", 0) >= HIGH_PACKET_COUNT_THRESHOLD:
        reasons.append(f"unusually high packet count ({int(row['packet_count'])})")
    if row.get("bytes_transferred", 0) >= HIGH_BYTES_THRESHOLD:
        reasons.append(f"large data volume ({int(row['bytes_transferred'])} bytes)")
    if row.get("duration", 1) <= SHORT_DURATION_THRESHOLD and row.get("packet_count", 0) > 1:
        reasons.append("very short connection duration")
    dst_port = row.get("dst_port")
    if dst_port is not None and int(dst_port) not in COMMON_PORTS:
        reasons.append(f"uncommon destination port ({int(dst_port)})")

    prefix = ""
    if attack_type and attack_type != NORMAL_LABEL:
        desc = ATTACK_DESCRIPTIONS.get(attack_type, "")
        prefix = f"Classified as {attack_type}" + (f" ({desc}). " if desc else ". ")

    if not reasons:
        if score >= 70 or prefix:
            reasons.append("traffic pattern statistically deviates from normal baseline")
        else:
            return "No significant anomaly indicators detected."

    return prefix + "Flagged due to: " + "; ".join(reasons) + "."
