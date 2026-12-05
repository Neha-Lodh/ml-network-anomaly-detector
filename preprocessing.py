"""
preprocessing.py
-----------------
Cleans a raw network-traffic CSV/DataFrame and extracts the numeric
features used by the ML models.

Expected raw columns (case-insensitive):
    timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
    duration, packet_count, bytes_transferred, failed_connections
(An optional `attack_type` column is carried through untouched - it is
only present in labelled training data.)
"""

import ipaddress

import numpy as np
import pandas as pd

REQUIRED_COLUMNS = [
    "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
    "protocol", "duration", "packet_count", "bytes_transferred",
    "failed_connections",
]

NUMERIC_FEATURES = [
    "src_port", "dst_port", "duration", "packet_count",
    "bytes_transferred", "failed_connections",
]

PROTOCOL_MAP = {"TCP": 0, "UDP": 1, "ICMP": 2}

# Ports treated as "ordinary" services (used for a feature + for explanations)
COMMON_PORTS = {80, 443, 22, 21, 25, 53, 3389, 8080, 445, 3306}

# Order matters - must match between training and prediction
FEATURE_COLUMNS = [
    "src_port", "dst_port", "duration", "packet_count",
    "bytes_transferred", "failed_connections", "protocol_encoded",
    "bytes_per_packet", "packets_per_second", "is_common_port",
]


class DataValidationError(Exception):
    """Raised when the uploaded CSV is missing required columns."""
    pass


def load_and_validate(file_path_or_buffer):
    """Read a CSV and make sure the columns we need are present."""
    df = pd.read_csv(file_path_or_buffer, encoding_errors="replace")
    df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]

    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        raise DataValidationError(f"CSV is missing required column(s): {', '.join(missing)}")
    return df


def _safe_ip(value) -> str:
    """Return a valid IP string or 0.0.0.0. Stops junk/HTML from reaching the database or pages."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return "0.0.0.0"


def clean_data(df: pd.DataFrame) -> pd.DataFrame:
    """
    Cleaning steps:
      1. Drop exact duplicate rows
      2. Coerce numeric columns (bad values -> NaN -> median)
      3. Clip impossible/negative values
      4. Normalise protocol text (unknown -> 'OTHER')
      5. Validate IPs, normalise timestamps to 'YYYY-MM-DD HH:MM:SS'
    """
    df = df.copy().drop_duplicates()

    for col in NUMERIC_FEATURES:
        df[col] = pd.to_numeric(df[col], errors="coerce")
        df[col] = df[col].replace([np.inf, -np.inf], np.nan)
        if df[col].isna().any():
            median_val = df[col].median()
            df[col] = df[col].fillna(median_val if not np.isnan(median_val) else 0)
        df[col] = df[col].clip(lower=0)

    df["src_port"] = df["src_port"].clip(upper=65535)
    df["dst_port"] = df["dst_port"].clip(upper=65535)

    df["protocol"] = df["protocol"].astype(str).str.upper().str.strip()
    df["protocol"] = df["protocol"].where(df["protocol"].isin(PROTOCOL_MAP.keys()), "OTHER")

    for col in ("src_ip", "dst_ip"):
        df[col] = df[col].fillna("0.0.0.0").map(_safe_ip)

    # Normalise timestamps so date-range filtering works on plain string comparison
    ts = pd.to_datetime(df["timestamp"], errors="coerce")
    ts = ts.ffill().bfill()
    if ts.isna().all():
        ts = pd.Series(pd.Timestamp.now(), index=df.index)
    df["timestamp"] = ts.dt.strftime("%Y-%m-%d %H:%M:%S")

    return df.reset_index(drop=True)


def extract_features(df: pd.DataFrame) -> pd.DataFrame:
    """Cleaned DataFrame -> numeric feature matrix (columns in FEATURE_COLUMNS order)."""
    f = pd.DataFrame(index=df.index)
    f["src_port"] = df["src_port"]
    f["dst_port"] = df["dst_port"]
    f["duration"] = df["duration"]
    f["packet_count"] = df["packet_count"]
    f["bytes_transferred"] = df["bytes_transferred"]
    f["failed_connections"] = df["failed_connections"]
    f["protocol_encoded"] = df["protocol"].map(PROTOCOL_MAP).fillna(3).astype(int)
    f["bytes_per_packet"] = f["bytes_transferred"] / f["packet_count"].replace(0, 1)
    f["packets_per_second"] = f["packet_count"] / f["duration"].clip(lower=0.01)
    f["is_common_port"] = df["dst_port"].isin(COMMON_PORTS).astype(int)
    return f[FEATURE_COLUMNS]
