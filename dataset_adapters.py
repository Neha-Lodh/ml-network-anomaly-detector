"""
dataset_adapters.py
--------------------
Loads a LABELLED dataset and converts it to this project's format:
    timestamp, src_ip, dst_ip, src_port, dst_port, protocol, duration,
    packet_count, bytes_transferred, failed_connections, attack_type

Supported formats
  native   - our own CSV with an `attack_type` column (data/labeled_network_traffic.csv)
  cic2017  - CIC-IDS2017 "GeneratedLabelledFlows" CSVs (real captured traffic, from the
             Canadian Institute for Cybersecurity). Download from
             https://www.unb.ca/cic/datasets/ids-2017.html and train with:
                 python train_model.py --data <file.csv> --format cic2017 --max-rows 100000

CIC-IDS2017 notes / approximations (be upfront about these in your report):
  * There is no "failed connections" column in CIC flows. We use `RST Flag Count`
    (TCP resets) as a proxy - failed/refused connections usually end in a RST.
  * Flow Duration is in microseconds; we convert to seconds.
  * Labels are mapped to our classes (see CIC_LABEL_MAP). Web attacks / Bot /
    Infiltration / Heartbleed become "Other Attack".
"""

import numpy as np
import pandas as pd

from preprocessing import REQUIRED_COLUMNS

NORMAL = "Normal"
ALLOWED_LABEL_COLUMN = "attack_type"

CIC_LABEL_MAP = {
    "benign": "Normal",
    "portscan": "Port Scan",
    "ddos": "DoS",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "ftp-patator": "Brute Force",
    "ssh-patator": "Brute Force",
}
CIC_PROTOCOLS = {6: "TCP", 17: "UDP", 1: "ICMP"}


def _norm_cols(df):
    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]
    return df


def load_native(path, max_rows=None):
    df = _norm_cols(pd.read_csv(path, encoding_errors="replace"))
    missing = [c for c in REQUIRED_COLUMNS + [ALLOWED_LABEL_COLUMN] if c not in df.columns]
    if missing:
        raise ValueError(f"Labelled CSV is missing column(s): {', '.join(missing)}")
    df[ALLOWED_LABEL_COLUMN] = df[ALLOWED_LABEL_COLUMN].astype(str).str.strip()
    return _stratified_sample(df, max_rows)


def load_cic2017(path, max_rows=None):
    df = _norm_cols(pd.read_csv(path, encoding_errors="replace", low_memory=False))
    needed = ["source_ip", "destination_ip", "source_port", "destination_port", "protocol",
              "timestamp", "flow_duration", "total_fwd_packets", "total_backward_packets", "label"]
    missing = [c for c in needed if c not in df.columns]
    if missing:
        raise ValueError(
            "This doesn't look like a CIC-IDS2017 'GeneratedLabelledFlows' CSV "
            f"(missing: {', '.join(missing)}). The 'MachineLearningCSV' version has no IP addresses."
        )

    def col(*names, default=0):
        for n in names:
            if n in df.columns:
                return pd.to_numeric(df[n], errors="coerce").fillna(0)
        return pd.Series(default, index=df.index)

    fwd_bytes = col("total_length_of_fwd_packets", "subflow_fwd_bytes")
    bwd_bytes = col("total_length_of_bwd_packets", "subflow_bwd_bytes")

    out = pd.DataFrame({
        "timestamp": df["timestamp"],
        "src_ip": df["source_ip"],
        "dst_ip": df["destination_ip"],
        "src_port": pd.to_numeric(df["source_port"], errors="coerce"),
        "dst_port": pd.to_numeric(df["destination_port"], errors="coerce"),
        "protocol": pd.to_numeric(df["protocol"], errors="coerce").map(CIC_PROTOCOLS).fillna("OTHER"),
        "duration": pd.to_numeric(df["flow_duration"], errors="coerce").clip(lower=0) / 1_000_000.0,
        "packet_count": col("total_fwd_packets") + col("total_backward_packets"),
        "bytes_transferred": fwd_bytes + bwd_bytes,
        "failed_connections": col("rst_flag_count"),
    })

    raw = df["label"].astype(str).str.strip().str.lower()
    # CIC labels sometimes contain odd characters ("Web Attack \x96 Brute Force")
    out[ALLOWED_LABEL_COLUMN] = raw.map(CIC_LABEL_MAP)
    out.loc[out[ALLOWED_LABEL_COLUMN].isna(), ALLOWED_LABEL_COLUMN] = "Other Attack"
    out = out.replace([np.inf, -np.inf], np.nan).dropna(subset=["src_port", "dst_port"])
    return _stratified_sample(out.reset_index(drop=True), max_rows)


def _stratified_sample(df, max_rows):
    """Cap the dataset size but keep every class represented in proportion."""
    if not max_rows or len(df) <= max_rows:
        return df
    frac = max_rows / len(df)
    parts = []
    for _, g in df.groupby(ALLOWED_LABEL_COLUMN):   # plain loop: works the same on every pandas version
        parts.append(g.sample(max(1, int(round(len(g) * frac))), random_state=42))
    return pd.concat(parts).sample(frac=1, random_state=42).reset_index(drop=True)


LOADERS = {"native": load_native, "cic2017": load_cic2017}


def load_labeled(path, fmt="native", max_rows=None):
    if fmt not in LOADERS:
        raise ValueError(f"Unknown format '{fmt}'. Use one of: {', '.join(LOADERS)}")
    return LOADERS[fmt](path, max_rows)
