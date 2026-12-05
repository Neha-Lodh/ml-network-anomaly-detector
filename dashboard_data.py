"""
dashboard_data.py
------------------
Builds everything the dashboard shows as ONE plain-dict (JSON-safe) result, for an optional time range.

The aggregation is done with pandas on the stored rows, so the same code works on MySQL and SQLite
(no database-specific date functions). Time ranges are relative to the NEWEST record in the data
(not "now"), so an upload from last week still fills the charts.
"""
from datetime import timedelta

import numpy as np
import pandas as pd

import database as db

RANGES = {"all": None, "24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
ROW_LIMIT = 100_000
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
COLUMNS = ["record_timestamp", "src_ip", "dst_port", "protocol", "packet_count", "bytes_transferred",
           "failed_connections", "duration", "is_anomaly", "attack_type", "risk_score", "risk_level"]


def _query(sql, params=()):
    conn = db.get_connection()
    cur = db._cursor(conn)
    try:
        db._exec(cur, sql, tuple(params))
        return cur.fetchall()
    finally:
        cur.close()
        conn.close()


def _has_attack_type():
    try:
        _query("SELECT attack_type FROM traffic_records LIMIT 1")
        return True
    except Exception:
        return False


def _fnum(x, nd=1):
    return round(float(x), nd) if pd.notna(x) else 0


def get_dashboard_data(range_key: str = "all") -> dict:
    range_key = range_key if range_key in RANGES else "all"
    has_type = _has_attack_type()
    cols = [c for c in COLUMNS if has_type or c != "attack_type"]

    # --- range cutoff, relative to the newest record ---
    where, params = "", []
    if RANGES[range_key] is not None:
        newest = _query("SELECT MAX(record_timestamp) AS m FROM traffic_records")[0]["m"]
        newest_ts = pd.to_datetime(newest, errors="coerce")
        if pd.notna(newest_ts):
            where = "WHERE record_timestamp >= %s"
            params = [(newest_ts - RANGES[range_key]).strftime("%Y-%m-%d %H:%M:%S")]

    rows = _query(f"SELECT {', '.join(cols)} FROM traffic_records {where} "
                  f"ORDER BY record_timestamp DESC LIMIT {ROW_LIMIT}", params)
    open_alerts = int(_query("SELECT COUNT(*) AS n FROM alerts WHERE status = 'New'")[0]["n"])
    recent = _query("SELECT * FROM alerts ORDER BY created_at DESC, id DESC LIMIT 8")
    recent_alerts = [{
        "src_ip": r["src_ip"], "dst_ip": r["dst_ip"], "dst_port": int(r["dst_port"]), "protocol": r["protocol"],
        "attack_type": r.get("attack_type", "Anomaly"), "risk_score": int(r["risk_score"]),
        "risk_level": r["risk_level"], "status": r["status"], "created_at": str(r["created_at"])[:16],
    } for r in recent]

    out = {"range": range_key, "empty": not rows, "truncated": len(rows) >= ROW_LIMIT,
           "open_alerts": open_alerts, "recent_alerts": recent_alerts, "has_attack_type": has_type}
    if not rows:
        return out

    df = pd.DataFrame(rows)
    df["is_anomaly"] = df["is_anomaly"].astype(int)
    if not has_type:
        df["attack_type"] = np.where(df["is_anomaly"] == 1, "Anomaly", "Normal")
    df["ts"] = pd.to_datetime(df["record_timestamp"], errors="coerce")
    an = df[df["is_anomaly"] == 1]
    total, n_an = len(df), len(an)

    out["kpis"] = {
        "total": total, "anomalies": n_an, "normal": total - n_an,
        "anomaly_rate": round(100 * n_an / total, 1),
        "high_risk": int((an["risk_level"] == "High").sum()),
        "unique_attackers": int(an["src_ip"].nunique()),
        "avg_risk": _fnum(an["risk_score"].mean()) if n_an else 0,
    }

    # --- timeline (hourly if the data spans <= 3 days, else daily) ---
    t = df.dropna(subset=["ts"])
    out["timeline"] = {"labels": [], "total": [], "anomalies": [], "by_type": {}, "bucket": "hour"}
    if len(t):
        span = t["ts"].max() - t["ts"].min()
        hourly = span <= timedelta(days=3)
        freq, fmt = ("h", "%d %b %H:00") if hourly else ("D", "%d %b")
        t = t.assign(bucket=t["ts"].dt.floor(freq))
        idx = pd.date_range(t["bucket"].min(), t["bucket"].max(), freq=freq)
        tot = t.groupby("bucket").size().reindex(idx, fill_value=0)
        ano = t[t["is_anomaly"] == 1].groupby("bucket").size().reindex(idx, fill_value=0)
        out["timeline"] = {"bucket": "hour" if hourly else "day", "labels": [d.strftime(fmt) for d in idx],
                           "total": tot.astype(int).tolist(), "anomalies": ano.astype(int).tolist(), "by_type": {}}
        for k, g in t[t["is_anomaly"] == 1].groupby("attack_type"):
            out["timeline"]["by_type"][k] = g.groupby("bucket").size().reindex(idx, fill_value=0).astype(int).tolist()

    # --- attack-type counts ---
    out["attack_types"] = {k: int(v) for k, v in an["attack_type"].value_counts().items()}

    # --- risk-score histogram (10 bins), normal vs anomaly ---
    edges = list(range(0, 101, 10))
    bins = pd.cut(df["risk_score"], bins=edges[:-1] + [101], right=False, labels=False)   # [0,10) ... [90,101)
    hist = df.assign(b=bins).groupby(["b", "is_anomaly"]).size().unstack(fill_value=0).reindex(range(10), fill_value=0)
    out["risk_hist"] = {"labels": [f"{e}-{e + 9 if e < 90 else 100}" for e in edges[:-1]],
                        "normal": hist.get(0, pd.Series(0, index=range(10))).astype(int).tolist(),
                        "anomaly": hist.get(1, pd.Series(0, index=range(10))).astype(int).tolist()}

    # --- heatmap: anomalies by weekday x hour ---
    grid = [[0] * 24 for _ in range(7)]
    a2 = an.dropna(subset=["ts"])
    for (d, h), n in a2.groupby([a2["ts"].dt.dayofweek, a2["ts"].dt.hour]).size().items():
        grid[int(d)][int(h)] = int(n)
    out["heatmap"] = {"days": DAYS, "grid": grid, "max": max(max(r) for r in grid)}

    # --- top talkers / ports / protocols ---
    tk = df.groupby("src_ip").agg(flows=("src_ip", "size"), anomalies=("is_anomaly", "sum")).sort_values(
        ["flows"], ascending=False).head(10)
    out["top_talkers"] = [{"src_ip": ip, "flows": int(r.flows), "anomalies": int(r.anomalies)} for ip, r in tk.iterrows()]
    pt = an["dst_port"].value_counts().head(10)
    out["top_ports"] = [{"port": int(p), "attacks": int(n)} for p, n in pt.items()]
    pr = df.groupby("protocol").agg(total=("protocol", "size"), anomalies=("is_anomaly", "sum")).sort_values("total", ascending=False)
    out["protocols"] = [{"protocol": p, "total": int(r.total), "anomalies": int(r.anomalies)} for p, r in pr.iterrows()]

    # --- scatter: packets vs bytes (sampled so the browser stays fast) ---
    samp = pd.concat([an.sample(min(len(an), 350), random_state=1),
                      df[df["is_anomaly"] == 0].sample(min(total - n_an, 250), random_state=1)])
    out["scatter"] = {}
    for k, g in samp.groupby("attack_type"):
        out["scatter"][k] = [{"x": max(1, int(a)), "y": max(1, int(b))}
                             for a, b in zip(g["packet_count"], g["bytes_transferred"])]

    # --- radar: average behaviour profile per class, scaled 0-100 against the biggest class ---
    feats = {"Failed conns": "failed_connections", "Packets": "packet_count", "Bytes": "bytes_transferred",
             "Duration": "duration", "Risk score": "risk_score"}
    means = df.groupby("attack_type")[list(feats.values())].mean()
    scaled = (100 * means / means.max().replace(0, 1)).fillna(0)
    out["radar"] = {"labels": list(feats), "datasets": {k: [round(float(v), 1) for v in scaled.loc[k]] for k in scaled.index}}
    return out
