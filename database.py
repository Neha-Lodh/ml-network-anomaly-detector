"""
database.py
------------
All database access for the project lives here.

The app tries MySQL first (using the credentials in your .env file).
If MySQL is not reachable (wrong password, server not running, database
missing and cannot be created), it AUTOMATICALLY falls back to a local
SQLite file (data/anomaly.db) so the app still runs on localhost with
zero setup.

Force a backend with DB_BACKEND in .env:
    DB_BACKEND=auto     (default: MySQL, else SQLite)
    DB_BACKEND=mysql    (MySQL only, error if it fails)
    DB_BACKEND=sqlite   (SQLite only)

IMPORTANT: every query uses parameterized placeholders (%s) - never
raw string formatting - to prevent SQL injection.
"""

import os
import sqlite3
from datetime import datetime

from config import Config

try:
    import mysql.connector
    from mysql.connector import Error as MySQLError
except ImportError:  # mysql connector not installed -> SQLite only
    mysql = None

    class MySQLError(Exception):
        pass

SQLITE_PATH = os.getenv("SQLITE_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "anomaly.db")   # e.g. /var/data/anomaly.db on a Render persistent disk

_backend = None          # "mysql" or "sqlite" (decided once, on first use)
_backend_note = ""       # human-readable reason, shown by /health


# ---------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------

def _mysql_connect(with_db=True):
    kwargs = dict(
        host=Config.DB_HOST,
        port=Config.DB_PORT,
        user=Config.DB_USER,
        password=Config.DB_PASSWORD,
        connection_timeout=Config.DB_CONNECT_TIMEOUT,
    )
    if Config.DB_SSL_CA:                       # verified TLS for cloud databases
        kwargs.update(ssl_ca=Config.DB_SSL_CA, ssl_disabled=False,
                      ssl_verify_cert=Config.DB_SSL_VERIFY, ssl_verify_identity=Config.DB_SSL_VERIFY)
    if with_db:
        kwargs["database"] = Config.DB_NAME
    return mysql.connector.connect(**kwargs)


def _create_mysql_schema():
    """Create the database + tables in MySQL if they don't exist yet."""
    conn = _mysql_connect(with_db=False)
    cur = conn.cursor()
    cur.execute(
        f"CREATE DATABASE IF NOT EXISTS `{Config.DB_NAME}` "
        "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
    )
    cur.execute(f"USE `{Config.DB_NAME}`")
    cur.execute("""
        CREATE TABLE IF NOT EXISTS traffic_records (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            upload_batch_id VARCHAR(64) NOT NULL,
            record_timestamp VARCHAR(64) NULL,
            src_ip VARCHAR(45) NOT NULL,
            dst_ip VARCHAR(45) NOT NULL,
            src_port INT NOT NULL,
            dst_port INT NOT NULL,
            protocol VARCHAR(10) NOT NULL,
            duration FLOAT NOT NULL,
            packet_count INT NOT NULL,
            bytes_transferred BIGINT NOT NULL,
            failed_connections INT NOT NULL DEFAULT 0,
            is_anomaly TINYINT(1) NOT NULL DEFAULT 0,
            attack_type VARCHAR(30) NOT NULL DEFAULT 'Normal',
            risk_score INT NOT NULL DEFAULT 0,
            risk_level VARCHAR(10) NOT NULL DEFAULT 'Low',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX idx_batch (upload_batch_id),
            INDEX idx_created_at (created_at),
            INDEX idx_risk_level (risk_level),
            INDEX idx_src_ip (src_ip),
            INDEX idx_record_ts (record_timestamp)
        ) ENGINE=InnoDB
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id BIGINT AUTO_INCREMENT PRIMARY KEY,
            traffic_record_id BIGINT NOT NULL,
            upload_batch_id VARCHAR(64) NOT NULL,
            src_ip VARCHAR(45) NOT NULL,
            dst_ip VARCHAR(45) NOT NULL,
            dst_port INT NOT NULL,
            protocol VARCHAR(10) NOT NULL,
            attack_type VARCHAR(30) NOT NULL DEFAULT 'Unknown Anomaly',
            risk_score INT NOT NULL,
            risk_level VARCHAR(10) NOT NULL,
            explanation VARCHAR(500) NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'New',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            CONSTRAINT fk_alert_traffic FOREIGN KEY (traffic_record_id)
                REFERENCES traffic_records(id) ON DELETE CASCADE,
            INDEX idx_alert_batch (upload_batch_id),
            INDEX idx_alert_risk (risk_level)
        ) ENGINE=InnoDB
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            username VARCHAR(50) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            role VARCHAR(10) NOT NULL DEFAULT 'analyst',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB
    """)
    # upgrade databases created by the previous version of the project
    for table, default in (("traffic_records", "Normal"), ("alerts", "Unknown Anomaly")):
        cur.execute(f"SHOW COLUMNS FROM {table} LIKE 'attack_type'")
        if not cur.fetchall():
            cur.execute(f"ALTER TABLE {table} ADD COLUMN attack_type VARCHAR(30) NOT NULL DEFAULT '{default}'")
    conn.commit()
    cur.close()
    conn.close()


def _init_sqlite():
    os.makedirs(os.path.dirname(SQLITE_PATH), exist_ok=True)
    conn = sqlite3.connect(SQLITE_PATH)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS traffic_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            upload_batch_id TEXT NOT NULL,
            record_timestamp TEXT,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            src_port INTEGER NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            duration REAL NOT NULL,
            packet_count INTEGER NOT NULL,
            bytes_transferred INTEGER NOT NULL,
            failed_connections INTEGER NOT NULL DEFAULT 0,
            is_anomaly INTEGER NOT NULL DEFAULT 0,
            attack_type TEXT NOT NULL DEFAULT 'Normal',
            risk_score INTEGER NOT NULL DEFAULT 0,
            risk_level TEXT NOT NULL DEFAULT 'Low',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_batch ON traffic_records(upload_batch_id);
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            traffic_record_id INTEGER NOT NULL,
            upload_batch_id TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dst_ip TEXT NOT NULL,
            dst_port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            attack_type TEXT NOT NULL DEFAULT 'Unknown Anomaly',
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            explanation TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'New',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (traffic_record_id) REFERENCES traffic_records(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_alert_batch ON alerts(upload_batch_id);
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'analyst',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    # upgrade databases created by the previous version of the project
    for table, default in (("traffic_records", "Normal"), ("alerts", "Unknown Anomaly")):
        cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
        if "attack_type" not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN attack_type TEXT NOT NULL DEFAULT '{default}'")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_src_ip ON traffic_records(src_ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_record_ts ON traffic_records(record_timestamp)")
    conn.commit()
    conn.close()


def _decide_backend():
    """Pick MySQL or SQLite once, the first time the database is used."""
    global _backend, _backend_note
    if _backend:
        return _backend

    wanted = os.getenv("DB_BACKEND", "auto").strip().lower()

    if wanted != "sqlite" and mysql is not None:
        try:
            _create_mysql_schema()
            _mysql_connect().close()
            _backend, _backend_note = "mysql", "Connected to MySQL successfully."
            return _backend
        except Exception as e:
            if wanted == "mysql":
                raise
            print(f"[database] MySQL unavailable ({e}). Falling back to SQLite: {SQLITE_PATH}")
            _backend_note = f"MySQL unavailable ({e}). Using local SQLite database."
    elif wanted == "mysql":
        raise RuntimeError("mysql-connector-python is not installed.")
    else:
        _backend_note = "Using local SQLite database."

    _init_sqlite()
    _backend = "sqlite"
    return _backend


# ---------------------------------------------------------------
# Connection helpers (same interface for both backends)
# ---------------------------------------------------------------

def get_connection():
    if _decide_backend() == "mysql":
        return _mysql_connect()
    conn = sqlite3.connect(SQLITE_PATH)
    conn.row_factory = lambda cur, row: {d[0]: row[i] for i, d in enumerate(cur.description)}
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _cursor(conn):
    if _backend == "mysql":
        return conn.cursor(dictionary=True)
    return conn.cursor()


def _sql(query):
    """Our queries are written with %s placeholders; SQLite needs ?"""
    return query if _backend == "mysql" else query.replace("%s", "?")


def _exec(cur, query, params=()):
    cur.execute(_sql(query), params)


def test_connection():
    """Used by /health to report which database is in use."""
    try:
        conn = get_connection()
        conn.close()
        return True, f"[{_backend}] {_backend_note}"
    except Exception as e:
        return False, str(e)


# ---------------------------------------------------------------
# INSERT: traffic records + alerts (called after each CSV upload)
# ---------------------------------------------------------------

def insert_traffic_and_alerts(results_df, batch_id: str):
    conn = get_connection()
    cursor = _cursor(conn)

    traffic_insert_sql = """
        INSERT INTO traffic_records
            (upload_batch_id, record_timestamp, src_ip, dst_ip, src_port,
             dst_port, protocol, duration, packet_count, bytes_transferred,
             failed_connections, is_anomaly, attack_type, risk_score, risk_level)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """

    alert_insert_sql = """
        INSERT INTO alerts
            (traffic_record_id, upload_batch_id, src_ip, dst_ip, dst_port,
             protocol, attack_type, risk_score, risk_level, explanation, status)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    """

    try:
        for _, row in results_df.iterrows():
            _exec(
                cursor,
                traffic_insert_sql,
                (
                    batch_id,
                    str(row.get("timestamp", "")),
                    str(row["src_ip"]),
                    str(row["dst_ip"]),
                    int(row["src_port"]),
                    int(row["dst_port"]),
                    str(row["protocol"]),
                    float(row["duration"]),
                    int(row["packet_count"]),
                    int(row["bytes_transferred"]),
                    int(row["failed_connections"]),
                    int(bool(row["is_anomaly"])),
                    str(row["attack_type"]),
                    int(row["risk_score"]),
                    str(row["risk_level"]),
                ),
            )
            traffic_record_id = cursor.lastrowid

            if row["is_anomaly"]:
                _exec(
                    cursor,
                    alert_insert_sql,
                    (
                        traffic_record_id,
                        batch_id,
                        str(row["src_ip"]),
                        str(row["dst_ip"]),
                        int(row["dst_port"]),
                        str(row["protocol"]),
                        str(row["attack_type"]),
                        int(row["risk_score"]),
                        str(row["risk_level"]),
                        str(row["explanation"])[:500],
                        "New",
                    ),
                )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()


# ---------------------------------------------------------------
# READ: dashboard statistics
# ---------------------------------------------------------------

def get_dashboard_stats():
    conn = get_connection()
    cursor = _cursor(conn)

    stats = {}

    _exec(cursor, "SELECT COUNT(*) AS total FROM traffic_records")
    stats["total_traffic"] = cursor.fetchone()["total"]

    _exec(cursor, "SELECT COUNT(*) AS total FROM traffic_records WHERE is_anomaly = 1")
    stats["total_anomalies"] = cursor.fetchone()["total"]

    stats["total_normal"] = stats["total_traffic"] - stats["total_anomalies"]

    if stats["total_traffic"] > 0:
        stats["anomaly_percentage"] = round(
            (stats["total_anomalies"] / stats["total_traffic"]) * 100, 2
        )
    else:
        stats["anomaly_percentage"] = 0.0

    _exec(cursor,
        """SELECT risk_level, COUNT(*) AS count
           FROM traffic_records GROUP BY risk_level""")
    risk_dist = {"Low": 0, "Medium": 0, "High": 0}
    for r in cursor.fetchall():
        risk_dist[r["risk_level"]] = r["count"]
    stats["risk_distribution"] = risk_dist

    _exec(cursor,
        """SELECT protocol, COUNT(*) AS count
           FROM traffic_records GROUP BY protocol""")
    stats["protocol_distribution"] = {r["protocol"]: r["count"] for r in cursor.fetchall()}

    _exec(cursor,
        """SELECT upload_batch_id,
                  COUNT(*) AS total,
                  SUM(is_anomaly) AS anomalies,
                  MIN(created_at) AS created_at
           FROM traffic_records
           GROUP BY upload_batch_id
           ORDER BY MIN(created_at) DESC
           LIMIT 15""")
    activity_rows = cursor.fetchall()
    activity_rows.reverse()
    stats["traffic_activity"] = activity_rows

    # --- protocol breakdown: normal vs anomaly per protocol (stacked bar) ---
    _exec(cursor,
        """SELECT protocol, COUNT(*) AS total, SUM(is_anomaly) AS anomalies
           FROM traffic_records GROUP BY protocol ORDER BY total DESC""")
    stats["protocol_breakdown"] = [
        {"protocol": r["protocol"], "total": int(r["total"]), "anomalies": int(r["anomalies"] or 0)}
        for r in cursor.fetchall()
    ]

    # --- top talkers: source IPs with the most flows ---
    _exec(cursor,
        """SELECT src_ip, COUNT(*) AS flows, SUM(is_anomaly) AS anomalies,
                  SUM(bytes_transferred) AS total_bytes
           FROM traffic_records GROUP BY src_ip
           ORDER BY flows DESC, src_ip LIMIT 10""")
    stats["top_talkers"] = [
        {"src_ip": r["src_ip"], "flows": int(r["flows"]), "anomalies": int(r["anomalies"] or 0),
         "total_bytes": int(r["total_bytes"] or 0)}
        for r in cursor.fetchall()
    ]

    # --- top attacked ports: destination ports hit by anomalous traffic ---
    _exec(cursor,
        """SELECT dst_port, COUNT(*) AS attacks FROM traffic_records
           WHERE is_anomaly = 1 GROUP BY dst_port
           ORDER BY attacks DESC, dst_port LIMIT 10""")
    stats["top_attacked_ports"] = [
        {"dst_port": int(r["dst_port"]), "attacks": int(r["attacks"])} for r in cursor.fetchall()
    ]

    # --- attack-type distribution (anomalies only) ---
    _exec(cursor,
        """SELECT attack_type, COUNT(*) AS count FROM traffic_records
           WHERE is_anomaly = 1 GROUP BY attack_type ORDER BY count DESC""")
    stats["attack_types"] = {r["attack_type"]: int(r["count"]) for r in cursor.fetchall()}

    cursor.close()
    conn.close()
    return stats


def get_recent_alerts(limit: int = 10):
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, "SELECT * FROM alerts ORDER BY created_at DESC, id DESC LIMIT %s", (limit,))
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows


def get_all_alerts(risk_level_filter=None, limit=200):
    conn = get_connection()
    cursor = _cursor(conn)
    if risk_level_filter and risk_level_filter != "All":
        _exec(cursor,
            """SELECT * FROM alerts WHERE risk_level = %s
               ORDER BY created_at DESC, id DESC LIMIT %s""",
            (risk_level_filter, limit))
    else:
        _exec(cursor, "SELECT * FROM alerts ORDER BY created_at DESC, id DESC LIMIT %s", (limit,))
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows


def get_traffic_records(limit: int = 100, batch_id: str = None):
    conn = get_connection()
    cursor = _cursor(conn)
    if batch_id:
        _exec(cursor,
            """SELECT * FROM traffic_records WHERE upload_batch_id = %s
               ORDER BY created_at DESC LIMIT %s""",
            (batch_id, limit))
    else:
        _exec(cursor, "SELECT * FROM traffic_records ORDER BY created_at DESC LIMIT %s", (limit,))
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows


def update_alert_status(alert_id: int, new_status: str):
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, "UPDATE alerts SET status = %s WHERE id = %s", (new_status, alert_id))
    conn.commit()
    cursor.close()
    conn.close()


# ---------------------------------------------------------------
# SEARCH / FILTER / SORT the traffic table
# ---------------------------------------------------------------

# Only these keys can be sorted on. The value is the real column name, taken from
# this whitelist - user input is NEVER pasted into the SQL (prevents SQL injection).
SORT_COLUMNS = {
    "time": "record_timestamp",
    "src_ip": "src_ip",
    "dst_ip": "dst_ip",
    "dst_port": "dst_port",
    "protocol": "protocol",
    "packets": "packet_count",
    "bytes": "bytes_transferred",
    "failed": "failed_connections",
    "attack": "attack_type",
    "risk": "risk_score",
}


def _like_pattern(text: str) -> str:
    """Escape LIKE wildcards in user input so '%' and '_' are matched literally."""
    text = text.replace("!", "!!").replace("%", "!%").replace("_", "!_")
    return f"%{text}%"


def search_traffic_records(filters: dict, sort: str = "time", order: str = "desc",
                           page: int = 1, per_page: int = 50):
    """
    filters (all optional): q (IP substring, src or dst), protocol, risk_level,
    attack_type, status ('anomaly'/'normal'), date_from / date_to ('YYYY-MM-DD'), batch.
    Returns (rows, total_matching_rows).
    """
    where, params = [], []

    q = (filters.get("q") or "").strip()
    if q:
        where.append("(src_ip LIKE %s ESCAPE '!' OR dst_ip LIKE %s ESCAPE '!')")
        params += [_like_pattern(q), _like_pattern(q)]
    if filters.get("protocol"):
        where.append("protocol = %s")
        params.append(filters["protocol"])
    if filters.get("risk_level"):
        where.append("risk_level = %s")
        params.append(filters["risk_level"])
    if filters.get("attack_type"):
        where.append("attack_type = %s")
        params.append(filters["attack_type"])
    if filters.get("status") == "anomaly":
        where.append("is_anomaly = 1")
    elif filters.get("status") == "normal":
        where.append("is_anomaly = 0")
    if filters.get("batch"):
        where.append("upload_batch_id = %s")
        params.append(filters["batch"])
    # timestamps are stored as 'YYYY-MM-DD HH:MM:SS', so plain string comparison is correct
    if filters.get("date_from"):
        where.append("record_timestamp >= %s")
        params.append(filters["date_from"] + " 00:00:00")
    if filters.get("date_to"):
        where.append("record_timestamp <= %s")
        params.append(filters["date_to"] + " 23:59:59")

    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    sort_col = SORT_COLUMNS.get(sort, "record_timestamp")
    direction = "ASC" if str(order).lower() == "asc" else "DESC"
    per_page = max(1, min(int(per_page), 200))
    offset = (max(1, int(page)) - 1) * per_page

    conn = get_connection()
    cursor = _cursor(conn)
    try:
        _exec(cursor, f"SELECT COUNT(*) AS n FROM traffic_records {where_sql}", tuple(params))
        total = int(cursor.fetchone()["n"])
        _exec(cursor,
              f"SELECT * FROM traffic_records {where_sql} "
              f"ORDER BY {sort_col} {direction}, id DESC LIMIT %s OFFSET %s",
              tuple(params) + (per_page, offset))
        rows = cursor.fetchall()
    finally:
        cursor.close()
        conn.close()
    return rows, total


def get_filter_options():
    """Distinct values for the filter drop-downs."""
    conn = get_connection()
    cursor = _cursor(conn)
    opts = {}
    for key, col in (("protocols", "protocol"), ("attack_types", "attack_type")):
        _exec(cursor, f"SELECT DISTINCT {col} AS v FROM traffic_records ORDER BY {col}")
        opts[key] = [r["v"] for r in cursor.fetchall()]
    cursor.close()
    conn.close()
    return opts


# ---------------------------------------------------------------
# GEO-IP: anomalous source IPs (location lookup happens in geoip_lookup.py)
# ---------------------------------------------------------------

def get_anomalous_source_ips(limit: int = 2000):
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor,
        """SELECT src_ip, attack_type, COUNT(*) AS c, MAX(risk_score) AS mx
           FROM traffic_records WHERE is_anomaly = 1
           GROUP BY src_ip, attack_type""")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()

    by_ip = {}
    for r in rows:
        e = by_ip.setdefault(r["src_ip"], {"src_ip": r["src_ip"], "events": 0, "max_risk": 0, "types": {}})
        e["events"] += int(r["c"])
        e["max_risk"] = max(e["max_risk"], int(r["mx"] or 0))
        e["types"][r["attack_type"]] = e["types"].get(r["attack_type"], 0) + int(r["c"])
    return sorted(by_ip.values(), key=lambda e: -e["events"])[:limit]


# ---------------------------------------------------------------
# USERS (Flask-Login accounts)
# ---------------------------------------------------------------

def count_users() -> int:
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, "SELECT COUNT(*) AS n FROM users")
    n = int(cursor.fetchone()["n"])
    cursor.close()
    conn.close()
    return n


def username_taken(username: str) -> bool:
    """Case-insensitive check, so 'Neha' and 'neha' can't both exist (MySQL and SQLite compare differently)."""
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, "SELECT 1 AS x FROM users WHERE LOWER(username) = %s", (username.lower(),))
    found = cursor.fetchone() is not None
    cursor.close()
    conn.close()
    return found


def _fetch_user(where_sql, params):
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, f"SELECT id, username, password_hash, role, created_at FROM users WHERE {where_sql}", params)
    row = cursor.fetchone()
    cursor.close()
    conn.close()
    return row


def get_user_by_id(user_id):
    return _fetch_user("id = %s", (int(user_id),))


def get_user_by_username(username: str):
    return _fetch_user("username = %s", (username,))


def create_user(username: str, password_hash: str, role: str):
    """Returns the new id, or raises ValueError if the username is already taken."""
    if get_user_by_username(username):
        raise ValueError("That username is already taken.")
    conn = get_connection()
    cursor = _cursor(conn)
    try:
        _exec(cursor, "INSERT INTO users (username, password_hash, role) VALUES (%s, %s, %s)",
              (username, password_hash, role))
        new_id = cursor.lastrowid
        conn.commit()
    except Exception as e:
        conn.rollback()
        if "unique" in str(e).lower() or "duplicate" in str(e).lower():
            raise ValueError("That username is already taken.")
        raise
    finally:
        cursor.close()
        conn.close()
    return new_id


def list_users():
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, "SELECT id, username, role, created_at FROM users ORDER BY id")
    rows = cursor.fetchall()
    cursor.close()
    conn.close()
    return rows


def update_user_password(user_id: int, password_hash: str):
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, "UPDATE users SET password_hash = %s WHERE id = %s", (password_hash, int(user_id)))
    conn.commit()
    cursor.close()
    conn.close()


def delete_user(user_id: int):
    conn = get_connection()
    cursor = _cursor(conn)
    _exec(cursor, "DELETE FROM users WHERE id = %s", (int(user_id),))
    conn.commit()
    cursor.close()
    conn.close()
