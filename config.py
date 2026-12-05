"""
config.py
----------
Loads configuration from environment variables (via a local .env file).
NEVER hardcode real credentials here - this file only reads them.
"""

import os
import secrets
from dotenv import load_dotenv

load_dotenv()  # reads variables from a .env file in the project root

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

_secret = os.getenv("SECRET_KEY", "").strip()
if not _secret or _secret in {"change-this-to-a-random-string", "dev-secret-key-change-me"}:
    # No usable key configured: generate a random one for this run only.
    # Sessions (logins) will reset whenever the app restarts - set SECRET_KEY in .env to avoid that.
    _secret = secrets.token_hex(32)
    print("[config] SECRET_KEY not set in .env - using a temporary random key (logins reset on restart).")


class Config:
    # Flask
    SECRET_KEY = _secret
    FLASK_DEBUG = os.getenv("FLASK_DEBUG", "True") == "True"

    # Session / cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "False") == "True"  # set True behind HTTPS

    # MySQL database
    DB_HOST = os.getenv("DB_HOST", "localhost")
    DB_PORT = int(os.getenv("DB_PORT", "3306"))
    DB_USER = os.getenv("DB_USER", "root")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")
    DB_NAME = os.getenv("DB_NAME", "network_anomaly_db")

    # Upload settings (MAX_CONTENT_LENGTH makes Flask reject oversized requests)
    MAX_UPLOAD_SIZE_MB = int(os.getenv("MAX_UPLOAD_SIZE_MB", "10"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    ALLOWED_EXTENSIONS = {"csv"}

    # Local GeoLite2 City database (download it yourself - see README)
    GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", os.path.join(BASE_DIR, "geoip", "GeoLite2-City.mmdb"))

    # Traffic records table
    RECORDS_PER_PAGE = 50
