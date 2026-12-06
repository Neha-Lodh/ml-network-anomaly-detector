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
    # Cloud MySQL services (TiDB Cloud, etc.) require TLS: point DB_SSL_CA at a CA bundle to switch on a verified
    # TLS connection, e.g. /etc/ssl/certs/ca-certificates.crt on Linux. Leave empty for a local MySQL.
    DB_SSL_CA = os.getenv("DB_SSL_CA", "").strip()
    DB_SSL_VERIFY = os.getenv("DB_SSL_VERIFY", "True") == "True"
    DB_CONNECT_TIMEOUT = int(os.getenv("DB_CONNECT_TIMEOUT", "10"))   # serverless databases can take a few seconds to wake up

    # Accounts: "simple" (default) = anyone can register, log in and out, all users are equal, no admin to claim.
    #           "roles"            = admin/analyst roles; first admin created at /setup (or ADMIN_USERNAME/ADMIN_PASSWORD).
    AUTH_MODE = os.getenv("AUTH_MODE", "simple").strip().lower()
    REGISTRATION_CODE = os.getenv("REGISTRATION_CODE", "").strip()          # simple mode: if set, sign-up also needs this code
    ALLOW_WEB_TRAINING = os.getenv("ALLOW_WEB_TRAINING", "False") == "True"  # simple mode: let every logged-in user retrain models
    # behind a reverse proxy (Render sets RENDER=true) use the real client IP, otherwise every visitor looks like one address
    TRUST_PROXY = os.getenv("TRUST_PROXY", "True" if os.getenv("RENDER") else "False") == "True"

    # First-admin handling for deployments (roles mode only)
    SETUP_TOKEN = os.getenv("SETUP_TOKEN", "").strip()          # if set, /setup also asks for this secret
    ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "").strip()    # if both are set, this admin is created at start-up
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")            # when there are no users yet (no public /setup window)

    # Upload settings (MAX_CONTENT_LENGTH makes Flask reject oversized requests)
    MAX_UPLOAD_SIZE_MB = int(os.getenv("MAX_UPLOAD_SIZE_MB", "10"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    ALLOWED_EXTENSIONS = {"csv"}

    # Local GeoLite2 City database (download it yourself - see README)
    GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", os.path.join(BASE_DIR, "geoip", "GeoLite2-City.mmdb"))

    # Traffic records table
    RECORDS_PER_PAGE = 50
