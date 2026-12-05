# Deploying on Render - fixing the three free-tier problems

Render's **free web service has a throw-away disk**: anything written while the app runs (the SQLite database, your user
accounts, uploads) is lost on every restart, redeploy and spin-down. Files created during the **build** survive. That is
why the models and the GeoLite2 file are produced in the build step, while data needs an outside database.

## Settings on Render (Service -> Settings)

| Setting | Value |
|---|---|
| Build Command | `bash render_build.sh` |
| Start Command | `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --timeout 120` |

`render_build.sh` installs the requirements, downloads the GeoLite2 file (if you give it MaxMind credentials) and trains the models.

## Problem 1 - data disappears on restart  ->  use an outside MySQL database

This app speaks MySQL. Free options change often; as of December 2026 I checked:
- **Aiven free MySQL: not an option** - new free MySQL services were closed on 6 Nov 2026 and existing ones shut down on 21 Dec 2026.
- **Render Postgres (free): not usable** - the app doesn't support PostgreSQL, and free Render databases expire after 30 days.
- **TiDB Cloud Starter (MySQL-compatible): has a free monthly quota** (about 5 GiB of row storage and 50M request units
  at the time of writing). When the quota is used up it refuses new connections until the next month. It requires a TLS
  connection and uses port **4000**.
- **Paid:** a Render paid web service with a *persistent disk* (set `SQLITE_PATH=/var/data/anomaly.db`, disk mounted at
  `/var/data`), or any managed MySQL (DigitalOcean, AWS RDS, etc.).

### TiDB Cloud Starter steps
1. Sign up at tidbcloud.com -> **Create** a **Starter** instance, **MySQL-compatible**.
2. Open **Connect**, generate a password, and note the host, port (4000), user (it looks like `abc123.root`) and password.
3. On Render -> **Environment**, add:

| Variable | Value |
|---|---|
| `DB_BACKEND` | `mysql` (the app then fails loudly instead of silently using a throw-away SQLite file) |
| `DB_HOST` | the host shown in TiDB Cloud |
| `DB_PORT` | `4000` |
| `DB_USER` | the full user name, including the prefix |
| `DB_PASSWORD` | the password |
| `DB_NAME` | `test` (or another database your user may use; the app creates its tables there) |
| `DB_SSL_CA` | `/etc/ssl/certs/ca-certificates.crt` |

The app creates its tables on first start. If the first request is slow, the instance was waking up (`DB_CONNECT_TIMEOUT` is 10 s).

> Honest note: the MySQL code path (and TiDB specifically) is **not tested by me** - I could only run SQLite in my test
> environment. The SQL is plain MySQL, so it should work, but if the first deploy shows a database error, send me the log line.

## Problem 2 - anyone can claim the admin account  ->  pick ONE of these

**A. Create the admin from environment variables (recommended).** Set on Render:
`ADMIN_USERNAME` and `ADMIN_PASSWORD` (10+ characters). If there are no users at start-up the app creates this admin, so
the public `/setup` page never opens. It does nothing once any user exists, so with a real database it runs only once.

**B. Keep `/setup` but protect it.** Set `SETUP_TOKEN` to a long random string. The setup form then asks for it, and only
someone who knows it can create the first account.

Also set `SECRET_KEY` (long random), `FLASK_DEBUG=False`, `SESSION_COOKIE_SECURE=True`.

## Problem 3 - no Geo Map  ->  download the database during the build

1. Create a free MaxMind account, then **Manage License Keys** -> generate a key. Note your **Account ID**.
2. On Render -> **Environment** add `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY`.
3. Redeploy. The build log should say `[geolite2] saved .../geoip/GeoLite2-City.mmdb`.

The key is only used during the build, is sent only to MaxMind, and the file stays out of git (MaxMind's licence forbids
redistributing it). If the credentials are missing or wrong the build still succeeds and the Geo Map page shows setup help.
Add `geoip2` to the requirements (already in `requirements.txt`).

## Checklist after deploying
- Open the site -> you can log in with your `ADMIN_USERNAME` / `ADMIN_PASSWORD` (or create the admin with the setup token).
- Upload `data/sample_network_traffic.csv`, then restart the service from Render: your data and login should still be there.
  (If they vanished, the app is still on SQLite - check `DB_BACKEND=mysql` and the `DB_*` values.)
- Open **Geo Map**: circles appear once the GeoLite2 download worked.
- A free web service sleeps after 15 minutes without visitors; the first request afterwards takes about a minute.
