# 🛡️ ML-Based Network Anomaly Detector
<p align="center">
  <img src="static/img/logo.png" alt="ML Network Anomaly Detector" width="480">
</p>
A beginner-friendly, **final-year cybersecurity project** that uses Machine
Learning to analyze network traffic logs, detect suspicious/anomalous
activity, and present the results in a clean, dark-themed Flask web
dashboard.

> ⚠️ **Scope & ethics:** This is a *defensive, educational* project. It only
> analyzes traffic **data you already have** (CSV logs). It does **not**
> scan networks, exploit systems, capture live traffic, or contain any
> attack/malware code. The sample dataset is 100% synthetic.

---

## 1. What this project does

1. You upload a CSV file of network traffic records.
2. The app **validates and cleans** the data (removes duplicates, fixes
   missing/invalid values).
3. It extracts features (ports, protocol, duration, packet count, bytes
   transferred, failed connections).
4. Three ML models analyze each record:
   - **Isolation Forest** (unsupervised) — flags statistical outliers.
   - **Random Forest (binary)** — predicts the probability of an attack.
   - **Random Forest (multi-class)** — names the **attack type**
     (Port Scan, DoS, Brute Force, Data Exfiltration; or "Unknown Anomaly").
5. Outputs are combined into a **0–100 risk score**, mapped to
   **Low / Medium / High**, with a plain-English explanation.
6. Results are stored in **MySQL** (or SQLite) and shown on the **Dashboard**
   (top talkers, top attacked ports, protocol breakdown, attack types),
   the searchable **Traffic** table, **Alerts**, a **Geo Map** and an
   **Evaluation** page (precision / recall / F1 / confusion matrix / ROC).
7. Everything is behind **login** with **Admin** and **Analyst** roles.

---

## 2. Tech stack

| Layer          | Technology |
|----------------|------------|
| Backend        | Python, Flask, Flask-Login |
| ML             | scikit-learn (Isolation Forest, Random Forest), pandas, NumPy, joblib |
| Frontend       | HTML, CSS, JavaScript, Chart.js, Leaflet (map) |
| Geo-IP         | MaxMind GeoLite2 City (local `.mmdb`) via `geoip2` |
| Database       | MySQL (parameterized queries via `mysql-connector-python`) |
| Config/secrets | `python-dotenv` + `.env` |

---

## 3. Project structure

```
ml_network_anomaly_detector/
├── app.py                  # Flask routes
├── auth.py                 # Flask-Login, roles, CSRF, user management routes
├── config.py               # Settings from .env
├── database.py             # All SQL (parameterized): traffic, alerts, search, users
├── preprocessing.py        # Cleaning + feature extraction
├── dataset_adapters.py     # Labelled-dataset loaders (native CSV, CIC-IDS2017)
├── train_model.py          # Trains + EVALUATES models, writes models/metrics.json
├── ml_predict.py           # Predictions incl. attack-type classification
├── risk_scoring.py         # 0-100 score, level, explanation
├── geoip_lookup.py         # Offline IP -> location (GeoLite2)
├── manage_users.py         # CLI account recovery
├── schema.sql  requirements.txt  .env.example
├── data/
│   ├── generate_labeled_data.py     # synthetic LABELLED dataset generator
│   ├── labeled_network_traffic.csv  # training data (has attack_type column)
│   ├── generate_sample_data.py      # unlabelled demo file for uploads
│   └── sample_network_traffic.csv
├── geoip/                  # put GeoLite2-City.mmdb here
├── models/                 # .pkl files + metrics.json (created by training)
├── templates/              # base, login, setup, users, dashboard, traffic_analysis,
│                           # traffic_records, alerts, geo_map, evaluation, ml_model, ...
├── static/  (css/style.css, js/dashboard.js, geo_map.js, evaluation.js)
├── tests/test_app.py       # integration tests
└── uploads/                # temporary uploaded CSVs (deleted after analysis)
```

---

## 4. Prerequisites

- Python 3.10+ installed
- MySQL Server 8.x installed and running (MariaDB also works)
- `pip` and `git` installed

---

## 5. Installation (step-by-step)

Open **Command Prompt / Terminal** in the project folder.

### Step 1 — Create and activate a virtual environment

```cmd
python -m venv venv
venv\Scripts\activate          (Windows)
source venv/bin/activate       (macOS/Linux)
```

### Step 2 — Install dependencies

```cmd
pip install -r requirements.txt
```

### Step 3 — Set up the database

Log into MySQL and run the schema file:

```cmd
mysql -u root -p < schema.sql
```

This creates a database called `network_anomaly_db` with two tables:
`traffic_records` and `alerts`.

### Step 4 — Configure environment variables

Copy the example file and fill in your real MySQL password:

```cmd
copy .env.example .env        (Windows)
cp .env.example .env          (macOS/Linux)
```

Edit `.env` (use a long random `SECRET_KEY`; generate one with
`python -c "import secrets; print(secrets.token_hex(32))"`):

```
SECRET_KEY=some-random-string
FLASK_DEBUG=True
DB_HOST=localhost
DB_PORT=3306
DB_USER=root
DB_PASSWORD=your_actual_mysql_password
DB_NAME=network_anomaly_db
MAX_UPLOAD_SIZE_MB=10
```

**Never commit your real `.env` file** — it's already listed in `.gitignore`.

### Step 5 — (Optional) Regenerate the datasets

```cmd
python data/generate_labeled_data.py     # labelled training set
python data/generate_sample_data.py      # unlabelled demo file for uploads
```

### Step 6 — Train the ML models (optional)

```cmd
python train_model.py
```

If you skip this, `python app.py` trains automatically on first start. The
output ends with the held-out test scores; the same numbers appear on the
**Evaluation** page. Admins can also retrain from the **ML Model** page.

### Step 7 — Run the Flask app

```cmd
python app.py
```

Open **http://127.0.0.1:5000**. On first run you are sent to **/setup** to
create the admin account (the page disappears once any user exists).

### Step 8 — Test it

1. Log in, then go to **Analyze** → upload `data/sample_network_traffic.csv`.
2. See detected **attack types**, risk scores and explanations.
3. **Traffic** → search by IP, filter by protocol / risk / attack type / date, click headers to sort.
4. **Dashboard** → top talkers, top attacked ports, protocol breakdown, attack types.
5. **Evaluation** → metrics; **Geo Map** → needs the GeoLite2 file (next section).
6. Run the tests: `python -m unittest discover -s tests -v`

---

## 5a. Login and roles

| Ability | Analyst | Admin |
|---|:-:|:-:|
| View all pages, upload & analyse CSVs, update alert status | ✅ | ✅ |
| Retrain models (`/ml-model/train`) | ❌ (403) | ✅ |
| Create / delete users, reset passwords (`/users`) | ❌ (403) | ✅ |

Security measures: salted password hashes (werkzeug), minimum 10-character
passwords, login throttling (5 failures / 5 min), CSRF token on every POST,
safe `next=` redirects, HttpOnly + SameSite cookies, uploads saved under random
names (the client filename is never used), upload size limit, IPs validated
before storage. Forgot the admin password? `python manage_users.py reset <name>`.
For production, serve over HTTPS and set `SESSION_COOKIE_SECURE=True`.

## 5b. Geo-IP map

Lookups are **offline** (no IP ever leaves your machine):

1. `pip install geoip2` (already in `requirements.txt`)
2. Create a free MaxMind account, download **GeoLite2 City**, extract `GeoLite2-City.mmdb`.
3. Put it in `geoip/` (or set `GEOIP_DB_PATH` in `.env`).

Only **public** source IPs of anomalous flows are plotted; private ranges
(10.x, 172.16–31.x, 192.168.x) have no location. The map tiles and Leaflet load
from the internet in your browser. Without the database, the page shows setup help.

## 5c. Evaluation and datasets

`train_model.py` splits the labelled data 80/20 (stratified), fits the scaler
and models on the **training** part only, and reports on the **test** part:
accuracy, precision, recall, F1, ROC-AUC, confusion matrix, per-class scores and
feature importance (saved to `models/metrics.json`).

The bundled `data/labeled_network_traffic.csv` is **synthetic** (labels come from
the generator, with deliberate class overlap). The Evaluation page says so.
For results you can quote, train on real labelled traffic, e.g. **CIC-IDS2017**
(download the *GeneratedLabelledFlows* CSVs from the Canadian Institute for
Cybersecurity):

```cmd
python train_model.py --data Friday-WorkingHours.csv --format cic2017 --max-rows 100000
```

CIC-IDS2017 has no "failed connections" field, so `RST Flag Count` is used as a
proxy; web attacks / bots / infiltration are grouped as "Other Attack".

---

## 6. Database setup details

`schema.sql` creates:

- **`users`** — login accounts (`admin` / `analyst`), password hashes only
- **`traffic_records`** — every analyzed row (raw fields + prediction results + `attack_type`)
- **`alerts`** — one row per detected anomaly, linked to `traffic_records`
  via a foreign key, with an `attack_type` and a `status` column (`New` / `Reviewed` / `Resolved`)

All queries in `database.py` use **parameterized placeholders (`%s`)** —
never string formatting — to prevent SQL injection. The table sort column comes
from a fixed whitelist, and `%` / `_` typed in the IP search are escaped.
Databases from the previous version are upgraded automatically (new columns added).

To reset the database at any time:

```sql
DROP DATABASE network_anomaly_db;
SOURCE schema.sql;
```

---

## 7. How the risk score works (for your viva)

```
risk_score = round( (0.6 × Isolation_Forest_anomaly_likelihood
                    + 0.4 × Random_Forest_anomaly_probability) × 100 )

risk_level:
    0–39   -> Low
    40–69  -> Medium
    70–100 -> High
```

The explanation text is generated by simple rule checks (high failed
connections, high packet count, large byte volume, very short duration,
uncommon destination port) — this is separate from the ML model itself,
just to make the output human-readable.

---

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `Access denied for user` | Check `DB_USER` / `DB_PASSWORD` in `.env`. The app now auto-falls back to a local SQLite database (`data/anomaly.db`), so it still runs. Set `DB_BACKEND=sqlite` to skip MySQL entirely, or `DB_BACKEND=mysql` to require it. |
| `Unknown database 'network_anomaly_db'` | Run `mysql -u root -p < schema.sql` |
| `ML models not found` | Start with `python app.py` (auto-trains) or run `python train_model.py` |
| `ModuleNotFoundError: flask_login` / `geoip2` | `pip install -r requirements.txt` |
| Geo Map says database not found | Follow *5b. Geo-IP map* |
| Map is empty | Your traffic only has private IPs; upload data with public source IPs |
| Logged out after every restart | Set a fixed `SECRET_KEY` in `.env` |
| Dashboard shows "Could not load dashboard data" | MySQL isn't running, or `.env` is misconfigured |
| CSV upload fails validation | Make sure your CSV has all required columns (see Traffic Analysis page) |

---

## 9. Git / GitHub upload commands

```cmd
git init
git add .
git commit -m "Initial commit: ML-Based Network Anomaly Detector"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo-name>.git
git push -u origin main
```

Double-check `.env` is **not** tracked before pushing:

```cmd
git status
```

(If `.env` appears, run `git rm --cached .env` before committing.)

---

## 10. Possible future improvements (mention in viva if asked)

- Per-source-IP behavioural features (distinct ports per IP per time window)
- SHAP explanations instead of rule-based text
- Real-time capture (e.g. `scapy`) instead of CSV upload
- Email/Telegram notifications for High-risk alerts
- More models (XGBoost, LSTM) and a model-version history
- CSV/PDF export, audit log, Docker packaging

## 11. License / Disclaimer

Educational project. Provided as-is for academic purposes. Do not use
against networks or systems you do not own or have explicit permission
to monitor.
