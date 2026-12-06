"""
app.py
-------
Main Flask application for the ML-Based Network Anomaly Detector.

Pages (all require login):
    /                 Home
    /dashboard        KPIs + 10 charts (timeline, attack types, heatmap, scatter, radar, top talkers, ...)
    /traffic          Upload a CSV and analyse it (attack-type classification)
    /traffic/records  Stored traffic table: search, filter, sort, paginate
    /alerts           Alerts list + status updates
    /geo-map          Map of public attacker IPs (local GeoLite2 database)
    /evaluation       Model evaluation metrics (held-out test split)
    /ml-model         Model info; retraining only if allowed (roles mode: admin; simple mode: ALLOW_WEB_TRAINING)
    /account          Change your own password
    /users            Roles mode only: admin user management
Public: /login, /register (simple mode) or /setup (roles mode, first run only)
"""

import json
import os
import re
import traceback
import uuid
from datetime import datetime

from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, url_for)
from flask_login import current_user, login_required

import auth
import database as db
import dashboard_data
import geoip_lookup
import train_model as trainer
from config import Config
from ml_predict import ModelNotTrainedError, models_exist, predict
from preprocessing import DataValidationError, clean_data, load_and_validate

app = Flask(__name__)
app.config.from_object(Config)
app.secret_key = Config.SECRET_KEY
if Config.TRUST_PROXY:      # behind Render / a reverse proxy: use the real client IP (login + sign-up throttling) and scheme
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

auth.login_manager.init_app(app)
app.register_blueprint(auth.bp)
auth.seed_admin_from_env()          # only acts when ADMIN_USERNAME + ADMIN_PASSWORD are set and no user exists
app.jinja_env.globals["csrf_token"] = auth.csrf_token
app.before_request(auth.check_csrf)

UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
METRICS_PATH = os.path.join(trainer.MODELS_DIR, "metrics.json")
MAX_RESULT_ROWS_SHOWN = 300


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in Config.ALLOWED_EXTENSIONS


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")  # map tiles (OpenStreetMap) require a Referer
    return resp


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def http_error(e):
    msg = {413: f"File too large (limit {Config.MAX_UPLOAD_SIZE_MB} MB)."}.get(e.code, e.description)
    return render_template("error.html", code=e.code, message=msg), e.code


# ---------------------------------------------------------------
# PAGES
# ---------------------------------------------------------------

@app.route("/")
@login_required
def home():
    return render_template("home.html", models_ready=models_exist())


def _sanitize_stats(stats):
    """Convert DB-driver types (Decimal, datetime) into plain JSON-safe types."""
    for row in stats.get("traffic_activity", []):
        row["anomalies"] = int(row["anomalies"] or 0)
        ts = row["created_at"]
        row["created_at"] = ts.strftime("%Y-%m-%d %H:%M") if hasattr(ts, "strftime") else str(ts)[:16]
    return stats


@app.route("/dashboard")
@login_required
def dashboard():
    rng = request.args.get("range", "all")
    rng = rng if rng in dashboard_data.RANGES else "all"
    try:
        data, db_error = dashboard_data.get_dashboard_data(rng), None
    except Exception as e:
        traceback.print_exc()
        data, db_error = None, str(e)
    return render_template("dashboard.html", data=data, db_error=db_error, range_key=rng)


@app.route("/api/dashboard-data")
@login_required
def api_dashboard_data():
    rng = request.args.get("range", "all")
    try:
        return jsonify({"success": True, "data": dashboard_data.get_dashboard_data(rng)})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/traffic")
@login_required
def traffic_analysis():
    return render_template("traffic_analysis.html", models_ready=models_exist())


@app.route("/traffic/upload", methods=["POST"])
@login_required
def traffic_upload():
    file = request.files.get("csv_file")
    if not file or file.filename == "":
        flash("No file selected.", "error")
        return redirect(url_for("traffic_analysis"))
    if not allowed_file(file.filename):
        flash("Only .csv files are allowed.", "error")
        return redirect(url_for("traffic_analysis"))
    if not models_exist():
        flash("ML models are not trained yet. Train them on the ML Model page (or restart the app, which trains them on first start).", "error")
        return redirect(url_for("traffic_analysis"))

    # The user's filename is never used on disk (prevents path traversal / overwrites).
    save_path = os.path.join(UPLOAD_FOLDER, uuid.uuid4().hex + ".csv")
    file.save(save_path)

    try:
        results = predict(clean_data(load_and_validate(save_path)))
        batch_id = str(uuid.uuid4())[:8]
        db.insert_traffic_and_alerts(results, batch_id)

        anomalies = results[results["is_anomaly"]]
        summary = {
            "batch_id": batch_id,
            "total": int(len(results)),
            "anomalies": int(len(anomalies)),
            "normal": int((~results["is_anomaly"]).sum()),
            "attack_types": anomalies["attack_type"].value_counts().to_dict(),
        }
        cols = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "duration", "packet_count",
                "bytes_transferred", "failed_connections", "is_anomaly", "attack_type",
                "risk_score", "risk_level", "explanation"]
        # anomalies first so the interesting rows are visible without scrolling
        ordered = results.sort_values(["is_anomaly", "risk_score"], ascending=[False, False])
        return render_template(
            "traffic_analysis.html", models_ready=True, summary=summary,
            rows=ordered[cols].head(MAX_RESULT_ROWS_SHOWN).to_dict(orient="records"),
            shown_limit=MAX_RESULT_ROWS_SHOWN,
        )
    except DataValidationError as e:
        flash(f"CSV validation error: {e}", "error")
    except ModelNotTrainedError as e:
        flash(str(e), "error")
    except Exception as e:
        traceback.print_exc()
        flash(f"Something went wrong while processing the file: {e}", "error")
    finally:
        if os.path.exists(save_path):
            os.remove(save_path)
    return redirect(url_for("traffic_analysis"))


_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _valid_date(s):
    if not s or not _DATE_RE.match(s):
        return ""
    try:
        datetime.strptime(s, "%Y-%m-%d")
        return s
    except ValueError:
        return ""


@app.route("/traffic/records")
@login_required
def traffic_records():
    """Search / filter / sort / paginate the stored traffic table."""
    args = request.args
    opts = {"protocols": [], "attack_types": []}
    db_error = None
    try:
        opts = db.get_filter_options()
    except Exception as e:
        db_error = str(e)

    f = {
        "q": args.get("q", "").strip()[:64],
        "protocol": args.get("protocol", "") if args.get("protocol", "") in opts["protocols"] else "",
        "risk_level": args.get("risk_level", "") if args.get("risk_level") in ("Low", "Medium", "High") else "",
        "attack_type": args.get("attack_type", "") if args.get("attack_type", "") in opts["attack_types"] else "",
        "status": args.get("status", "") if args.get("status") in ("anomaly", "normal") else "",
        "date_from": _valid_date(args.get("date_from", "")),
        "date_to": _valid_date(args.get("date_to", "")),
        "batch": re.sub(r"[^A-Za-z0-9-]", "", args.get("batch", ""))[:64],
    }
    sort = args.get("sort", "time") if args.get("sort") in db.SORT_COLUMNS else "time"
    order = "asc" if args.get("order") == "asc" else "desc"
    try:
        page = max(1, int(args.get("page", 1)))
    except ValueError:
        page = 1

    rows, total = [], 0
    if not db_error:
        try:
            rows, total = db.search_traffic_records(f, sort, order, page, Config.RECORDS_PER_PAGE)
        except Exception as e:
            db_error = str(e)

    pages = max(1, -(-total // Config.RECORDS_PER_PAGE))
    current = {k: v for k, v in {**f, "sort": sort, "order": order}.items() if v}

    def page_url(**overrides):
        merged = {**current, **overrides}
        return url_for("traffic_records", **{k: v for k, v in merged.items() if v not in ("", None)})

    def sort_url(key):
        new_order = "asc" if (sort == key and order == "desc") else "desc"
        return page_url(sort=key, order=new_order, page=1)

    return render_template(
        "traffic_records.html", rows=rows, total=total, page=page, pages=pages, f=f, opts=opts,
        sort=sort, order=order, page_url=page_url, sort_url=sort_url,
        has_filters=any(f.values()), db_error=db_error,
    )


@app.route("/alerts")
@login_required
def alerts_page():
    risk_filter = request.args.get("risk", "All")
    try:
        alerts, db_error = db.get_all_alerts(risk_level_filter=risk_filter), None
    except Exception as e:
        alerts, db_error = [], str(e)
    return render_template("alerts.html", alerts=alerts, risk_filter=risk_filter, db_error=db_error)


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
@login_required
def update_alert(alert_id):
    new_status = request.form.get("status", "Reviewed")
    if new_status not in ("New", "Reviewed", "Resolved"):
        abort(400, description="Invalid status.")
    try:
        db.update_alert_status(alert_id, new_status)
        flash("Alert status updated.", "success")
    except Exception as e:
        flash(f"Could not update alert: {e}", "error")
    return redirect(url_for("alerts_page"))


# ---------------------------------------------------------------
# GEO-IP MAP
# ---------------------------------------------------------------

@app.route("/geo-map")
@login_required
def geo_map():
    available, message = geoip_lookup.geoip_status()
    return render_template("geo_map.html", geo_available=available, geo_message=message,
                           db_path=Config.GEOIP_DB_PATH)


@app.route("/api/geo-map")
@login_required
def api_geo_map():
    available, message = geoip_lookup.geoip_status()
    if not available:
        return jsonify({"available": False, "message": message})
    try:
        markers, summary = geoip_lookup.build_map_data(db.get_anomalous_source_ips())
        return jsonify({"available": True, "markers": markers, "summary": summary})
    except Exception as e:
        return jsonify({"available": False, "message": f"Could not build the map: {e}"}), 500


# ---------------------------------------------------------------
# EVALUATION
# ---------------------------------------------------------------

def _load_metrics():
    if not os.path.exists(METRICS_PATH):
        return None
    with open(METRICS_PATH) as f:
        return json.load(f)


@app.route("/evaluation")
@login_required
def evaluation():
    metrics = _load_metrics()
    cm_rows = []
    if metrics:
        labels = metrics["attack_type"]["labels"]
        for i, row in enumerate(metrics["attack_type"]["confusion_matrix"]):
            total = sum(row) or 1
            cm_rows.append({
                "label": labels[i], "total": sum(row),
                "cells": [{"value": v, "alpha": round(v / total, 2), "diag": j == i} for j, v in enumerate(row)],
            })
    return render_template("evaluation.html", m=metrics, cm_rows=cm_rows)


# ---------------------------------------------------------------
# ML MODEL (training is admin-only)
# ---------------------------------------------------------------

@app.route("/ml-model")
@login_required
def ml_model_page():
    return render_template("ml_model.html", models_ready=models_exist(), metrics=_load_metrics(),
                           max_mb=Config.MAX_UPLOAD_SIZE_MB)


@app.route("/ml-model/train", methods=["POST"])
@auth.training_required
def ml_model_train():
    fmt = request.form.get("format", "native")
    if fmt not in ("native", "cic2017"):
        abort(400, description="Unknown dataset format.")
    upload = request.files.get("dataset")
    tmp_path = None
    try:
        if upload and upload.filename:
            if not allowed_file(upload.filename):
                flash("Training data must be a .csv file.", "error")
                return redirect(url_for("ml_model_page"))
            tmp_path = os.path.join(UPLOAD_FOLDER, "train_" + uuid.uuid4().hex + ".csv")
            upload.save(tmp_path)
            metrics = trainer.main(tmp_path, fmt, max_rows=100_000,
                                   dataset_name=os.path.basename(upload.filename)[:80],
                                   real_data=bool(request.form.get("real_data")))
        else:
            metrics = trainer.main()
        flash(f"Models trained. Attack-type accuracy on the held-out test split: "
              f"{metrics['attack_type']['accuracy']:.1%}.", "success")
    except Exception as e:
        traceback.print_exc()
        flash(f"Training failed: {e}", "error")
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)
    return redirect(url_for("ml_model_page"))


# ---------------------------------------------------------------
# JSON API
# ---------------------------------------------------------------

@app.route("/api/dashboard-stats")
@login_required
def api_dashboard_stats():
    try:
        return jsonify({"success": True, "data": _sanitize_stats(db.get_dashboard_stats())})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/health")
@login_required
def health():
    ok, msg = db.test_connection()
    return jsonify({"db_connected": ok, "message": msg, "models_ready": models_exist()})


def ensure_models():
    """First run convenience: train on the bundled labelled dataset if no models exist."""
    if not models_exist():
        print("[startup] No trained models found - training on the bundled labelled dataset...")
        try:
            trainer.main()
        except Exception as e:
            print(f"[startup] Auto-training failed ({e}). Train manually: python train_model.py")


if __name__ == "__main__":
    ensure_models()
    app.run(debug=Config.FLASK_DEBUG, host="127.0.0.1", port=5000)
