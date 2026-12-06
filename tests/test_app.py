"""
Integration tests. Run from the project root:   python -m unittest discover -s tests -v
Uses a throw-away SQLite database - your real data is never touched.
"""
import io
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)
os.environ["DB_BACKEND"] = "sqlite"

from config import Config  # noqa: E402
Config.AUTH_MODE = "roles"      # these tests cover the admin/analyst mode; tests/test_simple_auth.py covers the default mode

import database as db  # noqa: E402
_tmp = tempfile.mkdtemp()
db.SQLITE_PATH = os.path.join(_tmp, "test.db")

import app as app_module  # noqa: E402
import geoip_lookup  # noqa: E402
from ml_predict import models_exist  # noqa: E402

app = app_module.app
app.config["TESTING"] = True
PASSWORD = "correct-horse-battery"


def token_from(html):
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


class Client:
    """Test client that fetches a CSRF token before each POST."""
    def __init__(self):
        self.c = app.test_client()

    def post(self, url, data=None, token_page="/login", **kw):
        tok = token_from(self.c.get(token_page).get_data(as_text=True))
        data = dict(data or {}, csrf_token=tok)
        return self.c.post(url, data=data, **kw)

    def login(self, user, pw=PASSWORD):
        return self.post("/login", {"username": user, "password": pw})

    def __getattr__(self, n):
        return getattr(self.c, n)


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not models_exist():
            app_module.ensure_models()
        admin = Client()
        assert admin.get("/").status_code == 302 and "/login" in admin.get("/").location
        assert "/setup" in admin.get("/login").location            # no users yet -> setup
        r = admin.post("/setup", {"username": "admin1", "password": PASSWORD, "confirm": PASSWORD}, token_page="/setup")
        assert r.status_code == 302
        admin.login("admin1")
        admin.post("/users/create", {"username": "analyst1", "password": PASSWORD, "role": "analyst"}, token_page="/users")
        cls.admin = admin
        # upload the unlabelled demo file once
        with open(os.path.join(ROOT, "data", "sample_network_traffic.csv"), "rb") as f:
            raw = f.read()
        tok = token_from(admin.get("/traffic").get_data(as_text=True))
        cls.upload = admin.post.__self__.c.post(
            "/traffic/upload", data={"csrf_token": tok, "csv_file": (io.BytesIO(raw), "my..file.csv")},
            content_type="multipart/form-data")

    # ---- auth & roles ----
    def test_setup_disabled_after_first_user(self):
        self.assertIn("/login", Client().get("/setup").location)

    def test_wrong_password_rejected_and_unknown_user_same_message(self):
        c = Client()
        for u in ("admin1", "nobody"):
            body = c.login(u, "wrong-password-123").get_data(as_text=True)
            self.assertIn("Invalid username or password", body)

    def test_login_throttle(self):
        c = Client()
        for _ in range(5):
            c.login("admin1", "wrong-password-123")
        self.assertEqual(c.login("admin1", PASSWORD).status_code, 429)
        auth_mod = sys.modules["auth"]; auth_mod._failures.clear()

    def test_open_redirect_blocked(self):
        c = Client()
        r = c.post("/login?next=https://evil.example/", {"username": "admin1", "password": PASSWORD})
        self.assertNotIn("evil.example", r.location)

    def test_csrf_required(self):
        r = self.admin.c.post("/ml-model/train", data={})
        self.assertEqual(r.status_code, 400)

    def test_analyst_cannot_train_or_manage_users(self):
        c = Client()
        c.login("analyst1")
        self.assertEqual(c.post("/ml-model/train", token_page="/ml-model").status_code, 403)
        self.assertEqual(c.get("/users").status_code, 403)
        self.assertEqual(c.get("/dashboard").status_code, 200)

    def test_admin_can_train(self):
        r = self.admin.post("/ml-model/train", token_page="/ml-model", follow_redirects=True)
        self.assertIn("Models trained", r.get_data(as_text=True))

    def test_logged_out_pages_redirect(self):
        for url in ("/dashboard", "/traffic/records", "/geo-map", "/evaluation", "/api/geo-map", "/health"):
            self.assertEqual(Client().get(url).status_code, 302, url)

    # ---- upload + attack types ----
    def test_upload_classifies_attack_types(self):
        self.assertEqual(self.upload.status_code, 200)
        html = self.upload.get_data(as_text=True)
        self.assertIn("Detected attack types", html)
        self.assertTrue(any(t in html for t in ("Port Scan", "DoS", "Brute Force", "Data Exfiltration")))

    # ---- filters / search / sort ----
    def rec(self, **q):
        return db.search_traffic_records(q.pop("f", {}), **q) if False else None

    def test_filters_and_sort(self):
        rows, total = db.search_traffic_records({}, "time", "desc", 1, 50)
        self.assertGreater(total, 900)
        self.assertEqual(len(rows), 50)
        r, n = db.search_traffic_records({"risk_level": "High"}, "risk", "desc", 1, 50)
        self.assertTrue(all(x["risk_level"] == "High" for x in r))
        self.assertEqual([x["risk_score"] for x in r], sorted((x["risk_score"] for x in r), reverse=True))
        r, n = db.search_traffic_records({"protocol": "TCP", "status": "anomaly"}, "bytes", "asc", 1, 50)
        self.assertTrue(all(x["protocol"] == "TCP" and x["is_anomaly"] == 1 for x in r))
        r, n = db.search_traffic_records({"attack_type": "DoS"}, "time", "asc", 1, 50)
        self.assertTrue(r and all(x["attack_type"] == "DoS" for x in r))
        ip = rows[0]["src_ip"]
        r, n = db.search_traffic_records({"q": ip}, "time", "desc", 1, 50)
        self.assertTrue(all(ip in (x["src_ip"], x["dst_ip"]) for x in r))

    def test_date_range(self):
        rows, total = db.search_traffic_records({}, "time", "asc", 1, 1)
        first_day = rows[0]["record_timestamp"][:10]
        r, n = db.search_traffic_records({"date_from": first_day, "date_to": first_day}, "time", "asc", 1, 200)
        self.assertTrue(0 < n < total)
        self.assertTrue(all(x["record_timestamp"].startswith(first_day) for x in r))
        r, n = db.search_traffic_records({"date_from": "2999-01-01"}, "time", "asc", 1, 10)
        self.assertEqual(n, 0)

    def test_sql_injection_and_wildcards_are_inert(self):
        for evil in ("' OR 1=1 --", "%", "_", "'; DROP TABLE traffic_records; --"):
            r, n = db.search_traffic_records({"q": evil}, "time", "desc", 1, 10)
            self.assertEqual(n, 0, evil)
        r, n = db.search_traffic_records({}, "x; DROP TABLE users", "sideways", 1, 10)  # bad sort -> default
        self.assertGreater(n, 0)

    def test_records_page_renders_and_paginates(self):
        c = Client(); c.login("admin1")
        html = c.get("/traffic/records?risk_level=High&sort=risk&order=desc&page=2&date_from=garbage").get_data(as_text=True)
        self.assertIn("Traffic Records", html)
        self.assertEqual(c.get("/traffic/records?page=abc&per_page=9999&sort=evil").status_code, 200)

    # ---- charts ----
    def test_dashboard_chart_data(self):
        s = db.get_dashboard_stats()
        self.assertTrue(s["top_talkers"] and s["top_attacked_ports"] and s["protocol_breakdown"] and s["attack_types"])
        self.assertLessEqual(len(s["top_talkers"]), 10)
        html = self.admin.get("/dashboard").get_data(as_text=True)
        for cid in ("chartTimeline", "chartTypes", "chartHist", "chartProto", "chartTalkers", "chartPorts", "chartScatter", "chartRadar", "heatmap"):
            self.assertIn(cid, html)

    # ---- geo ----
    def test_geo_without_database_is_graceful(self):
        r = self.admin.get("/api/geo-map").get_json()
        self.assertFalse(r["available"])
        self.assertIn("geo", self.admin.get("/geo-map").get_data(as_text=True).lower())

    def test_geo_with_fake_reader(self):
        class Obj:  # mimics geoip2's response objects
            def __init__(s, **k): s.__dict__.update(k)
        class FakeReader:
            def city(self, ip):
                if ip.startswith("45."): return Obj(location=Obj(latitude=51.5, longitude=-0.12), country=Obj(name="UK"), city=Obj(name="London"))
                raise KeyError("not found")
        geoip_lookup._reader = FakeReader(); geoip_lookup.lookup.cache_clear()
        orig = geoip_lookup.geoip_status
        geoip_lookup.geoip_status = lambda: (True, "ok")
        app_module.geoip_lookup.geoip_status = geoip_lookup.geoip_status
        try:
            r = self.admin.get("/api/geo-map").get_json()
            self.assertTrue(r["available"])
            self.assertGreater(r["summary"]["skipped_private"], 0)
            for m in r["markers"]:
                self.assertEqual(m["country"], "UK")
        finally:
            geoip_lookup.geoip_status = orig; geoip_lookup._reader = None; geoip_lookup.lookup.cache_clear()

    def test_public_ip_detection(self):
        self.assertTrue(geoip_lookup.is_public_ip("8.8.8.8"))
        for ip in ("10.1.1.1", "192.168.0.5", "172.16.4.4", "127.0.0.1", "not-an-ip"):
            self.assertFalse(geoip_lookup.is_public_ip(ip))

    # ---- evaluation ----
    def test_evaluation_page(self):
        html = self.admin.get("/evaluation").get_data(as_text=True)
        self.assertIn("Confusion matrix", html)
        self.assertIn("Synthetic dataset", html)
        self.assertIn("chartRoc", html)


if __name__ == "__main__":
    unittest.main()
