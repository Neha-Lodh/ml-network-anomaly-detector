"""
Dashboard data + route tests. Run from the project root:  python -m unittest discover -s tests -v
Uses a throw-away SQLite database - your real data is never touched.
"""
import json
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

import dashboard_data as dd  # noqa: E402
import ml_predict  # noqa: E402
import preprocessing  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

PW = "correct-horse-battery"


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.SQLITE_PATH = os.path.join(tempfile.mkdtemp(), "dash.db")   # own fresh database,
        db._backend = None                                             # so other test files can't interfere
        import app as app_module
        if not ml_predict.models_exist():
            app_module.ensure_models()
        cls.app = app_module.app
        cls.app.config["TESTING"] = True
        cls.empty = dd.get_dashboard_data("all")          # before anything is uploaded
        sample = os.path.join(ROOT, "data", "sample_network_traffic.csv")
        cls.res = ml_predict.predict(preprocessing.clean_data(preprocessing.load_and_validate(sample)))
        db.insert_traffic_and_alerts(cls.res, "dash-test")
        cls.d = dd.get_dashboard_data("all")
        db.create_user("admin1", generate_password_hash(PW), "admin")

    def client(self):
        c = self.app.test_client()
        tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").get_data(as_text=True)).group(1)
        c.post("/login", data={"username": "admin1", "password": PW, "csrf_token": tok})
        return c

    def test_empty_database(self):
        self.assertTrue(self.empty["empty"])

    def test_kpis_match_the_data(self):
        k = self.d["kpis"]
        self.assertEqual(k["total"], len(self.res))
        self.assertEqual(k["anomalies"], int(self.res["is_anomaly"].sum()))
        self.assertEqual(k["normal"] + k["anomalies"], k["total"])
        self.assertAlmostEqual(k["anomaly_rate"], 100 * k["anomalies"] / k["total"], delta=0.06)
        self.assertEqual(k["unique_attackers"], self.res[self.res["is_anomaly"]]["src_ip"].nunique())

    def test_chart_series_are_consistent(self):
        d, k = self.d, self.d["kpis"]
        t = d["timeline"]
        self.assertEqual(sum(t["total"]), k["total"])
        self.assertEqual(sum(t["anomalies"]), k["anomalies"])
        self.assertEqual(sum(sum(v) for v in t["by_type"].values()), k["anomalies"])
        self.assertTrue(all(len(v) == len(t["labels"]) for v in t["by_type"].values()))
        self.assertEqual(sum(d["attack_types"].values()), k["anomalies"])
        self.assertEqual(sum(d["risk_hist"]["normal"]) + sum(d["risk_hist"]["anomaly"]), k["total"])
        self.assertEqual(sum(d["risk_hist"]["anomaly"]), k["anomalies"])
        self.assertEqual(sum(sum(r) for r in d["heatmap"]["grid"]), k["anomalies"])
        self.assertEqual(len(d["heatmap"]["grid"]), 7)
        self.assertTrue(all(len(r) == 24 for r in d["heatmap"]["grid"]))
        self.assertEqual(sum(p["total"] for p in d["protocols"]), k["total"])
        self.assertLessEqual(len(d["top_talkers"]), 10)
        self.assertEqual([x["flows"] for x in d["top_talkers"]], sorted((x["flows"] for x in d["top_talkers"]), reverse=True))
        for pts in d["scatter"].values():
            self.assertTrue(all(p["x"] >= 1 and p["y"] >= 1 for p in pts))     # log-scale safe
        for vals in d["radar"]["datasets"].values():
            self.assertTrue(all(0 <= v <= 100 for v in vals))

    def test_risk_boundaries_land_in_the_right_bin(self):
        h = self.d["risk_hist"]
        self.assertEqual(h["labels"][0], "0-9")
        self.assertEqual(h["labels"][-1], "90-100")

    def test_ranges_narrow_the_data(self):
        all_total = self.d["kpis"]["total"]
        day = dd.get_dashboard_data("24h")
        self.assertLess(day["kpis"]["total"], all_total)
        self.assertGreater(day["kpis"]["total"], 0)
        self.assertEqual(dd.get_dashboard_data("bogus")["range"], "all")         # unknown range -> all

    def test_result_is_json_safe(self):
        json.dumps(self.d)

    def test_routes(self):
        self.assertEqual(self.app.test_client().get("/api/dashboard-data").status_code, 302)   # needs login
        c = self.client()
        j = c.get("/api/dashboard-data?range=7d").get_json()
        self.assertTrue(j["success"])
        self.assertEqual(c.get("/dashboard?range=evil'--").status_code, 200)
        html = c.get("/dashboard?range=30d").get_data(as_text=True)
        self.assertIn("dashboardData", html)
        self.assertNotIn("<script>alert", html)


if __name__ == "__main__":
    unittest.main()
