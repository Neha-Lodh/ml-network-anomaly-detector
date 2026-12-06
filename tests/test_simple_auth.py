"""
Simple-accounts mode (the default): open registration, login/logout, no admin/analyst roles.
Run from the project root:  python -m unittest discover -s tests -v
"""
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.chdir(ROOT)
os.environ["DB_BACKEND"] = "sqlite"

import database as db  # noqa: E402
from config import Config  # noqa: E402

PW = "correct-horse-battery"


class SimpleAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.SQLITE_PATH = os.path.join(tempfile.mkdtemp(), "simple.db")
        db._backend = None
        import app as app_module
        cls.app_module = app_module
        cls.app = app_module.app
        cls.app.config["TESTING"] = True
        cls.auth = sys.modules["auth"]

    def setUp(self):
        self._patches = [mock.patch.object(Config, "AUTH_MODE", "simple"),
                         mock.patch.object(Config, "REGISTRATION_CODE", ""),
                         mock.patch.object(Config, "ALLOW_WEB_TRAINING", False)]
        for p in self._patches:
            p.start()
        self.auth._reg_attempts.clear()
        self.auth._failures.clear()

    def tearDown(self):
        for p in self._patches:
            p.stop()

    # helpers
    def token(self, c, page="/login"):
        return re.search(r'name="csrf_token" value="([^"]+)"', c.get(page).get_data(as_text=True)).group(1)

    def register(self, c, username, password=PW, confirm=None, **extra):
        data = dict(username=username, password=password, confirm=password if confirm is None else confirm,
                    csrf_token=self.token(c, "/register"), **extra)
        return c.post("/register", data=data)

    def logged_in(self, username):
        c = self.app.test_client()
        r = self.register(c, username)
        assert r.status_code == 302, r.get_data(as_text=True)[:300]
        return c

    # ---- the "claim admin" problem is gone ----
    def test_there_is_no_setup_page_and_no_admin_to_claim(self):
        c = self.app.test_client()
        self.assertIn("/login", c.get("/").location)                      # not /setup
        self.assertIn("/register", c.get("/setup").location)
        self.assertIn("Create an account", c.get("/login").get_data(as_text=True))

    def test_registration_creates_a_plain_user_and_logs_in(self):
        c = self.logged_in("alice01")
        u = db.get_user_by_username("alice01")
        self.assertEqual(u["role"], "user")
        self.assertNotEqual(u["password_hash"], PW)
        self.assertEqual(c.get("/dashboard").status_code, 200)

    def test_bad_registrations_are_rejected(self):
        c = self.app.test_client()
        for kw, msg in ((dict(username="ab"), "Username must be"),
                        (dict(username="bob0001", password="short"), "at least 10"),
                        (dict(username="bob0001", confirm="different-password"), "do not match"),
                        (dict(username="<script>x</script>"), "Username must be")):
            args = dict(username="bob0001", password=PW, confirm=None); args.update(kw)
            r = self.register(c, args["username"], args["password"], args["confirm"])
            self.assertEqual(r.status_code, 200)
            self.assertIn(msg, r.get_data(as_text=True))
        self.assertIsNone(db.get_user_by_username("bob0001"))

    def test_usernames_are_unique_ignoring_case(self):
        self.logged_in("Carol_X1")
        r = self.register(self.app.test_client(), "carol_x1")
        self.assertIn("already taken", r.get_data(as_text=True))

    def test_optional_registration_code(self):
        with mock.patch.object(Config, "REGISTRATION_CODE", "club-2026"):
            c = self.app.test_client()
            self.assertIn('name="registration_code"', c.get("/register").get_data(as_text=True))
            self.assertIn("Wrong registration code", self.register(c, "dave001").get_data(as_text=True))
            self.assertIn("Wrong registration code", self.register(c, "dave001", registration_code="nope").get_data(as_text=True))
            self.assertIsNone(db.get_user_by_username("dave001"))
            self.assertEqual(self.register(c, "dave001", registration_code="club-2026").status_code, 302)

    def test_registration_is_throttled(self):
        c = self.app.test_client()
        for i in range(self.auth.REG_MAX):
            self.register(c, "x", PW)                                     # invalid on purpose, still counts
        self.assertEqual(self.register(c, "eve0001").status_code, 429)
        self.assertIsNone(db.get_user_by_username("eve0001"))

    # ---- no roles ----
    def test_no_admin_features_exist(self):
        c = self.logged_in("frank01")
        self.assertEqual(c.get("/users").status_code, 404)
        html = c.get("/dashboard").get_data(as_text=True)
        self.assertNotIn(">Users</a>", html)
        self.assertNotIn("role-tag", html)
        self.assertIn('href="/account"', html)

    def test_model_retraining_is_off_by_default_and_switchable(self):
        c = self.logged_in("gina001")
        page = c.get("/ml-model").get_data(as_text=True)
        self.assertNotIn('action="/ml-model/train"', page)
        self.assertIn("turned off", page)
        tok = self.token(c, "/ml-model")
        self.assertEqual(c.post("/ml-model/train", data={"csrf_token": tok}).status_code, 403)
        with mock.patch.object(Config, "ALLOW_WEB_TRAINING", True), \
             mock.patch.object(self.app_module.trainer, "main", return_value={"attack_type": {"accuracy": 0.9}}):
            self.assertIn('action="/ml-model/train"', c.get("/ml-model").get_data(as_text=True))
            self.assertEqual(c.post("/ml-model/train", data={"csrf_token": self.token(c, "/ml-model")}).status_code, 302)

    def test_pages_still_need_login(self):
        for url in ("/dashboard", "/traffic/records", "/alerts", "/geo-map", "/evaluation", "/account", "/api/dashboard-data"):
            self.assertEqual(self.app.test_client().get(url).status_code, 302, url)

    # ---- login / logout / password ----
    def test_logout_and_login_again(self):
        c = self.logged_in("hank001")
        self.assertEqual(c.post("/logout", data={"csrf_token": self.token(c, "/account")}).status_code, 302)
        self.assertEqual(c.get("/dashboard").status_code, 302)
        r = c.post("/login", data={"username": "hank001", "password": PW, "csrf_token": self.token(c)})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c.get("/dashboard").status_code, 200)

    def test_change_password(self):
        c = self.logged_in("ivy0001")
        def change(cur, new, conf):
            return c.post("/account", data={"current_password": cur, "new_password": new, "confirm": conf, "csrf_token": self.token(c, "/account")})
        self.assertIn("current password is wrong", change("nope-nope-nope", "brand-new-password", "brand-new-password").get_data(as_text=True))
        self.assertIn("do not match", change(PW, "brand-new-password", "other-password-x").get_data(as_text=True))
        self.assertIn("at least 10", change(PW, "tiny", "tiny").get_data(as_text=True))
        self.assertEqual(change(PW, "brand-new-password", "brand-new-password").status_code, 302)
        d = self.app.test_client()
        bad = d.post("/login", data={"username": "ivy0001", "password": PW, "csrf_token": self.token(d)})
        self.assertEqual(bad.status_code, 200)                                  # old password no longer works
        good = d.post("/login", data={"username": "ivy0001", "password": "brand-new-password", "csrf_token": self.token(d)})
        self.assertEqual(good.status_code, 302)

    def test_register_requires_csrf_token(self):
        c = self.app.test_client()
        self.assertEqual(c.post("/register", data={"username": "jack001", "password": PW, "confirm": PW}).status_code, 400)

    def test_roles_mode_is_unchanged(self):
        with mock.patch.object(Config, "AUTH_MODE", "roles"):
            c = self.app.test_client()
            self.assertEqual(c.get("/register").status_code, 404)
            self.assertNotIn("Create an account", c.get("/login").get_data(as_text=True))

    def test_env_admin_seed_is_ignored_in_simple_mode(self):
        with mock.patch.object(Config, "ADMIN_USERNAME", "seeded1"), mock.patch.object(Config, "ADMIN_PASSWORD", PW):
            self.assertFalse(self.auth.seed_admin_from_env())
        self.assertIsNone(db.get_user_by_username("seeded1"))


if __name__ == "__main__":
    unittest.main()
