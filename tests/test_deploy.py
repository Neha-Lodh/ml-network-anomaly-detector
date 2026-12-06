"""
Deployment-feature tests (setup token, admin from environment, MySQL TLS options, GeoLite2 download script).
Run from the project root:  python -m unittest discover -s tests -v
"""
import http.server
import io
import os
import re
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
os.chdir(ROOT)
os.environ["DB_BACKEND"] = "sqlite"

from config import Config  # noqa: E402
Config.AUTH_MODE = "roles"      # these tests cover the admin/analyst mode; tests/test_simple_auth.py covers the default mode

import database as db  # noqa: E402
from config import Config  # noqa: E402

PW = "correct-horse-battery"


def fresh_db():
    db.SQLITE_PATH = os.path.join(tempfile.mkdtemp(), "deploy.db")
    db._backend = None


class SetupTokenAndSeedTests(unittest.TestCase):
    def setUp(self):
        fresh_db()
        import app as app_module
        self.auth = sys.modules["auth"]
        self.app = app_module.app
        self.app.config["TESTING"] = True

    def post_setup(self, c, **fields):
        tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/setup").get_data(as_text=True)).group(1)
        return c.post("/setup", data=dict(csrf_token=tok, **fields))

    def test_setup_without_token_setting_works_as_before(self):
        with mock.patch.object(Config, "SETUP_TOKEN", ""):
            r = self.post_setup(self.app.test_client(), username="owner1", password=PW, confirm=PW)
            self.assertEqual(r.status_code, 302)
            self.assertEqual(db.count_users(), 1)

    def test_setup_token_is_required_and_checked(self):
        with mock.patch.object(Config, "SETUP_TOKEN", "s3cret-token"):
            c = self.app.test_client()
            self.assertIn('name="setup_token"', c.get("/setup").get_data(as_text=True))       # field is shown
            r = self.post_setup(c, username="owner1", password=PW, confirm=PW, setup_token="wrong")
            self.assertIn("Wrong setup token", r.get_data(as_text=True))
            r = self.post_setup(c, username="owner1", password=PW, confirm=PW)                # missing token
            self.assertIn("Wrong setup token", r.get_data(as_text=True))
            self.assertEqual(db.count_users(), 0)
            r = self.post_setup(c, username="owner1", password=PW, confirm=PW, setup_token="s3cret-token")
            self.assertEqual(r.status_code, 302)
            self.assertEqual(db.count_users(), 1)

    def test_admin_is_seeded_from_environment_once(self):
        with mock.patch.object(Config, "ADMIN_USERNAME", "boss1"), mock.patch.object(Config, "ADMIN_PASSWORD", PW):
            self.assertTrue(self.auth.seed_admin_from_env())
            u = db.get_user_by_username("boss1")
            self.assertEqual(u["role"], "admin")
            self.assertNotEqual(u["password_hash"], PW)                                      # stored hashed
            self.assertFalse(self.auth.seed_admin_from_env())                                # second call: no-op
            self.assertEqual(db.count_users(), 1)
            self.assertIn("/login", self.app.test_client().get("/setup").location)            # /setup closed

    def test_seed_ignores_weak_or_missing_settings(self):
        with mock.patch.object(Config, "ADMIN_USERNAME", "boss1"), mock.patch.object(Config, "ADMIN_PASSWORD", "short"):
            self.assertFalse(self.auth.seed_admin_from_env())
        with mock.patch.object(Config, "ADMIN_USERNAME", ""), mock.patch.object(Config, "ADMIN_PASSWORD", PW):
            self.assertFalse(self.auth.seed_admin_from_env())
        self.assertEqual(db.count_users(), 0)


class MysqlTlsTests(unittest.TestCase):
    def connect_kwargs(self, **cfg):
        fake = mock.MagicMock()
        with mock.patch.object(db, "mysql", fake, create=True):
            with mock.patch.multiple(Config, **cfg):
                db._mysql_connect(with_db=True)
        return fake.connector.connect.call_args.kwargs

    def test_no_tls_options_for_local_mysql(self):
        kw = self.connect_kwargs(DB_SSL_CA="", DB_CONNECT_TIMEOUT=10)
        self.assertNotIn("ssl_ca", kw)
        self.assertEqual(kw["connection_timeout"], 10)

    def test_verified_tls_when_a_ca_bundle_is_configured(self):
        kw = self.connect_kwargs(DB_SSL_CA="/etc/ssl/certs/ca-certificates.crt", DB_SSL_VERIFY=True)
        self.assertEqual(kw["ssl_ca"], "/etc/ssl/certs/ca-certificates.crt")
        self.assertIs(kw["ssl_verify_cert"], True)
        self.assertIs(kw["ssl_verify_identity"], True)
        self.assertIs(kw["ssl_disabled"], False)


class _Servers:
    """MaxMind stand-in: A requires Basic auth and redirects to B (another port = another host); B must receive NO credentials."""
    def __init__(self, payload):
        outer = self
        self.b_saw_auth, self.a_hits = [], 0

        class B(http.server.BaseHTTPRequestHandler):
            def do_GET(s):
                outer.b_saw_auth.append(s.headers.get("Authorization"))
                s.send_response(200); s.send_header("Content-Length", str(len(payload))); s.end_headers(); s.wfile.write(payload)
            def log_message(s, *a): pass

        self.b = http.server.HTTPServer(("127.0.0.1", 0), B)

        class A(http.server.BaseHTTPRequestHandler):
            def do_GET(s):
                outer.a_hits += 1
                import base64
                if s.headers.get("Authorization") != "Basic " + base64.b64encode(b"12345:goodkey").decode():
                    s.send_response(401); s.end_headers(); return
                s.send_response(302); s.send_header("Location", f"http://127.0.0.1:{outer.b.server_port}/file"); s.end_headers()
            def log_message(s, *a): pass

        self.a = http.server.HTTPServer(("127.0.0.1", 0), A)
        for srv in (self.a, self.b):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.a.server_port}/geoip/databases/GeoLite2-City/download?suffix=tar.gz"

    def close(self):
        self.a.shutdown(); self.b.shutdown()


def make_tarball(db_bytes):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in (("GeoLite2-City_20261201/GeoLite2-City.mmdb", db_bytes), ("GeoLite2-City_20261201/README.txt", b"hi")):
            info = tarfile.TarInfo(name); info.size = len(data); t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class GeoLiteDownloadTests(unittest.TestCase):
    def setUp(self):
        import download_geolite2 as dl
        self.dl = dl
        self.fake_db = os.urandom(1_500_000)
        self.srv = _Servers(make_tarball(self.fake_db))
        self.dest = os.path.join(tempfile.mkdtemp(), "geoip", "GeoLite2-City.mmdb")

    def tearDown(self):
        self.srv.close()

    def test_download_extracts_the_mmdb_and_does_not_leak_credentials(self):
        size = self.dl.download("12345", "goodkey", url=self.srv.url, dest=self.dest, timeout=10)
        self.assertEqual(size, len(self.fake_db))
        self.assertEqual(open(self.dest, "rb").read(), self.fake_db)
        self.assertEqual(self.srv.b_saw_auth, [None])                  # redirect target never saw the key

    def test_wrong_credentials_do_not_create_a_file_and_do_not_crash_the_build(self):
        env = {"MAXMIND_ACCOUNT_ID": "12345", "MAXMIND_LICENSE_KEY": "badkey"}
        with mock.patch.dict(os.environ, env), mock.patch.object(self.dl, "URL", self.srv.url), mock.patch.object(self.dl, "DEST", self.dest):
            with mock.patch("builtins.print") as p:
                self.assertEqual(self.dl.main(), 0)
        self.assertFalse(os.path.exists(self.dest))
        self.assertIn("HTTP 401", " ".join(str(a) for c in p.call_args_list for a in c.args))

    def test_missing_credentials_are_skipped(self):
        with mock.patch.dict(os.environ, {"MAXMIND_ACCOUNT_ID": "", "MAXMIND_LICENSE_KEY": ""}):
            self.assertEqual(self.dl.main(), 0)
        self.assertEqual(self.srv.a_hits, 0)

    def test_tiny_download_is_rejected(self):
        self.srv.close()
        self.srv = _Servers(make_tarball(b"error page"))
        with self.assertRaises(RuntimeError):
            self.dl.download("12345", "goodkey", url=self.srv.url, dest=self.dest, timeout=10)
        self.assertFalse(os.path.exists(self.dest))


if __name__ == "__main__":
    unittest.main()
