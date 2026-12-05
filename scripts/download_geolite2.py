"""
download_geolite2.py - fetches GeoLite2-City.mmdb with YOUR MaxMind account, for deployment builds
(the database file can't be committed to git: MaxMind's licence forbids redistributing it).

    MAXMIND_ACCOUNT_ID=123456 MAXMIND_LICENSE_KEY=xxxx python scripts/download_geolite2.py

Create a free account + license key at https://www.maxmind.com/en/geolite2/signup (Manage License Keys).
Without credentials it just prints a notice and exits normally, so a build never fails because of it.
The key is sent only to download.maxmind.com (urllib does not forward it to the storage host MaxMind redirects to).
"""
import base64
import io
import os
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = os.getenv("MAXMIND_DOWNLOAD_URL", "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz")
DEST = os.getenv("GEOIP_DB_PATH", os.path.join(ROOT, "geoip", "GeoLite2-City.mmdb"))
MIN_BYTES = 1_000_000          # a real GeoLite2-City is ~50 MB; anything tiny means an error page


def download(account_id, license_key, url=None, dest=None, timeout=180):
    url, dest = url or URL, dest or DEST
    req = urllib.request.Request(url, headers={"User-Agent": "network-anomaly-detector-build"})
    token = base64.b64encode(f"{account_id}:{license_key}".encode()).decode()
    req.add_unredirected_header("Authorization", "Basic " + token)     # NOT copied to redirect targets
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        member = next((m for m in tar.getmembers() if m.isfile() and m.name.endswith(".mmdb")), None)
        if member is None:
            raise RuntimeError("the archive did not contain a .mmdb file")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dest), suffix=".part")
        with os.fdopen(fd, "wb") as out:
            out.write(tar.extractfile(member).read())
    if os.path.getsize(tmp) < MIN_BYTES:
        os.remove(tmp)
        raise RuntimeError("the extracted database is suspiciously small")
    os.replace(tmp, dest)
    return os.path.getsize(dest)


def main():
    account, key = os.getenv("MAXMIND_ACCOUNT_ID", "").strip(), os.getenv("MAXMIND_LICENSE_KEY", "").strip()
    if not (account and key):
        print("[geolite2] MAXMIND_ACCOUNT_ID / MAXMIND_LICENSE_KEY not set - skipping (the Geo Map page will show setup help).")
        return 0
    try:
        size = download(account, key)
        print(f"[geolite2] saved {DEST} ({size / 1e6:.1f} MB)")
        return 0
    except urllib.error.HTTPError as e:
        hint = " - check the account ID and license key" if e.code in (401, 403) else ""
        print(f"[geolite2] download failed: HTTP {e.code}{hint}. Continuing without the Geo Map database.")
    except Exception as e:
        print(f"[geolite2] download failed: {e}. Continuing without the Geo Map database.")
    return 0 if "--strict" not in sys.argv else 1


if __name__ == "__main__":
    sys.exit(main())
