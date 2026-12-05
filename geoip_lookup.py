"""
geoip_lookup.py
----------------
Offline IP -> location lookups using a LOCAL MaxMind GeoLite2-City database.
No IP address is ever sent to an external service.

Setup (one time): see README, "Geo-IP map". In short, download
GeoLite2-City.mmdb (free MaxMind account) and put it at geoip/GeoLite2-City.mmdb.
"""

import ipaddress
import os
from functools import lru_cache

from config import Config

try:
    import geoip2.database
    import geoip2.errors
except ImportError:  # package not installed
    geoip2 = None

_reader = None


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _get_reader():
    """Open the .mmdb once (the reader is safe to share between requests)."""
    global _reader
    if _reader is None:
        _reader = geoip2.database.Reader(Config.GEOIP_DB_PATH)
    return _reader


def geoip_status():
    """(available, message) - shown on the map page so setup problems are obvious."""
    if geoip2 is None:
        return False, "The 'geoip2' package is not installed. Run: pip install geoip2"
    if not os.path.exists(Config.GEOIP_DB_PATH):
        return False, f"GeoLite2 database not found at {Config.GEOIP_DB_PATH}"
    return True, "GeoLite2 database loaded."


@lru_cache(maxsize=8192)
def lookup(ip: str):
    """Return {lat, lon, country, city} for a public IP, or None if unknown."""
    if not is_public_ip(ip):
        return None
    try:
        r = _get_reader().city(ip)
    except Exception:  # AddressNotFoundError, invalid db, etc. -> treat as unknown
        return None
    if r.location.latitude is None or r.location.longitude is None:
        return None
    return {
        "lat": round(float(r.location.latitude), 3),
        "lon": round(float(r.location.longitude), 3),
        "country": r.country.name or "Unknown",
        "city": r.city.name or "",
    }


def build_map_data(ip_rows):
    """
    ip_rows: [{src_ip, events, max_risk, types: {attack_type: count}}, ...]
    Returns (markers, summary). Several IPs in the same city become ONE marker.
    """
    markers, skipped_private, unlocated = {}, 0, 0
    countries = {}

    for row in ip_rows:
        ip = row["src_ip"]
        if not is_public_ip(ip):
            skipped_private += 1
            continue
        loc = lookup(ip)
        if loc is None:
            unlocated += 1
            continue

        key = (loc["lat"], loc["lon"])
        m = markers.setdefault(key, {
            "lat": loc["lat"], "lon": loc["lon"], "country": loc["country"], "city": loc["city"],
            "events": 0, "max_risk": 0, "ips": [], "types": {},
        })
        m["events"] += row["events"]
        m["max_risk"] = max(m["max_risk"], row["max_risk"])
        m["ips"].append(ip)
        for t, c in row["types"].items():
            m["types"][t] = m["types"].get(t, 0) + c
        countries[loc["country"]] = countries.get(loc["country"], 0) + row["events"]

    out = list(markers.values())
    for m in out:
        m["ip_count"] = len(m["ips"])
        m["ips"] = sorted(m["ips"])[:6]  # keep popups short
    top_countries = sorted(countries.items(), key=lambda kv: -kv[1])[:10]
    summary = {
        "locations": len(out),
        "skipped_private": skipped_private,
        "unlocated": unlocated,
        "top_countries": [{"country": c, "events": n} for c, n in top_countries],
    }
    return out, summary
