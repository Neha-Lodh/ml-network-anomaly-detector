"""
generate_labeled_data.py
-------------------------
Generates SYNTHETIC network-flow data with ground-truth `attack_type` labels:
Normal, Port Scan, DoS, Brute Force, Data Exfiltration.

Why this dataset suits the website
  * Labelled (attack_type column) -> trains and EVALUATES the models properly.
  * A fixed pool of ~94 public ATTACKER IPs in 34 countries (each one verified to resolve in a real
    GeoLite2-City database), so the Geo Map always has something to plot.
  * Attackers REPEAT (a few are very active, most are quiet), and internal hosts repeat too, so the
    Top Talkers chart is meaningful. Each attacker mostly uses one attack type, like real campaigns.
  * Classes deliberately OVERLAP (heavy backups look like exfiltration, flaky clients look like scans,
    some attacks are "low and slow"), so scores are realistic rather than a perfect 100%.

The IPs are just numbers picked from allocated address space - no real traffic was captured, and the
file says nothing about whoever owns those addresses.

For genuine real-world data, train on CIC-IDS2017 instead:
    python train_model.py --data <file.csv> --format cic2017 --max-rows 100000

Usage:
    python data/generate_labeled_data.py     # writes BOTH files below
      labeled_network_traffic.csv    -> TRAINING data (has attack_type)
      sample_network_traffic.csv     -> UPLOAD this on the Analyze page (no labels, different random seed)
"""

import csv
import os
import random
from datetime import datetime, timedelta

PROTOCOLS = ["TCP", "UDP", "ICMP"]
COMMON_PORTS = [80, 443, 22, 21, 25, 53, 3389, 8080, 445, 3306]
KINDS = ["Port Scan", "DoS", "Brute Force", "Data Exfiltration"]

# Public attacker sources (verified to have a location in GeoLite2-City, 34 countries)
ATTACKER_IPS = [
    "5.0.59.196", "190.80.53.129", "194.90.173.120", "62.90.37.158", "194.36.236.45", "197.252.85.240",
    "27.145.52.84", "202.74.245.39", "181.104.190.46", "85.72.36.10", "58.177.4.10", "87.119.181.75",
    "213.237.49.141", "190.88.126.217", "62.236.24.209", "89.103.239.227", "77.28.218.220", "45.45.113.208",
    "190.167.52.62", "27.147.198.55", "194.106.100.105", "103.204.84.36", "186.149.229.154",
    "109.202.137.249", "189.250.109.39", "178.77.178.160", "194.212.234.29", "79.173.210.124",
    "190.50.183.231", "31.204.252.76", "109.240.229.9", "43.128.106.35", "31.11.121.64", "196.32.145.103",
    "79.174.27.112", "134.35.194.38", "188.169.99.226", "200.49.124.95", "43.208.157.202", "187.151.137.201",
    "24.50.255.209", "197.252.201.170", "201.220.142.212", "190.80.0.195", "109.200.185.28",
    "197.189.146.173", "212.34.27.116", "190.181.230.168", "176.4.180.22", "94.252.100.34", "190.80.0.236",
    "24.77.68.65", "109.172.132.159", "109.200.176.75", "91.101.248.166", "41.223.99.87", "202.68.183.172",
    "80.78.66.222", "94.70.75.188", "93.249.80.237", "195.167.215.159", "190.112.234.183", "80.235.33.216",
    "187.217.57.151", "113.199.201.209", "118.200.61.117", "27.34.84.83", "217.152.181.89", "197.56.244.122",
    "124.41.229.21", "103.8.92.1", "178.52.211.73", "81.18.233.235", "77.29.188.138", "201.190.8.137",
    "197.252.33.188", "62.4.52.224", "80.92.66.131", "43.99.134.188", "46.177.237.32", "24.78.48.253",
    "24.42.50.144", "82.81.21.225", "5.152.36.159", "196.3.201.164", "197.135.106.177", "190.88.222.60",
    "43.129.206.105", "46.58.128.40", "217.55.166.116", "79.106.217.162", "49.230.251.191", "85.162.86.229",
    "94.102.233.131"
]
# Public but harmless visitors (ordinary traffic from outside the network)
VISITOR_IPS = [
    "93.187.7.241", "80.73.216.109", "201.236.176.234", "119.160.130.118", "41.182.245.176", "190.20.167.169",
    "41.182.115.64", "181.174.122.5", "119.160.181.213", "84.213.218.99", "46.29.223.38", "109.197.59.247",
    "185.158.211.108", "78.100.151.89", "212.30.27.251", "41.83.121.195", "197.216.117.51", "89.74.88.106",
    "31.144.180.123", "201.220.6.60", "178.152.25.241", "41.205.47.151", "186.176.198.70", "201.216.177.195",
    "181.194.120.122", "41.83.76.100"
]
INTERNAL_CLIENTS = [f"192.168.10.{i}" for i in range(10, 50)] + [f"10.0.5.{i}" for i in range(10, 30)]
SERVERS = [f"10.0.0.{i}" for i in range(10, 22)]

FIELDNAMES = ["timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
              "duration", "packet_count", "bytes_transferred", "failed_connections",
              "attack_type"]


def zipf_weights(n, s):
    return [1.0 / ((i + 1) ** s) for i in range(n)]


def make_row(rng, ts, kind, src, dst):
    r = {"timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"), "attack_type": kind, "src_ip": src, "dst_ip": dst,
         "src_port": rng.randint(1024, 65535), "protocol": rng.choice(PROTOCOLS)}

    if kind == "Normal":
        roll = rng.random()
        if roll < 0.06:   # bulk transfer / backup - looks like exfiltration or DoS
            r.update(dst_port=rng.choice([443, 445, 8080]), duration=round(rng.uniform(5, 60), 2),
                     packet_count=rng.randint(300, 1500), bytes_transferred=rng.randint(150000, 900000),
                     failed_connections=0)
        elif roll < 0.11:  # flaky client retrying - looks like scan / brute force
            r.update(dst_port=rng.choice(COMMON_PORTS + [8443, 5000]), duration=round(rng.uniform(0.1, 2), 2),
                     packet_count=rng.randint(3, 40), bytes_transferred=rng.randint(200, 6000),
                     failed_connections=rng.randint(2, 5))
        else:
            r.update(dst_port=rng.choice(COMMON_PORTS), duration=round(rng.uniform(0.1, 5.0), 2),
                     packet_count=rng.randint(5, 200), bytes_transferred=rng.randint(500, 50000),
                     failed_connections=rng.choice([0, 0, 0, 1]))
        return r

    stealth = rng.random() < 0.10   # "low and slow" variant that hides inside normal ranges
    if kind == "Port Scan":
        r.update(dst_port=rng.randint(1, 65535), duration=round(rng.uniform(0.01, 0.2), 2),
                 packet_count=rng.randint(1, 5), bytes_transferred=rng.randint(40, 300),
                 failed_connections=rng.randint(3, 10))
        if stealth:
            r.update(dst_port=rng.choice(COMMON_PORTS), duration=round(rng.uniform(0.2, 1.0), 2),
                     packet_count=rng.randint(3, 12), bytes_transferred=rng.randint(150, 900),
                     failed_connections=rng.randint(1, 3))
    elif kind == "Brute Force":
        r.update(dst_port=rng.choice([22, 3389, 21]), duration=round(rng.uniform(0.1, 1.0), 2),
                 packet_count=rng.randint(10, 40), bytes_transferred=rng.randint(500, 3000),
                 failed_connections=rng.randint(5, 20))
        if stealth:
            r.update(duration=round(rng.uniform(1, 4), 2), packet_count=rng.randint(15, 60),
                     bytes_transferred=rng.randint(1500, 8000), failed_connections=rng.randint(2, 4))
    elif kind == "DoS":
        r.update(dst_port=rng.choice(COMMON_PORTS), duration=round(rng.uniform(0.01, 0.1), 2),
                 packet_count=rng.randint(500, 5000), bytes_transferred=rng.randint(100000, 2000000),
                 failed_connections=rng.randint(0, 3))
        if stealth:
            r.update(duration=round(rng.uniform(0.5, 3), 2), packet_count=rng.randint(250, 600),
                     bytes_transferred=rng.randint(60000, 200000))
    else:  # Data Exfiltration
        r.update(dst_port=rng.choice([443, 8080]), duration=round(rng.uniform(10, 60), 2),
                 packet_count=rng.randint(200, 1000), bytes_transferred=rng.randint(500000, 5000000),
                 failed_connections=rng.choice([0, 1]))
        if stealth:
            r.update(duration=round(rng.uniform(5, 30), 2), packet_count=rng.randint(150, 500),
                     bytes_transferred=rng.randint(120000, 600000))
    return r


def generate(n_rows, seed, days=7, attack_ratio=0.22, labeled=True):
    rng = random.Random(seed)
    # every attacker has ONE main attack type (campaigns are consistent); activity is heavy-tailed
    order = ATTACKER_IPS[:]
    random.Random(1234).shuffle(order)                       # fixed order -> same "busy" attackers in every file
    primary = {ip: KINDS[i % len(KINDS)] for i, ip in enumerate(order)}
    weight = dict(zip(order, zipf_weights(len(order), 0.9)))
    by_kind = {k: [ip for ip in order if primary[ip] == k] for k in KINDS}
    client_w = zipf_weights(len(INTERNAL_CLIENTS), 0.7)

    start = datetime.now() - timedelta(days=days)
    step = timedelta(days=days) / n_rows
    rows = []
    for i in range(n_rows):
        ts = start + step * i + timedelta(seconds=rng.randint(0, 30))
        dst = rng.choice(SERVERS)
        if rng.random() < attack_ratio:
            kind = rng.choice(KINDS)
            if rng.random() < 0.90:                          # external attacker (85% on their main attack type)
                pool = by_kind[kind] if rng.random() < 0.85 else order
                src = rng.choices(pool, weights=[weight[p] for p in pool])[0]
            else:                                            # insider / compromised internal host
                src = rng.choices(INTERNAL_CLIENTS, weights=client_w)[0]
        else:
            kind = "Normal"
            src = rng.choice(VISITOR_IPS) if rng.random() < 0.10 else rng.choices(INTERNAL_CLIENTS, weights=client_w)[0]
        rows.append(make_row(rng, ts, kind, src, dst))
    rng.shuffle(rows)
    return rows


def write_csv(rows, path, labeled=True):
    fields = FIELDNAMES if labeled else FIELDNAMES[:-1]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} rows -> {path}")


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    write_csv(generate(8000, seed=42, days=7), os.path.join(here, "labeled_network_traffic.csv"), labeled=True)
    write_csv(generate(1500, seed=2024, days=3), os.path.join(here, "sample_network_traffic.csv"), labeled=False)