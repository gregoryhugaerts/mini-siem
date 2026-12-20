"""Loads demo sources and events into a running Mini SIEM backend.

Usage:
    python examples/seed_demo.py [API_URL]

API_URL defaults to $MINI_SIEM_API_URL or http://localhost:8000. The API key
is read from $MINI_SIEM_API_KEY and must match the backend's. The data is
generated from a fixed random seed, covering the last 7 days, and includes a
few scenarios worth searching for:

* an SSH brute force from 203.0.113.66 that ends in a successful login as root
* an nmap scan from 198.51.100.23 picked up by Suricata and the firewall
* background noise: normal logins, allowed traffic, low-severity alerts
"""

import os
import random
import sys
from datetime import datetime, timedelta, timezone

import requests

API_URL = (
    sys.argv[1] if len(sys.argv) > 1 else os.environ.get("MINI_SIEM_API_URL", "http://localhost:8000")
).rstrip("/")

API_KEY = os.environ.get("MINI_SIEM_API_KEY")
if not API_KEY:
    sys.exit("Set MINI_SIEM_API_KEY to the backend's API key.")
HEADERS = {"X-API-Key": API_KEY}

rng = random.Random(42)
now = datetime.now(timezone.utc).replace(microsecond=0, tzinfo=None)

INTERNAL = ["10.0.0.5", "10.0.0.12", "10.0.0.20", "10.0.1.7", "10.0.1.15"]
EXTERNAL = ["93.184.216.34", "151.101.1.69", "140.82.112.3", "104.16.132.229"]
USERS = ["alice", "bob", "carol", "deploy"]
BRUTE_IP = "203.0.113.66"
SCAN_IP = "198.51.100.23"


def ts(when: datetime) -> str:
    return when.isoformat()


def random_time(days: int = 7) -> datetime:
    return now - timedelta(seconds=rng.randint(0, days * 24 * 3600))


def create_source(name: str, type_: str, description: str) -> int:
    resp = requests.post(
        f"{API_URL}/sources",
        json={"name": name, "type": type_, "description": description},
        headers=HEADERS,
        timeout=10,
    )
    resp.raise_for_status()
    return resp.json()["id"]


def main():
    ids = create_source("suricata", "ids", "Suricata IDS on the perimeter")
    ssh = create_source("bastion-sshd", "auth", "sshd on the bastion host")
    fw = create_source("edge-firewall", "firewall", "Edge firewall connection log")

    events = []

    def add(source, when, data):
        events.append({"timestamp": ts(when), "source": source, "data": data})

    # Background: normal SSH logins
    for _ in range(40):
        user = rng.choice(USERS)
        add(ssh, random_time(), {
            "program": "sshd", "host": "bastion", "user": user,
            "src_ip": rng.choice(INTERNAL), "outcome": "success",
            "method": rng.choice(["publickey", "publickey", "password"]),
        })
    for _ in range(8):
        add(ssh, random_time(), {
            "program": "sshd", "host": "bastion", "user": rng.choice(USERS),
            "src_ip": rng.choice(INTERNAL), "outcome": "failure", "method": "password",
        })

    # Scenario: SSH brute force ending in a root login, about a day ago
    start = now - timedelta(days=1, hours=2)
    for i in range(60):
        add(ssh, start + timedelta(seconds=i * 7), {
            "program": "sshd", "host": "bastion",
            "user": rng.choice(["root", "admin", "ubuntu", "test", "oracle"]),
            "src_ip": BRUTE_IP, "outcome": "failure", "method": "password",
        })
    add(ssh, start + timedelta(seconds=60 * 7 + 3), {
        "program": "sshd", "host": "bastion", "user": "root",
        "src_ip": BRUTE_IP, "outcome": "success", "method": "password",
    })
    add(ids, start + timedelta(seconds=90), {
        "event_type": "alert", "src_ip": BRUTE_IP, "dest_ip": "10.0.0.2",
        "dest_port": 22, "proto": "TCP",
        "alert": {"signature": "ET SCAN Potential SSH Scan", "severity": 2,
                  "category": "Attempted Information Leak", "signature_id": 2001219},
    })

    # Scenario: port scan, about three days ago
    scan = now - timedelta(days=3, hours=5)
    for i, port in enumerate([21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 5432, 8080]):
        add(fw, scan + timedelta(seconds=i), {
            "action": "block", "src_ip": SCAN_IP, "dest_ip": "10.0.0.2",
            "dest_port": port, "proto": "TCP", "rule": "default-deny-inbound",
        })
    add(ids, scan + timedelta(seconds=2), {
        "event_type": "alert", "src_ip": SCAN_IP, "dest_ip": "10.0.0.2",
        "dest_port": 22, "proto": "TCP",
        "alert": {"signature": "ET SCAN NMAP -sS window 1024", "severity": 2,
                  "category": "Attempted Information Leak", "signature_id": 2009582},
    })
    add(ids, scan + timedelta(seconds=9), {
        "event_type": "alert", "src_ip": SCAN_IP, "dest_ip": "10.0.0.2",
        "dest_port": 3389, "proto": "TCP",
        "alert": {"signature": "ET SCAN Suspicious inbound to MSSQL port 1433", "severity": 2,
                  "category": "Potentially Bad Traffic", "signature_id": 2010935},
    })

    # Background: low-severity IDS alerts from internal hosts
    noise = [
        ("ET POLICY curl User-Agent Outbound", 3, "Attempted Information Leak"),
        ("ET INFO Python-urllib/ Suspicious User Agent", 3, "Attempted Information Leak"),
        ("ET POLICY GNU/Linux APT User-Agent Outbound", 3, "Not Suspicious Traffic"),
        ("ET DNS Query for .onion proxy domain", 1, "Potentially Bad Traffic"),
    ]
    for _ in range(25):
        sig, sev, cat = rng.choice(noise)
        add(ids, random_time(), {
            "event_type": "alert", "src_ip": rng.choice(INTERNAL),
            "dest_ip": rng.choice(EXTERNAL), "dest_port": rng.choice([80, 443, 53]),
            "proto": "TCP",
            "alert": {"signature": sig, "severity": sev, "category": cat,
                      "signature_id": 2000000 + rng.randint(1000, 9999)},
        })

    # Background: allowed outbound traffic
    for _ in range(40):
        add(fw, random_time(), {
            "action": "allow", "src_ip": rng.choice(INTERNAL),
            "dest_ip": rng.choice(EXTERNAL), "dest_port": rng.choice([80, 443, 443, 53]),
            "proto": rng.choice(["TCP", "TCP", "UDP"]), "rule": "allow-outbound",
        })

    events.sort(key=lambda e: e["timestamp"])
    resp = requests.post(f"{API_URL}/events", json=events, headers=HEADERS, timeout=30)
    resp.raise_for_status()
    print(f"Created 3 sources and {resp.json()['created']} events at {API_URL}")


if __name__ == "__main__":
    main()
