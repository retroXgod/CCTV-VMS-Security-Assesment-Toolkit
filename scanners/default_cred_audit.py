#!/usr/bin/env python3
"""
default_cred_audit.py
Read-only check for the PRESENCE of default-credential admin pages on CCTV/VMS devices.
Does NOT attempt to log in. Only reports whether known default admin endpoints exist
and whether they appear to require authentication.

Usage:
    python3 default_cred_audit.py --target 192.168.1.100
    python3 default_cred_audit.py --target-file targets.txt --output reports/default_cred.json

Authorization: only run against systems you own or have written authorization to test.
"""
import argparse
import concurrent.futures as cf
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

# Known default admin endpoints for major CCTV/VMS vendors.
# Each entry: (vendor, port, path, use_ssl, expected_status_if_default)
DEFAULT_ENDPOINTS = [
    # Hikvision
    ("hikvision", 80,  "/doc/page/login.asp", False, [200, 401]),
    ("hikvision", 80,  "/ISAPI/System/deviceInfo", False, [200, 401]),
    ("hikvision", 8000, "/", False, [200, 401]),
    # Dahua
    ("dahua",     80,  "/", False, [200, 401]),
    ("dahua",     80,  "/cgi-bin/magicBox.cgi?action=getSystemInfo", False, [200, 401]),
    ("dahua",     37777, "/", False, [200, 401]),
    # Axis
    ("axis",      80,  "/", False, [200, 401]),
    ("axis",      80,  "/axis-cgi/admin/param.cgi?action=list", False, [200, 401]),
    # Uniview
    ("uniview",   80,  "/", False, [200, 401]),
    ("uniview",   8899, "/", False, [200, 401]),
    # Reolink
    ("reolink",   80,  "/", False, [200, 401]),
    # Bosch
    ("bosch",     80,  "/", False, [200, 401]),
    # Hanwha / Wisenet
    ("hanwha",    80,  "/", False, [200, 401]),
    ("hanwha",    80,  "/stw-cgi/system.cgi?msubmenu=systeminfo&action=view", False, [200, 401]),
    # Vivotek
    ("vivotek",   80,  "/", False, [200, 401]),
    # Avigilon
    ("avigilon",  80,  "/", False, [200, 401]),
    # Milestone / XProtect
    ("milestone", 80,  "/", False, [200, 401]),
    # Genetec
    ("genetec",   80,  "/", False, [200, 401]),
    # Blue Iris
    ("blue_iris", 80,  "/", False, [200, 401]),
    # iSpy / Agent DVR
    ("ispy",      80,  "/", False, [200, 401]),
    ("agent_dvr", 80,  "/", False, [200, 401]),
    # ZoneMinder
    ("zoneminder", 80, "/", False, [200, 401]),
    ("zoneminder", 9000, "/", False, [200, 401]),
    # Frigate
    ("frigate",   5000, "/", False, [200, 401]),
    ("frigate",   80,  "/", False, [200, 401]),
    # Shinobi
    ("shinobi",   8080, "/", False, [200, 401]),
    # Nx Witness
    ("nx_witness", 7001, "/", False, [200, 401]),
    # Pelco
    ("pelco",     80,  "/", False, [200, 401]),
    # GeoVision
    ("geovision", 80,  "/", False, [200, 401]),
    # Amcrest
    ("amcrest",   80,  "/", False, [200, 401]),
    # Foscam
    ("foscam",    80,  "/", False, [200, 401]),
    # Lorex
    ("lorex",     80,  "/", False, [200, 401]),
    # Swann
    ("swann",     80,  "/", False, [200, 401]),
    # Ubiquiti UniFi Protect
    ("ubiquiti",  443, "/", True,  [200, 401]),
    # Synology Surveillance Station
    ("synology",  5000, "/", False, [200, 401]),
    ("synology",  9900, "/", False, [200, 401]),
    # QNAP
    ("qnap",      8080, "/", False, [200, 401]),
    # Ezviz
    ("ezviz",     80,  "/", False, [200, 401]),
    # Imou
    ("imou",      80,  "/", False, [200, 401]),
    # Arlo
    ("arlo",      80,  "/", False, [200, 401]),
    # Ring
    ("ring",      80,  "/", False, [200, 401]),
    # Nest
    ("nest",      80,  "/", False, [200, 401]),
    # TP-Link / Tapo
    ("tp_link",   80,  "/", False, [200, 401]),
    # OpenIPC
    ("openipc",   80,  "/", False, [200, 401]),
]

# Known default credentials (for AWARENESS only — never used to log in)
KNOWN_DEFAULTS = {
    "hikvision": [("admin", "12345"), ("admin", "admin")],
    "dahua":     [("admin", "admin"), ("admin", "888888")],
    "axis":      [("root", "pass"), ("admin", "admin")],
    "uniview":   [("admin", "123456")],
    "reolink":   [("admin", "")],
    "bosch":     [("admin", "admin"), ("service", "service")],
    "hanwha":    [("admin", "4321")],
    "vivotek":   [("root", "pass")],
    "avigilon":  [("admin", "admin"), ("administrator", "")],
    "milestone": [("admin", "")],
    "genetec":   [("admin", "admin")],
    "blue_iris": [("admin", "admin")],
    "ispy":      [("admin", "admin")],
    "agent_dvr": [("admin", "admin")],
    "zoneminder": [("admin", "admin")],
    "frigate":   [("admin", "")],
    "shinobi":   [("admin@shinobi.video", "admin")],
    "nx_witness": [("admin", "admin")],
    "pelco":     [("admin", "admin")],
    "geovision": [("admin", "admin")],
    "amcrest":   [("admin", "admin"), ("admin", "password")],
    "foscam":    [("admin", "")],
    "lorex":     [("admin", "admin"), ("admin", "12345")],
    "swann":     [("admin", "admin"), ("admin", "12345")],
    "ubiquiti":  [("ubnt", "ubnt")],
    "synology":  [("admin", "")],
    "qnap":      [("admin", "admin")],
    "ezviz":     [("admin", "admin")],
    "imou":      [("admin", "admin")],
    "arlo":      [("admin", "admin")],
    "ring":      [("admin", "admin")],
    "nest":      [("admin", "admin")],
    "tp_link":   [("admin", "admin")],
    "openipc":   [("root", "")],
}

def http_check(host, port, path, use_ssl, timeout=5.0):
    scheme = "https" if use_ssl else "http"
    url = f"{scheme}://{host}:{port}{path}"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "retroXgod-default-cred-audit/1.0"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, dict(r.headers), r.read(8192)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(8192)
        except Exception:
            body = b""
        return e.code, dict(e.headers or {}), body
    except Exception:
        return None

def audit_host(host, timeout=5.0):
    findings = []
    for vendor, port, path, use_ssl, expected in DEFAULT_ENDPOINTS:
        r = http_check(host, port, path, use_ssl, timeout=timeout)
        if not r:
            continue
        status, hdrs, body = r
        if status is None or status not in expected:
            continue
        body_str = ""
        try:
            body_str = body.decode("utf-8", errors="replace")[:4096]
        except Exception:
            pass
        # Heuristic: if 200 with no auth challenge, admin page is publicly reachable
        publicly_reachable = (status == 200)
        # Check for auth challenge header
        www_auth = (hdrs or {}).get("WWW-Authenticate", "")
        if www_auth:
            publicly_reachable = False
        findings.append({
            "vendor": vendor,
            "port": port,
            "path": path,
            "https": use_ssl,
            "status": status,
            "publicly_reachable": publicly_reachable,
            "auth_challenge": bool(www_auth),
            "known_defaults": KNOWN_DEFAULTS.get(vendor, []),
            "body_excerpt": body_str[:200],
        })
    return {
        "host": host,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "findings": findings,
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", "-t", action="append")
    ap.add_argument("--target-file")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--output", "-o", default="reports/default_cred.json")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    targets = []
    if args.target:
        targets.extend(args.target)
    if args.target_file:
        with open(args.target_file) as f:
            targets.extend([l.strip() for l in f if l.strip()])
    if not targets:
        ap.error("Provide --target or --target-file")

    results = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(audit_host, t, args.timeout): t for t in targets}
        for fut in cf.as_completed(futs):
            t = futs[fut]
            try:
                r = fut.result()
            except Exception as e:
                r = {"host": t, "error": str(e)}
            results.append(r)
            if not args.quiet:
                pub = sum(1 for f in r.get("findings", []) if f.get("publicly_reachable"))
                print(f"  {t:<25} endpoints={len(r.get('findings', []))} public={pub}")

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        json.dump(results, f, indent=2)
    if not args.quiet:
        print(f"\n[+] wrote {out}")

if __name__ == "__main__":
    main()
