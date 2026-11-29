#!/usr/bin/env python3
"""
cve_matcher.py
Match a cctv_recon.py result against the local CVE database and flag
potentially-vulnerable devices.

Usage:
    python3 cve_matcher.py --recon reports/cctv_recon.json
    python3 cve_matcher.py --recon reports/cctv_recon.json --vendor hikvision --min-cvss 7.0
    python3 cve_matcher.py --recon reports/cctv_recon.json --json --output reports/cve_matches.json

This is a heuristic matcher — it correlates vendor guess + exposed services
with CVEs in the local DB. It does NOT confirm exploitability; it produces
a prioritized list of CVEs to investigate further.
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CVE_DIR = ROOT / "cves"
INDEX_CSV = CVE_DIR / "INDEX.csv"

# Map of (vendor, exposed service/path) -> CVE category hints
SERVICE_HINTS = {
    "rtsp":   ["rtsp", "buffer overflow", "stream", "denial of service"],
    "isapi":  ["isapi", "hikvision", "command injection", "authentication bypass"],
    "onvif":  ["onvif", "ws-discovery", "soap"],
    "web":    ["cross-site", "xss", "csrf", "directory traversal", "file upload"],
    "dahua":  ["dahua", "ssdp", "upnp"],
    "hikvision": ["hikvision", "isapi", "command injection"],
    "uniview": ["uniview"],
    "zoneminder": ["zoneminder", "sql injection", "xss"],
    "frigate": ["frigate"],
    "shinobi": ["shinobi"],
    "blue_iris": ["blue iris"],
    "agent_dvr": ["agent dvr", "ispy"],
    "ispy":   ["ispy"],
    "milestone": ["milestone", "xprotect"],
    "genetec": ["genetec"],
    "avigilon": ["avigilon"],
    "synology": ["synology surveillance"],
    "qnap":    ["qnap surveillance"],
    "ubiquiti": ["unifi protect", "ubiquiti"],
}

def load_cve_db():
    if INDEX_CSV.exists():
        rows = []
        with open(INDEX_CSV) as f:
            for r in csv.DictReader(f):
                try:
                    r["score"] = float(r["score"]) if r["score"] else None
                except ValueError:
                    r["score"] = None
                rows.append(r)
        return rows
    # Fallback: build from cves/raw/*.json
    raw_dir = CVE_DIR / "raw"
    if not raw_dir.exists():
        print(f"[!] No CVE data found. Run tools/fetch_nvd_cves.py first.", file=sys.stderr)
        sys.exit(1)
    rows = []
    for jp in sorted(raw_dir.glob("*.json")):
        vendor = jp.stem
        try:
            with open(jp) as f:
                cves = json.load(f)
        except Exception:
            continue
        for c in cves:
            descs = c.get("descriptions", [])
            en = next((d["value"] for d in descs if d.get("lang") == "en"), "")
            metrics = c.get("metrics", {})
            score = None; severity = ""
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics and metrics[key]:
                    m = metrics[key][0].get("cvssData", {})
                    score = m.get("baseScore")
                    severity = m.get("baseSeverity", "")
                    break
            rows.append({
                "vendor": vendor,
                "id": c.get("id", ""),
                "published": c.get("published", ""),
                "score": score,
                "severity": severity,
                "description": en[:400],
                "refs": "",
            })
    if not rows:
        print(f"[!] No CVE data found. Run tools/fetch_nvd_cves.py first.", file=sys.stderr)
        sys.exit(1)
    return rows

def vendor_match_score(cve_vendor, recon_vendor):
    if not cve_vendor or not recon_vendor:
        return 0
    a, b = cve_vendor.lower(), recon_vendor.lower()
    if a == b:
        return 1.0
    if a in b or b in a:
        return 0.8
    # partial
    for tok in a.split():
        if tok in b:
            return 0.5
    return 0.0

def service_match_score(cve_text, exposed_services):
    if not cve_text:
        return 0
    text = cve_text.lower()
    best = 0
    for svc in exposed_services:
        hints = SERVICE_HINTS.get(svc, [svc])
        for h in hints:
            if h.lower() in text:
                best = max(best, 0.6)
                break
    return best

def match_for_host(host_result, cve_db, min_cvss=None, vendor_filter=None):
    vendor = (host_result.get("vendor_guess") or "").lower()
    exposed = set()
    for p in host_result.get("open_ports", []):
        exposed.add(p.get("service", ""))
    for h in host_result.get("http", []):
        path = h.get("path", "")
        if "isapi" in path: exposed.add("isapi")
        if "onvif" in path: exposed.add("onvif")
        if "zoneminder" in path: exposed.add("zoneminder")
        if "frigate" in path: exposed.add("frigate")
        if "shinobi" in path: exposed.add("shinobi")
        if "blue" in path: exposed.add("blue_iris")
        if "agent" in path: exposed.add("agent_dvr")
        if "ispy" in path: exposed.add("ispy")
        if "xprotect" in path: exposed.add("milestone")
        if "genetec" in path: exposed.add("genetec")
        if "avigilon" in path: exposed.add("avigilon")
        if "synology" in path: exposed.add("synology")
        if "qnap" in path: exposed.add("qnap")
        if "unifi" in path: exposed.add("ubiquiti")
    if any(p["port"] == 554 for p in host_result.get("open_ports", [])):
        exposed.add("rtsp")
    if host_result.get("onvif"):
        exposed.add("onvif")

    matches = []
    for cve in cve_db:
        if min_cvss is not None and (cve["score"] is None or cve["score"] < min_cvss):
            continue
        if vendor_filter and cve["vendor"] != vendor_filter:
            continue
        v_score = vendor_match_score(cve["vendor"], vendor)
        if v_score == 0:
            continue
        s_score = service_match_score(cve["description"], exposed)
        if s_score == 0 and not exposed:
            continue
        # combined score
        combined = (v_score * 0.6) + (s_score * 0.4)
        if combined < 0.3:
            continue
        matches.append({
            "cve": cve["id"],
            "vendor": cve["vendor"],
            "published": cve["published"],
            "cvss": cve["score"],
            "severity": cve["severity"],
            "description": cve["description"][:300],
            "match_score": round(combined, 2),
            "vendor_score": v_score,
            "service_score": s_score,
        })
    matches.sort(key=lambda m: (m["match_score"], m["cvss"] or 0), reverse=True)
    return matches

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--recon", required=True)
    ap.add_argument("--min-cvss", type=float)
    ap.add_argument("--vendor")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--output", "-o")
    ap.add_argument("--limit", type=int, default=20, help="max CVEs per host")
    args = ap.parse_args()

    with open(args.recon) as f:
        recon = json.load(f)
    cve_db = load_cve_db()

    out = {}
    for host in recon:
        h = host.get("host", "?")
        matches = match_for_host(host, cve_db, args.min_cvss, args.vendor)
        out[h] = {
            "vendor_guess": host.get("vendor_guess"),
            "open_ports": host.get("open_ports"),
            "evidence": host.get("evidence", []),
            "cve_matches": matches[:args.limit],
        }

    if args.json or args.output:
        if args.output:
            Path(args.output).parent.mkdir(parents=True, exist_ok=True)
            with open(args.output, "w") as f:
                json.dump(out, f, indent=2)
            print(f"[+] wrote {args.output}")
        if args.json and not args.output:
            print(json.dumps(out, indent=2))
        return

    # human-readable
    for h, data in out.items():
        print(f"\n=== {h} ===")
        print(f"  vendor: {data['vendor_guess'] or '?'}")
        print(f"  open:   {','.join(str(p['port']) for p in data['open_ports']) or '-'}")
        if data["evidence"]:
            print(f"  evidence:")
            for e in data["evidence"]:
                print(f"    - {e}")
        ms = data["cve_matches"]
        if not ms:
            print("  no CVE matches")
            continue
        print(f"  top {len(ms)} CVE match(es):")
        for m in ms:
            print(f"    [{m['cvss'] or '-':>4} {m['severity'] or '?':<8}] "
                  f"{m['cve']}  match={m['match_score']}  {m['description'][:90]}")

if __name__ == "__main__":
    main()
