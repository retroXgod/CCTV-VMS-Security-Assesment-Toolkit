#!/usr/bin/env python3
"""
cve_lookup.py
Local CVE lookup against the retroXgod CVE database (cves/INDEX.csv or cves/raw/*.json).
Search by vendor, CVE id, keyword, severity, or CVSS range.

Usage:
    python3 cve_lookup.py --vendor hikvision --severity CRITICAL
    python3 cve_lookup.py --cve CVE-2024-29947
    python3 cve_lookup.py --keyword "command injection" --min-cvss 7.0
    python3 cve_lookup.py --vendor dahua --year 2024
"""
import argparse
import csv
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CVE_DIR = ROOT / "cves"
RAW_DIR = CVE_DIR / "raw"
INDEX_CSV = CVE_DIR / "INDEX.csv"

def load_index():
    """Load the consolidated INDEX.csv, or fall back to per-vendor raw JSON."""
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
    if not RAW_DIR.exists():
        print(f"[!] No CVE data found. Run tools/fetch_nvd_cves.py first.", file=sys.stderr)
        sys.exit(1)
    rows = []
    for jp in sorted(RAW_DIR.glob("*.json")):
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
            refs = [r.get("url") for r in c.get("references", [])][:5]
            rows.append({
                "vendor": vendor,
                "id": c.get("id", ""),
                "published": c.get("published", ""),
                "score": score,
                "severity": severity,
                "description": en[:400],
                "refs": "; ".join(refs),
            })
    if not rows:
        print(f"[!] No CVE data found. Run tools/fetch_nvd_cves.py first.", file=sys.stderr)
        sys.exit(1)
    return rows

def load_vendor_raw(vendor):
    """Load raw NVD JSON for a vendor."""
    p = RAW_DIR / f"{vendor}.json"
    if not p.exists():
        return []
    with open(p) as f:
        return json.load(f)

def filter_rows(rows, args):
    out = []
    for r in rows:
        if args.vendor and r["vendor"] != args.vendor:
            continue
        if args.cve and r["id"].upper() != args.cve.upper():
            continue
        if args.severity and (r["severity"] or "").upper() != args.severity.upper():
            continue
        if args.min_cvss is not None and (r["score"] is None or r["score"] < args.min_cvss):
            continue
        if args.max_cvss is not None and (r["score"] is None or r["score"] > args.max_cvss):
            continue
        if args.year:
            yr = (r.get("published") or "")[:4]
            if yr != str(args.year):
                continue
        if args.keyword:
            kw = args.keyword.lower()
            hay = (r["id"] + " " + (r["description"] or "") + " " + r["vendor"]).lower()
            if kw not in hay:
                continue
        out.append(r)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor")
    ap.add_argument("--cve")
    ap.add_argument("--severity", choices=["LOW","MEDIUM","HIGH","CRITICAL"])
    ap.add_argument("--min-cvss", type=float)
    ap.add_argument("--max-cvss", type=float)
    ap.add_argument("--year", type=int)
    ap.add_argument("--keyword")
    ap.add_argument("--full", action="store_true", help="show full description")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--limit", type=int, default=50)
    args = ap.parse_args()

    rows = load_index()
    rows = filter_rows(rows, args)
    rows.sort(key=lambda r: (r.get("score") or 0), reverse=True)
    rows = rows[:args.limit]

    if args.json:
        print(json.dumps(rows, indent=2))
        return

    if not rows:
        print("No matches.")
        return

    print(f"{'CVE':<18} {'Vendor':<14} {'Pub':<11} {'CVSS':<5} {'Sev':<9} Description")
    print("-" * 100)
    for r in rows:
        desc = (r["description"] or "").replace("\n", " ")
        if not args.full and len(desc) > 70:
            desc = desc[:67] + "..."
        print(f"{r['id']:<18} {r['vendor']:<14} {(r['published'] or '')[:10]:<11} "
              f"{(r['score'] if r['score'] is not None else '')!s:<5} "
              f"{(r['severity'] or ''):<9} {desc}")
    print(f"\n{len(rows)} result(s)")

if __name__ == "__main__":
    main()
