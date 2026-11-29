#!/usr/bin/env python3
"""
cve_stats.py
Print summary statistics for the local CVE database.

Usage:
    python3 tools/cve_stats.py
    python3 tools/cve_stats.py --vendor hikvision
"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CVE_DIR = ROOT / "cves"
INDEX_CSV = CVE_DIR / "INDEX.csv"
RAW_DIR = CVE_DIR / "raw"

def load_all():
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
    rows = []
    for jp in sorted(RAW_DIR.glob("*.json")):
        vendor = jp.stem
        with open(jp) as f:
            cves = json.load(f)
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
            })
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor")
    args = ap.parse_args()

    rows = load_all()
    if args.vendor:
        rows = [r for r in rows if r["vendor"] == args.vendor]

    if not rows:
        print("No CVEs found.")
        return

    print(f"=== CVE Database Statistics ===\n")
    print(f"Total CVEs: {len(rows)}")
    print(f"Vendors:    {len(set(r['vendor'] for r in rows))}")

    # By vendor
    by_vendor = Counter(r["vendor"] for r in rows)
    print(f"\nBy vendor:")
    for v, c in by_vendor.most_common():
        print(f"  {v:<20} {c}")

    # By severity
    by_sev = Counter(r["severity"] or "UNKNOWN" for r in rows)
    print(f"\nBy severity:")
    for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        if by_sev.get(s):
            print(f"  {s:<10} {by_sev[s]}")

    # By year
    by_year = Counter((r["published"] or "")[:4] for r in rows)
    print(f"\nBy year:")
    for y in sorted(by_year.keys()):
        print(f"  {y}  {by_year[y]}")

    # Top CVSS
    scored = [r for r in rows if r["score"] is not None]
    scored.sort(key=lambda r: r["score"], reverse=True)
    print(f"\nTop 10 by CVSS:")
    for r in scored[:10]:
        print(f"  [{r['score']:>4} {r['severity']:<8}] {r['id']}  {r['vendor']}  "
              f"{(r['description'] or '')[:80]}")

if __name__ == "__main__":
    main()
