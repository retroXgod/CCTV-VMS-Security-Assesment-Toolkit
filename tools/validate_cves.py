#!/usr/bin/env python3
"""
validate_cves.py
Removes false positives from the CVE database.

The NVD keyword search is broad: e.g. keyword "security center" (Genetec) also
matches Cisco Secure Firewall Management Center and Tenable Security Center.
This script validates each CVE by requiring the vendor name or one of its
known product names to appear in the CVE description or affected-products data.

Usage:
    python3 tools/validate_cves.py            # validate + rewrite cves/raw/ and INDEX
    python3 tools/validate_cves.py --dry-run  # show what would be removed
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "cves" / "raw"
INDEX_CSV = ROOT / "cves" / "INDEX.csv"
INDEX_MD = ROOT / "cves" / "INDEX.md"

# Vendor -> accepted identifiers (case-insensitive).
# A CVE is kept only if at least one identifier appears in the description
# or in the CPE/product data.
ACCEPT = {
    "hikvision":  ["hikvision", "isecure center", "csmp", "ds-", "hik"],
    "dahua":      ["dahua", "dss platform", "imou"],
    "axis":       ["axis communications", "axis camera", "axis ", "axis-", "axcam"],
    "uniview":    ["uniview", "unv "],
    "tvt":        ["tvt digital", "tvt "],
    "reolink":    ["reolink"],
    "bosch":      ["bosch security", "bosch surveillance", "bvms", "bosch ip"],
    "hanwha":     ["hanwha", "wisenet", "techwin"],
    "vivotek":    ["vivotek"],
    "cp_plus":    ["cp plus", "cp-plus", "adani"],
    "avigilon":   ["avigilon", "motorola solutions", "cloud vms"],
    "milestone":  ["milestone", "xprotect"],
    "genetec":    ["genetec", "security center ssql", "omnicast", "sipelia"],
    "blue_iris":  ["blue iris", "perspective software"],
    "ispy":       ["ispy", "ispyconnect"],
    "agent_dvr":  ["agent dvr", "ispy agent"],
    "zoneminder": ["zoneminder"],
    "frigate":    ["frigate"],
    "shinobi":    ["shinobi"],
    "nx_witness": ["nx witness", "network optix"],
    "pelco":      ["pelco"],
    "arecont":    ["arecont"],
    "geovision":  ["geovision", "geo vision"],
    "tiandy":     ["tiandy"],
    "zkvision":   ["zkvision", "zkteco"],
    "lorex":      ["lorex"],
    "swann":      ["swann"],
    "amcrest":    ["amcrest"],
    "foscam":     ["foscam"],
    "dlink":      ["d-link", "dlink"],
    "tp_link":    ["tp-link", "tp link", "tapo"],
    "ezviz":      ["ezviz", "hikvision ezviz"],
    "imou":       ["imou"],
    "nest":       ["nest cam", "nest camera", "google nest", "nest doorbell"],
    "ring":       ["ring doorbell", "ring camera", "ring video", "amazon ring", "ring app"],
    "arlo":       ["arlo"],
    "ubiquiti":   ["ubiquiti", "unifi protect", "unifi camera", "ui.com", "unifi nvr"],
    "synology":   ["synology surveillance", "surveillance station", "synology"],
    "qnap":       ["qnap surveillance", "qvr", "quadrant"],
    "openipc":    ["openipc"],
}

def cve_text(cve):
    """Concatenate description + CPE criteria for matching."""
    parts = []
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            parts.append(d.get("value", ""))
    for cfg in cve.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                parts.append(m.get("criteria", ""))
    # also affected data (newer format)
    for aff in cve.get("affected", []) or []:
        parts.append(str(aff.get("vendor", "")))
        parts.append(str(aff.get("product", "")))
        for ad in aff.get("affectedData", []) or []:
            parts.append(str(ad.get("vendor", "")))
            parts.append(str(ad.get("product", "")))
    return " ".join(parts).lower()

def validate_vendor(vendor, cves):
    """Return (kept, removed) lists."""
    accept = ACCEPT.get(vendor)
    if accept is None:
        # No rule: keep everything (log a note)
        return cves, []
    kept, removed = [], []
    for c in cves:
        text = cve_text(c)
        if any(a.lower() in text for a in accept):
            kept.append(c)
        else:
            removed.append(c)
    return kept, removed

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if not RAW_DIR.exists():
        print("[!] cves/raw not found. Run tools/fetch_nvd_cves.py first.", file=sys.stderr)
        sys.exit(1)

    total_kept = 0
    total_removed = 0
    all_rows = []

    for jp in sorted(RAW_DIR.glob("*.json")):
        vendor = jp.stem
        with open(jp) as f:
            cves = json.load(f)
        kept, removed = validate_vendor(vendor, cves)
        total_kept += len(kept)
        total_removed += len(removed)
        if removed:
            print(f"[{vendor}] keep {len(kept)}, remove {len(removed)}:")
            for c in removed:
                desc = ""
                for d in c.get("descriptions", []):
                    if d.get("lang") == "en":
                        desc = d.get("value", "")[:110]
                        break
                print(f"    - {c.get('id')}: {desc}")
        if not args.dry_run:
            with open(jp, "w") as f:
                json.dump(kept, f, indent=2)
        for c in kept:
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
            all_rows.append({
                "vendor": vendor,
                "id": c.get("id", ""),
                "published": c.get("published", ""),
                "score": score,
                "severity": severity,
                "description": en[:400],
                "refs": "; ".join(refs),
            })

    print(f"\nTotal: keep {total_kept}, remove {total_removed}")
    if args.dry_run:
        return

    # Rewrite index
    all_rows.sort(key=lambda r: (r["vendor"], r["id"]))
    with open(INDEX_CSV, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["vendor","id","published","score","severity","description","refs"])
        w.writeheader()
        for r in all_rows:
            w.writerow(r)
    print(f"[+] rewrote {INDEX_CSV} ({len(all_rows)} rows)")

    with open(INDEX_MD, "w") as f:
        f.write("# retroXgod — CCTV/VMS CVE Index\n\n")
        f.write(f"Total CVEs: **{len(all_rows)}** across "
                f"**{len(set(r['vendor'] for r in all_rows))}** vendors\n\n")
        f.write("Validated: description/CPE must mention the vendor or a known product.\n\n")
        f.write("| Vendor | CVE | Published | CVSS | Severity | Description |\n")
        f.write("|---|---|---|---|---|---|\n")
        for r in all_rows:
            desc = (r["description"] or "").replace("|", "\\|").replace("\n", " ")[:200]
            f.write(f"| {r['vendor']} | [{r['id']}](https://nvd.nist.gov/vuln/detail/{r['id']}) | "
                    f"{(r['published'] or '')[:10]} | {r['score'] or ''} | {r['severity'] or ''} | {desc} |\n")
    print(f"[+] rewrote {INDEX_MD}")

if __name__ == "__main__":
    main()
