#!/usr/bin/env python3
"""
fetch_nvd_cves.py
Pulls CVEs from NVD (CVE 2.0 API) for major CCTV/IP-camera/VMS vendors.
Last 36 months. Saves raw JSON per vendor + a consolidated CSV/Markdown index.

Usage:
    python3 fetch_nvd_cves.py [--vendor hikvision] [--months 36] [--out cves/]

NVD API docs: https://nvd.nist.gov/developers/v2
Rate limit: 5 req / 30 sec without API key, 50 req / 30 sec with key.
"""
import argparse
import csv
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Major CCTV / IP-camera / NVR / VMS vendors and product keywords.
# Each entry: (vendor_key, list of keyword search terms)
VENDORS = {
    "hikvision":   ["hikvision"],
    "dahua":       ["dahua"],
    "axis":        ["axis communications", "axis camera"],
    "uniview":     ["uniview", "uniview technologies"],
    "tvt":         ["tvt digital", "tvt cameras"],
    "reolink":     ["reolink"],
    "bosch":       ["bosch security", "bosch surveillance"],
    "hanwha":      ["hanwha vision", "hanwha techwin", "wisenet"],
    "vivotek":     ["vivotek"],
    "cp_plus":     ["cp plus", "cp-plus"],
    "avigilon":    ["avigilon", "motorola solutions"],
    "milestone":   ["milestone systems", "xprotect"],
    "genetec":     ["genetec", "security center"],
    "blue_iris":   ["blue iris"],
    "ispy":        ["ispy", "ispyconnect"],
    "agent_dvr":   ["agent dvr", "ispy agent"],
    "zoneminder":  ["zoneminder"],
    "frigate":     ["frigate nvr"],
    "shinobi":     ["shinobi", "moeiscool shinobi"],
    "nx_witness":  ["nx witness", "network optix"],
    "pelco":       ["pelco"],
    "arecont":     ["arecont vision"],
    "geovision":   ["geovision"],
    "huawei":      ["huawei ip camera", "huawei ivs"],   # some CCTV overlap
    "tiandy":      ["tiandy"],
    "zkvision":    ["zkvision", "zkteco camera"],
    "lorex":       ["lorex", "lorex technology"],
    "swann":       ["swann communications"],
    "amcrest":     ["amcrest"],
    "foscam":      ["foscam"],
    "dlink":       ["d-link camera", "dlink camera"],
    "tp_link":     ["tp-link camera", "tapo camera"],
    "ezviz":       ["ezviz"],
    "imou":        ["imou"],
    "nest":        ["nest cam", "nest camera"],
    "ring":        ["ring doorbell", "ring camera"],
    "arlo":        ["arlo"],
    "ubiquiti":    ["ubiquiti unifi protect", "unifi camera"],
    "synology":    ["synology surveillance", "synology camera"],
    "qnap":        ["qnap surveillance"],
    "openipc":     ["openipc"],
}

def nvd_query(keyword, pub_start, pub_end, results_per_page=2000, start_index=0):
    """Query NVD CVE 2.0 API. Returns parsed JSON or None."""
    params = {
        "keywordSearch": keyword,
        "pubStartDate": pub_start,
        "pubEndDate":   pub_end,
        "resultsPerPage": results_per_page,
        "startIndex":    start_index,
    }
    url = NVD_API + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "retroXgod-cve-fetcher/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        body = ""
        try:
            body = e.read().decode(errors="replace")[:200]
        except Exception:
            pass
        print(f"  [!] HTTP {e.code} for keyword={keyword!r} [{pub_start}..{pub_end}]: {e.reason} {body}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"  [!] Error for keyword={keyword!r}: {e}", file=sys.stderr)
        return None

def chunked_windows(start_dt, end_dt, chunk_days=120):
    """Yield (start, end) tuples covering [start_dt, end_dt] in <=chunk_days slices."""
    cur = start_dt
    while cur < end_dt:
        nxt = min(cur + timedelta(days=chunk_days), end_dt)
        yield (cur.strftime("%Y-%m-%dT%H:%M:%S.000"),
               nxt.strftime("%Y-%m-%dT%H:%M:%S.000"))
        cur = nxt

def fetch_vendor(vendor_key, keywords, start_dt, end_dt, out_dir, sleep_sec=6.5):
    """Fetch all CVEs for a vendor across its keywords. Deduplicate by CVE id.
    Chunks the date range into 120-day windows (NVD limit)."""
    seen = {}
    for kw in keywords:
        print(f"  -> keyword: {kw}")
        for pub_start, pub_end in chunked_windows(start_dt, end_dt):
            data = nvd_query(kw, pub_start, pub_end)
            if not data:
                time.sleep(sleep_sec)
                continue
            vulns = data.get("vulnerabilities", [])
            for v in vulns:
                c = v.get("cve", {})
                cid = c.get("id")
                if not cid or cid in seen:
                    continue
                seen[cid] = c
            total = data.get("totalResults", 0)
            print(f"     [{pub_start[:10]}..{pub_end[:10]}] got {len(vulns)} (totalResults={total})")
            time.sleep(sleep_sec)  # respect rate limit
    if not seen:
        return []
    out_path = os.path.join(out_dir, f"{vendor_key}.json")
    with open(out_path, "w") as f:
        json.dump(list(seen.values()), f, indent=2)
    print(f"  [+] wrote {len(seen)} CVEs -> {out_path}")
    return list(seen.values())

def cve_summary(cve):
    """Extract a compact summary from a CVE record."""
    cid = cve.get("id", "")
    descs = cve.get("descriptions", [])
    en = next((d["value"] for d in descs if d.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    cvss = None
    severity = ""
    score = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            m = metrics[key][0].get("cvssData", {})
            score = m.get("baseScore")
            severity = m.get("baseSeverity", "")
            cvss = m
            break
    refs = [r.get("url") for r in cve.get("references", [])][:5]
    published = cve.get("published", "")
    return {
        "id": cid,
        "published": published,
        "score": score,
        "severity": severity,
        "description": en[:400],
        "refs": refs,
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vendor", help="single vendor key (else all)")
    ap.add_argument("--months", type=int, default=36)
    ap.add_argument("--out", default="cves/raw")
    ap.add_argument("--index", default="cves/INDEX.md")
    ap.add_argument("--csv",   default="cves/INDEX.csv")
    args = ap.parse_args()

    out_dir = args.out
    os.makedirs(out_dir, exist_ok=True)

    end = datetime.now(timezone.utc)
    start = end - timedelta(days=args.months * 30)
    print(f"[*] Window: {start.isoformat()}  ->  {end.isoformat()}  ({args.months} months, chunked to 120-day windows)")

    targets = {args.vendor: VENDORS[args.vendor]} if args.vendor else VENDORS

    all_rows = []
    for vkey, kws in targets.items():
        if vkey not in VENDORS:
            print(f"[!] unknown vendor: {vkey}", file=sys.stderr)
            continue
        print(f"\n=== {vkey} ===")
        cves = fetch_vendor(vkey, kws, start, end, out_dir)
        for c in cves:
            s = cve_summary(c)
            s["vendor"] = vkey
            all_rows.append(s)

    # write index
    all_rows.sort(key=lambda r: (r["vendor"], r["id"]))
    with open(args.csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["vendor","id","published","score","severity","description","refs"])
        w.writeheader()
        for r in all_rows:
            r["refs"] = "; ".join(r["refs"])
            w.writerow(r)
    print(f"\n[+] wrote index CSV -> {args.csv} ({len(all_rows)} rows)")

    with open(args.index, "w") as f:
        f.write(f"# retroXgod — CCTV/VMS CVE Index\n\n")
        f.write(f"Window: **{start.isoformat()}** → **{end.isoformat()}** ({args.months} months)\n\n")
        f.write(f"Total CVEs: **{len(all_rows)}** across **{len(targets)}** vendors\n\n")
        f.write("| Vendor | CVE | Published | CVSS | Severity | Description |\n")
        f.write("|---|---|---|---|---|---|\n")
        for r in all_rows:
            desc = (r["description"] or "").replace("|", "\\|").replace("\n", " ")[:200]
            f.write(f"| {r['vendor']} | [{r['id']}](https://nvd.nist.gov/vuln/detail/{r['id']}) | "
                    f"{(r['published'] or '')[:10]} | {r['score'] or ''} | {r['severity'] or ''} | {desc} |\n")
    print(f"[+] wrote index MD  -> {args.index}")

if __name__ == "__main__":
    main()
