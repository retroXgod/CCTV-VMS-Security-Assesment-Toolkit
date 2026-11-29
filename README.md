# retroXgod — CCTV / VMS Security Toolkit

[![Tests](https://github.com/retroXgod/retroXgod/actions/workflows/tests.yml/badge.svg)](https://github.com/retroXgod/retroXgod/actions/workflows/tests.yml)
[![Update CVEs](https://github.com/retroXgod/retroXgod/actions/workflows/update-cves.yml/badge.svg)](https://github.com/retroXgod/retroXgod/actions/workflows/update-cves.yml)

A curated, regularly-updated toolkit of **publicly disclosed CVEs and known exploits** for
major CCTV / IP-camera / NVR / VMS vendors, plus safe reconnaissance and CVE-matching
utilities for authorized security assessments.

> **⚠️ AUTHORIZATION REQUIRED**
> This toolkit is intended **only** for systems you own or have **explicit written
> authorization** to test. Unauthorized access to computer systems is illegal under
> the CFAA (US), Computer Misuse Act (UK), and equivalent laws worldwide. The
> maintainers and contributors are not responsible for misuse.

---

## Contents

```
retroXgod/
├── README.md                  ← you are here
├── LICENSE
├── cves/                      ← CVE database (auto-generated)
│   ├── INDEX.md               ← human-readable index
│   ├── INDEX.csv              ← machine-readable index
│   └── raw/                   ← per-vendor raw NVD JSON
├── scanners/                  ← safe reconnaissance tools
│   ├── cctv_recon.py          ← port scan + RTSP/ONVIF/HTTP probe + vendor ID
│   ├── cve_lookup.py          ← query the local CVE DB
│   ├── cve_matcher.py         ← match recon results → CVEs
│   ├── default_cred_audit.py  ← read-only check for default admin endpoints
│   └── nmap_cctv.sh           ← nmap wrapper with CCTV-focused script set
├── tools/
│   └── fetch_nvd_cves.py      ← pull CVEs from NVD (last 36 months, all major vendors)
├── reports/                   ← output of scans (gitignored)
├── evidence/                  ← raw evidence files (gitignored)
├── docs/                      ← methodology, references, vendor advisories
└── logs/                      ← tool logs (gitignored)
```

---

## Quick start

### 1. Update the CVE database

```bash
# Pull last 36 months of CVEs for all major CCTV/VMS vendors from NVD
python3 tools/fetch_nvd_cves.py --months 36

# Or a single vendor
python3 tools/fetch_nvd_cves.py --vendor hikvision --months 36
```

Output:
- `cves/INDEX.md` — sortable Markdown table
- `cves/INDEX.csv` — for scripting
- `cves/raw/<vendor>.json` — full NVD records per vendor

### 2. Query the CVE database

```bash
# All critical CVEs for Hikvision
python3 scanners/cve_lookup.py --vendor hikvision --severity CRITICAL

# Search by keyword
python3 scanners/cve_lookup.py --keyword "command injection" --min-cvss 7.0

# Look up a specific CVE
python3 scanners/cve_lookup.py --cve CVE-2024-29947 --full

# All CVEs from 2024 with CVSS >= 9.0
python3 scanners/cve_lookup.py --year 2024 --min-cvss 9.0
```

### 3. Recon a target (safe, non-destructive)

```bash
# Single host
python3 scanners/cctv_recon.py --target 192.168.1.100

# Subnet
python3 scanners/cctv_recon.py --target 192.168.1.0/24 --workers 50

# From a file
python3 scanners/cctv_recon.py --target-file targets.txt --output reports/recon.json
```

The recon tool:
- TCP-connects to common CCTV/VMS ports (80, 443, 554, 8000, 8080, 8443, 34567, 37777, 8001, 8899, 9000, …)
- Sends RTSP `OPTIONS` and `DESCRIBE` (read-only)
- Sends ONVIF WS-Discovery multicast probe
- Sends HTTP `GET` to known admin/info endpoints
- Fingerprints vendor from headers + body content
- Flags publicly-reachable health/metrics/version endpoints

### 4. Match recon results to CVEs

```bash
python3 scanners/cve_matcher.py --recon reports/recon.json --min-cvss 7.0
```

Produces a prioritized list of CVEs that may apply to each discovered host.

### 5. Default-credential awareness audit (read-only)

```bash
python3 scanners/default_cred_audit.py --target 192.168.1.100
```

Checks for the **presence** of known default admin endpoints. Does **not** attempt
to log in. Reports which endpoints are publicly reachable and lists the known
default credentials for awareness.

### 6. Nmap wrapper

```bash
./scanners/nmap_cctv.sh 192.168.1.100
./scanners/nmap_cctv.sh 192.168.1.0/24 -oA reports/nmap_cctv
./scanners/nmap_cctv.sh cctv.example.com --aggressive
```

---

## Vendors covered

| Vendor | Products |
|---|---|
| Hikvision | IP cameras, NVRs, iSecure Center, Intercom |
| Dahua | IP cameras, NVRs, DVRs, DSS Platform |
| Axis Communications | Network cameras, encoders |
| Uniview | IP cameras, NVRs |
| TVT Digital | IP cameras, DVRs |
| Reolink | Consumer IP cameras, NVRs |
| Bosch Security | IP cameras, BVMS |
| Hanwha Vision / Wisenet | IP cameras, NVRs |
| Vivotek | IP cameras, NVS |
| CP Plus | IP cameras, DVRs |
| Avigilon | Cameras, ACC VMS |
| Milestone Systems | XProtect VMS |
| Genetec | Security Center VMS |
| Blue Iris | Consumer VMS |
| iSpy / Agent DVR | Open-source VMS |
| ZoneMinder | Open-source VMS |
| Frigate | Open-source NVR |
| Shinobi | Open-source VMS |
| Nx Witness (Network Optix) | Open VMS |
| Pelco | IP cameras, VMS |
| GeoVision | IP cameras, VMS |
| Amcrest | IP cameras, NVRs |
| Foscam | Consumer IP cameras |
| Lorex | Consumer IP cameras, NVRs |
| Swann | Consumer IP cameras, NVRs |
| Ubiquiti | UniFi Protect |
| Synology | Surveillance Station |
| QNAP | QVR Pro/Elite |
| Ezviz | Consumer IP cameras |
| Imou | Consumer IP cameras |
| Arlo | Consumer IP cameras |
| Ring | Doorbells, cameras |
| Nest | Cameras, doorbells |
| TP-Link / Tapo | Consumer IP cameras |
| OpenIPC | Open firmware |

---

## Methodology

1. **CVE collection** — NVD CVE 2.0 API, keyword search per vendor, last 36 months,
   chunked into 120-day windows (NVD limit). Deduplicated by CVE id.
2. **Recon** — passive + low-impact active: TCP connect, RTSP OPTIONS/DESCRIBE,
   ONVIF WS-Discovery, HTTP GET on known admin/info paths. No exploitation, no
   credential testing, no state-changing requests.
3. **Matching** — heuristic correlation of vendor guess + exposed services against
   the local CVE DB. Produces a prioritized list, not a confirmed exploit.
4. **Reporting** — JSON output for tooling, Markdown for humans.

---

## Safety & legal

- All scanners are **read-only** by default. They do not attempt authentication,
  do not upload files, do not modify state.
- The default-credential audit only checks for the **presence** of admin endpoints
  and lists known defaults for awareness. It does **not** try them.
- The CVE matcher is a **prioritization aid**, not a vulnerability scanner. A match
  does not mean a device is vulnerable — it means the CVE is worth investigating.
- Always have **written authorization** before testing any system you do not own.

---

## Updating

```bash
# Re-pull CVEs (overwrites cves/INDEX.* and cves/raw/*.json)
python3 tools/fetch_nvd_cves.py --months 36

# Commit the updated database
git add cves/ && git commit -m "cve: update database $(date -I)"
```

---

## References

- NVD CVE 2.0 API: https://nvd.nist.gov/developers/v2
- CVE.org: https://cve.org/
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Exploit-DB: https://www.exploit-db.com/
- Vendor PSIRT portals (Hikvision, Dahua, Axis, Bosch, Hanwha, …)

---

## License

MIT — see `LICENSE`.
