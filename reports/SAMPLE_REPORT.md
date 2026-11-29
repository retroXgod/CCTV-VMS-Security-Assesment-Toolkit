# Sample Assessment Report — retroXgod

> **Example only.** This is a synthetic report demonstrating the output format
> of the retroXgod toolkit. No real target was scanned.

## Executive summary

A safe, non-intrusive assessment of a single CCTV/NVR host (`192.168.1.100`)
identified it as a **Hikvision** device with an exposed ISAPI admin endpoint
and a publicly reachable `/ISAPI/System/deviceInfo` path. The local CVE
database flagged **2 critical** and **3 high-severity** CVEs that may apply
to this device based on vendor and exposed-service correlation.

## Scope

| Item | Value |
|---|---|
| Target | 192.168.1.100 |
| Authorization | Written authorization on file |
| Date | 2026-11-28 |
| Methodology | Passive + low-impact active (see `docs/METHODOLOGY.md`) |

## Reconnaissance findings

### Open ports

| Port | Service | Notes |
|---|---|---|
| 80 | HTTP | Hikvision web UI |
| 554 | RTSP | Live stream |
| 8000 | HTTP-alt | ISAPI admin |

### Vendor identification

- **Vendor guess:** Hikvision (confidence: high)
- **Evidence:** Server header `Server: Hikvision-Webs`, body contains `DS-7216HGHI`,
  RTSP `Server: Hikvision RTSP Server`

### Exposed endpoints

| Path | Status | Notes |
|---|---|---|
| `/` | 200 | Login page |
| `/ISAPI/System/deviceInfo` | 200 | **Publicly reachable** — leaks device info |
| `/doc/page/login.asp` | 200 | Admin login page |

## CVE matches (top 5)

| CVE | CVSS | Severity | Match | Description |
|---|---|---|---|---|
| CVE-2023-28814 | 9.8 | CRITICAL | 0.95 | Hikvision iSecure Center improper file upload |
| CVE-2023-28815 | 9.8 | CRITICAL | 0.95 | Hikvision iSecure Center command injection |
| CVE-2024-29949 | 7.2 | HIGH | 0.85 | Hikvision NVR command injection |
| CVE-2023-53691 | 8.3 | HIGH | 0.80 | Hikvision CSMP file upload directory traversal |
| CVE-2024-58274 | 8.3 | HIGH | 0.80 | Hikvision CSMP command injection |

## Default-credential awareness

- Admin endpoint `/doc/page/login.asp` is publicly reachable.
- Known default credentials for Hikvision: `admin/12345`, `admin/admin`.
- **No login attempts were made.** This is an awareness report only.

## Recommendations

1. **Verify firmware version** against Hikvision PSIRT advisories.
2. **Restrict network access** to the device (firewall, VLAN segmentation).
3. **Change default credentials** if not already done.
4. **Disable ISAPI** if not required, or restrict to management VLAN.
5. **Patch** to the latest firmware per Hikvision advisory portal.

## Limitations

- Vendor identification is heuristic; confirm via official documentation.
- CVE matches are correlation-based, not confirmed exploitability.
- No active exploitation was performed.

## Evidence

- `reports/SAMPLE/recon.json` — full recon output
- `reports/SAMPLE/cve_matches.json` — full CVE match list
- `reports/SAMPLE/default_cred.json` — default-credential audit
- `reports/SAMPLE/nmap.gnmap` — nmap output
