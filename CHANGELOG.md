# Changelog

All notable changes to retroXgod are documented here.

## [Unreleased]

### Added
- Initial toolkit structure
- `tools/fetch_nvd_cves.py` — NVD CVE 2.0 fetcher (last 36 months, all major CCTV/VMS vendors)
- `scanners/cctv_recon.py` — safe CCTV/VMS reconnaissance (port scan, RTSP, ONVIF, HTTP)
- `scanners/cve_lookup.py` — local CVE database query tool
- `scanners/cve_matcher.py` — match recon results to CVEs
- `scanners/default_cred_audit.py` — read-only default-credential endpoint audit
- `scanners/nmap_cctv.sh` — nmap wrapper with CCTV-focused script set
- `scanners/run_full_assessment.sh` — end-to-end assessment pipeline
- `docs/METHODOLOGY.md` — assessment methodology
- `docs/VENDOR_ADVISORIES.md` — vendor PSIRT / advisory portal index
- `reports/SAMPLE_REPORT.md` — example report format
- `LICENSE` — MIT + responsible-use terms
- `README.md` — toolkit overview and quick-start
