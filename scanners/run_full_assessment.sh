#!/usr/bin/env bash
# run_full_assessment.sh
# End-to-end safe assessment pipeline:
#   1. Recon (cctv_recon.py)
#   2. Default-credential awareness audit (default_cred_audit.py)
#   3. CVE matching (cve_matcher.py)
#   4. Nmap wrapper (nmap_cctv.sh)
#
# Usage:
#   ./run_full_assessment.sh <target> [output_dir]
#
# Authorization: only run against systems you own or have written authorization to test.

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <target> [output_dir]" >&2
  exit 1
fi

TARGET="$1"
OUT="${2:-reports/$(date -u +%Y%m%dT%H%M%SZ)_${TARGET//[^a-zA-Z0-9.-]/_}}"
mkdir -p "$OUT"

echo "============================================================"
echo "retroXgod — Full CCTV/VMS Assessment"
echo "Target:  $TARGET"
echo "Output:  $OUT"
echo "Time:    $(date -u)"
echo "============================================================"

echo ""
echo "[1/4] Reconnaissance (cctv_recon.py) ..."
python3 scanners/cctv_recon.py \
  --target "$TARGET" \
  --output "$OUT/recon.json" \
  --quiet

echo ""
echo "[2/4] Default-credential awareness audit (default_cred_audit.py) ..."
python3 scanners/default_cred_audit.py \
  --target "$TARGET" \
  --output "$OUT/default_cred.json" \
  --quiet

echo ""
echo "[3/4] CVE matching (cve_matcher.py) ..."
python3 scanners/cve_matcher.py \
  --recon "$OUT/recon.json" \
  --min-cvss 7.0 \
  --output "$OUT/cve_matches.json"

echo ""
echo "[4/4] Nmap service detection (nmap_cctv.sh) ..."
./scanners/nmap_cctv.sh "$TARGET" -oA "$OUT/nmap" || true

echo ""
echo "============================================================"
echo "Assessment complete."
echo "Results in: $OUT"
echo "  recon.json         — port scan + RTSP/ONVIF/HTTP probe + vendor ID"
echo "  default_cred.json  — default-credential endpoint audit"
echo "  cve_matches.json   — CVE matches per host"
echo "  nmap.*             — nmap output"
echo "============================================================"
