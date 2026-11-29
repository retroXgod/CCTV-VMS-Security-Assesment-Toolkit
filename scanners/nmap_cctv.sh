#!/usr/bin/env bash
# nmap_cctv.sh
# Nmap wrapper for CCTV/VMS service detection + safe version probes.
# Uses only Nmap's safe (non-intrusive) scripts by default.
#
# Usage:
#   ./nmap_cctv.sh 192.168.1.100
#   ./nmap_cctv.sh 192.168.1.0/24 -oA reports/nmap_cctv
#   ./nmap_cctv.sh cctv.example.com --aggressive
#
# Authorization: only run against systems you own or have written authorization to test.

set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <target> [nmap args...]" >&2
  echo "  target: IP, hostname, or CIDR" >&2
  exit 1
fi

TARGET="$1"; shift

# Default safe script set
SCRIPTS="default,http-title,http-headers,http-server-header,ssl-cert,rtsp-methods,onvif-info"

# Aggressive adds more probes (still non-destructive)
AGGRESSIVE=0
EXTRA_ARGS=()
for a in "$@"; do
  if [[ "$a" == "--aggressive" ]]; then
    AGGRESSIVE=1
  else
    EXTRA_ARGS+=("$a")
  fi
done

if [[ $AGGRESSIVE -eq 1 ]]; then
  SCRIPTS="${SCRIPTS},http-enum,http-git,http-config-backup,http-vuln-*"
fi

echo "[*] nmap -sV -sC --script=\"${SCRIPTS}\" ${TARGET} ${EXTRA_ARGS[*]:-}"
exec nmap -sV -sC \
  --script="${SCRIPTS}" \
  -p 80,443,554,8000,8080,8443,34567,37777,8001,8899,9000,6036,8081,8082,7568,10000 \
  "${TARGET}" "${EXTRA_ARGS[@]}"
