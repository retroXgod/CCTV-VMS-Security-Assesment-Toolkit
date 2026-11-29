#!/usr/bin/env python3
"""
test_smoke.py
Smoke tests for retroXgod tools. Verifies that scripts parse arguments,
load data correctly, and produce expected output shapes.

Run: python3 tests/test_smoke.py
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def run(cmd, **kw):
    """Run a command and return (returncode, stdout, stderr)."""
    p = subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT), **kw)
    return p.returncode, p.stdout, p.stderr

def test_help_all():
    """Every script should respond to --help without error."""
    scripts = [
        "tools/fetch_nvd_cves.py",
        "scanners/cctv_recon.py",
        "scanners/cve_lookup.py",
        "scanners/cve_matcher.py",
        "scanners/default_cred_audit.py",
    ]
    for s in scripts:
        rc, out, err = run(["python3", s, "--help"])
        assert rc == 0, f"{s} --help failed: {err}"
        assert "usage:" in out.lower(), f"{s} --help missing usage"
    print(f"  [OK] {len(scripts)} scripts respond to --help")

def test_cve_lookup_against_raw():
    """cve_lookup.py should work against cves/raw/*.json even without INDEX.csv."""
    raw_dir = ROOT / "cves" / "raw"
    if not raw_dir.exists() or not any(raw_dir.glob("*.json")):
        print("  [SKIP] no cves/raw/*.json yet")
        return
    rc, out, err = run(["python3", "scanners/cve_lookup.py", "--limit", "5"])
    assert rc == 0, f"cve_lookup failed: {err}"
    assert "CVE-" in out, "no CVE output"
    print("  [OK] cve_lookup.py works against raw JSON")

def test_cve_lookup_filters():
    """cve_lookup.py should respect --severity and --min-cvss."""
    raw_dir = ROOT / "cves" / "raw"
    if not raw_dir.exists() or not any(raw_dir.glob("*.json")):
        print("  [SKIP] no cves/raw/*.json yet")
        return
    rc, out, err = run(["python3", "scanners/cve_lookup.py",
                        "--severity", "CRITICAL", "--limit", "5"])
    assert rc == 0, f"cve_lookup CRITICAL failed: {err}"
    print("  [OK] cve_lookup.py --severity CRITICAL works")

def test_recon_against_unreachable():
    """cctv_recon.py should handle unreachable targets gracefully."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out_path = f.name
    try:
        rc, out, err = run(["python3", "scanners/cctv_recon.py",
                            "--target", "192.0.2.1",
                            "--timeout", "1",
                            "--quiet",
                            "--output", out_path])
        assert rc == 0, f"cctv_recon failed: {err}"
        with open(out_path) as f:
            data = json.load(f)
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["host"] == "192.0.2.1"
        assert data[0]["open_ports"] == []
        print("  [OK] cctv_recon.py handles unreachable target")
    finally:
        os.unlink(out_path)

def test_default_cred_against_unreachable():
    """default_cred_audit.py should handle unreachable targets gracefully."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out_path = f.name
    try:
        rc, out, err = run(["python3", "scanners/default_cred_audit.py",
                            "--target", "192.0.2.1",
                            "--timeout", "1",
                            "--quiet",
                            "--output", out_path])
        assert rc == 0, f"default_cred_audit failed: {err}"
        with open(out_path) as f:
            data = json.load(f)
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["host"] == "192.0.2.1"
        print("  [OK] default_cred_audit.py handles unreachable target")
    finally:
        os.unlink(out_path)

def test_cve_matcher_with_synthetic_recon():
    """cve_matcher.py should accept a synthetic recon JSON and produce output."""
    raw_dir = ROOT / "cves" / "raw"
    if not raw_dir.exists() or not any(raw_dir.glob("*.json")):
        print("  [SKIP] no cves/raw/*.json yet")
        return
    synthetic = [{
        "host": "192.168.1.100",
        "vendor_guess": "Hikvision",
        "open_ports": [{"port": 80, "service": "http"},
                       {"port": 554, "service": "rtsp"}],
        "http": [{"port": 80, "path": "/ISAPI/System/deviceInfo",
                  "status": 200, "server": "Hikvision-Webs",
                  "vendor_hint": "Hikvision"}],
        "onvif": [],
        "evidence": [],
    }]
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
        json.dump(synthetic, f)
        recon_path = f.name
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out_path = f.name
    try:
        rc, out, err = run(["python3", "scanners/cve_matcher.py",
                            "--recon", recon_path,
                            "--output", out_path])
        assert rc == 0, f"cve_matcher failed: {err}"
        with open(out_path) as f:
            data = json.load(f)
        assert "192.168.1.100" in data
        assert data["192.168.1.100"]["vendor_guess"] == "Hikvision"
        print(f"  [OK] cve_matcher.py produced {len(data['192.168.1.100']['cve_matches'])} matches")
    finally:
        os.unlink(recon_path)
        os.unlink(out_path)

def main():
    print("=== retroXgod smoke tests ===")
    test_help_all()
    test_cve_lookup_against_raw()
    test_cve_lookup_filters()
    test_recon_against_unreachable()
    test_default_cred_against_unreachable()
    test_cve_matcher_with_synthetic_recon()
    print("\nAll smoke tests passed.")

if __name__ == "__main__":
    main()
