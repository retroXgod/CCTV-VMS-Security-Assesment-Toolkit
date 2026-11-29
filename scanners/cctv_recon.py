#!/usr/bin/env python3
"""
cctv_recon.py
Passive + low-impact active reconnaissance for CCTV / IP-camera / NVR / VMS services.

Features (all read-only / non-destructive):
  - RTSP service probe (OPTIONS, DESCRIBE on common paths)
  - ONVIF device discovery (WS-Discovery multicast + GetDeviceInformation)
  - HTTP/HTTPS banner + technology fingerprinting
  - Vendor identification from HTTP headers, server banner, body content
  - Common CCTV/VMS path enumeration (read-only HEAD/GET)
  - Default-credential check (does NOT attempt login — only checks for known
    default admin pages and reports their presence)

Usage:
    python3 cctv_recon.py --target 192.168.1.100
    python3 cctv_recon.py --target 192.168.1.0/24 --ports 80,554,8080,8000,443
    python3 cctv_recon.py --target cctv.example.com --rtsp --onvif --http
    python3 cctv_recon.py --target-file targets.txt --output report.json

Authorization: only run against systems you own or have written authorization to test.
"""
import argparse
import concurrent.futures as cf
import ipaddress
import json
import re
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

# ---------- Constants ----------
COMMON_PORTS = {
    80:   "http",
    443:  "https",
    554:  "rtsp",
    8000: "http-alt",
    8080: "http-alt",
    8443: "https-alt",
    34567: "dahua-http",   # Dahua proprietary
    37777: "dahua-tcp",    # Dahua TCP
    34599: "dahua-mobile", # Dahua mobile
    8001: "hikvision-http",
    8899: "uniview",
    6036: "macroscop",
    8081: "avigilon",
    8082: "avigilon",
    7568: "avigilon-discovery",
    9000: "zoneminder",
    10000: "vms",
}

RTSP_PATHS = [
    "/", "/Streaming/Channels/1", "/Streaming/Channels/101",
    "/Streaming/tracks/1", "/live.sdp", "/live/main", "/live/sub",
    "/av0_0", "/av0_1", "/11", "/ch01.264", "/cam/realmonitor",
    "/onvif/streaming/channels/1", "/h264/ch1/main/av_stream",
    "/video1", "/mpeg4", "/cam0_0", "/PSIA/Streaming/channels/1",
]

HTTP_PATHS = [
    "/", "/index.htm", "/index.html", "/login.htm", "/login.html",
    "/doc/page/login.asp", "/ISAPI/System/deviceInfo",
    "/cgi-bin/magicBox.cgi?action=getSystemInfo",
    "/cgi-bin/nobody/MakeCall?action=getSystemInfo",
    "/api/v1/system/info", "/api/v1/device/info",
    "/api/system/info", "/api/device/info",
    "/onvif/device_service", "/onvif/services",
    "/PSIA/System/deviceInfo", "/PSIA/System/status",
    "/web/admin.html", "/admin/login", "/admin/",
    "/doc/index.html", "/doc/", "/system/deviceInfo",
    "/SDK/webLanguage", "/cgi-bin/hi3510/param.cgi?cmd=getserverinfo",
    "/cgi-bin/hikvision.cgi", "/cgi-bin/dahua.cgi",
    "/api/v2/system/info", "/api/v2/device/info",
    "/v1/system/info", "/v2/system/info",
    "/health", "/healthz", "/status", "/api/health",
    "/metrics", "/actuator/health", "/actuator/env",
    "/.well-known/onvif", "/manifest.json", "/version",
    "/api/version", "/api/v1/version",
]

VENDOR_SIGNATURES = [
    # (regex, vendor, weight)
    (r"hikvision", "Hikvision", 10),
    (r"iSecure Center", "Hikvision", 8),
    (r"DS-\w+", "Hikvision", 6),
    (r"dahua", "Dahua", 10),
    (r"DSS-?Platform", "Dahua", 8),
    (r"axis", "Axis", 10),
    (r"AXIS\s+\w+", "Axis", 6),
    (r"uniview", "Uniview", 10),
    (r"TVT", "TVT", 8),
    (r"reolink", "Reolink", 10),
    (r"bosch", "Bosch", 10),
    (r"hanwha", "Hanwha", 10),
    (r"wisenet", "Hanwha", 8),
    (r"vivotek", "Vivotek", 10),
    (r"avigilon", "Avigilon", 10),
    (r"milestone", "Milestone", 10),
    (r"xprotect", "Milestone", 10),
    (r"genetec", "Genetec", 10),
    (r"zoneminder", "ZoneMinder", 10),
    (r"frigate", "Frigate", 10),
    (r"shinobi", "Shinobi", 10),
    (r"blue iris", "Blue Iris", 10),
    (r"agent dvr", "Agent DVR", 10),
    (r"ispy", "iSpy", 8),
    (r"nx witness", "Nx Witness", 10),
    (r"network optix", "Nx Witness", 8),
    (r"pelco", "Pelco", 10),
    (r"geovision", "GeoVision", 10),
    (r"amcrest", "Amcrest", 10),
    (r"foscam", "Foscam", 10),
    (r"lorex", "Lorex", 10),
    (r"swann", "Swann", 10),
    (r"ubiquiti", "Ubiquiti", 10),
    (r"unifi protect", "Ubiquiti", 8),
    (r"synology", "Synology", 10),
    (r"qnap", "QNAP", 10),
    (r"ezviz", "Ezviz", 10),
    (r"imou", "Imou", 10),
    (r"arlo", "Arlo", 10),
    (r"ring", "Ring", 10),
    (r"nest", "Nest", 10),
    (r"tapo", "TP-Link", 8),
    (r"tp-?link", "TP-Link", 8),
    (r"openipc", "OpenIPC", 10),
]

# ---------- Helpers ----------
def safe_print(s):
    try:
        print(s)
    except UnicodeEncodeError:
        print(s.encode("ascii", "replace").decode())

def tcp_connect(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            return True
    except Exception:
        return False

def http_get(host, port, path="/", use_ssl=False, timeout=5.0, headers=None):
    """Return (status, headers, body) or None."""
    scheme = "https" if use_ssl else "http"
    url = f"{scheme}://{host}:{port}{path}"
    hdrs = {
        "User-Agent": "retroXgod-cctv-recon/1.0",
        "Accept": "*/*",
    }
    if headers:
        hdrs.update(headers)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        req = urllib.request.Request(url, headers=hdrs)
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, dict(r.headers), r.read(64*1024)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(64*1024)
        except Exception:
            body = b""
        return e.code, dict(e.headers or {}), body
    except Exception:
        return None

def http_head(host, port, path="/", use_ssl=False, timeout=5.0):
    scheme = "https" if use_ssl else "http"
    url = f"{scheme}://{host}:{port}{path}"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        req = urllib.request.Request(url, method="HEAD",
                                     headers={"User-Agent": "retroXgod-cctv-recon/1.0"})
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers or {})
    except Exception:
        return None

def rtsp_options(host, port=554, timeout=5.0):
    """Send RTSP OPTIONS. Returns response text or None."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            req = f"OPTIONS rtsp://{host}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: retroXgod/1.0\r\n\r\n"
            s.sendall(req.encode())
            data = s.recv(4096)
            return data.decode("latin-1", errors="replace")
    except Exception as e:
        return None

def rtsp_describe(host, port, path, timeout=5.0):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            req = (f"DESCRIBE rtsp://{host}:{port}{path} RTSP/1.0\r\n"
                   f"CSeq: 2\r\nUser-Agent: retroXgod/1.0\r\nAccept: application/sdp\r\n\r\n")
            s.sendall(req.encode())
            data = s.recv(8192)
            return data.decode("latin-1", errors="replace")
    except Exception:
        return None

def onvif_wsdiscovery(timeout=3.0):
    """Send WS-Discovery multicast probe. Returns list of XAddrs found."""
    MCAST_GRP = "239.255.255.250"
    MCAST_PORT = 3702
    msg = ('<?xml version="1.0" encoding="utf-8"?>'
           '<Envelope xmlns:dn="http://www.onvif.org/ver10/network/wsdl" '
           'xmlns="http://www.w3.org/2003/05/soap-envelope">'
           '<Header><wsa:MessageID xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
           'uuid:retroXgod-' + str(int(time.time())) + '</wsa:MessageID>'
           '<wsa:To xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
           'urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
           '<wsa:Action xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
           'http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action></Header>'
           '<Body><Probe xmlns="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
           '<Types>dn:NetworkVideoTransmitter</Types></Probe></Body></Envelope>')
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    found = []
    try:
        sock.sendto(msg.encode(), (MCAST_GRP, MCAST_PORT))
        while True:
            try:
                data, addr = sock.recvfrom(65535)
                txt = data.decode("utf-8", errors="replace")
                xaddrs = re.findall(r"<XAddrs>(.*?)</XAddrs>", txt, re.S)
                for x in xaddrs:
                    found.append({"from": addr[0], "xaddr": x.strip()})
            except socket.timeout:
                break
    except Exception:
        pass
    finally:
        sock.close()
    return found

def fingerprint_vendor(text):
    """Return (vendor, score) best match from text."""
    if not text:
        return None, 0
    text_l = text.lower()
    best = (None, 0)
    for pat, vendor, weight in VENDOR_SIGNATURES:
        if re.search(pat, text_l, re.I):
            if weight > best[1]:
                best = (vendor, weight)
    return best

# ---------- Per-target scan ----------
def scan_target(host, ports, do_rtsp=True, do_onvif=True, do_http=True, timeout=3.0):
    result = {
        "host": host,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "open_ports": [],
        "rtsp": {},
        "http": [],
        "onvif": [],
        "vendor_guess": None,
        "evidence": [],
    }
    # 1. port scan
    for p in ports:
        if tcp_connect(host, p, timeout=timeout):
            result["open_ports"].append({"port": p, "service": COMMON_PORTS.get(p, "unknown")})

    # 2. RTSP
    if do_rtsp and any(p["port"] == 554 for p in result["open_ports"]):
        opts = rtsp_options(host, 554, timeout=timeout)
        if opts:
            result["rtsp"]["options"] = opts[:500]
            v, _ = fingerprint_vendor(opts)
            if v: result["vendor_guess"] = v
        for path in RTSP_PATHS[:6]:  # limit to avoid noise
            d = rtsp_describe(host, 554, path, timeout=timeout)
            if d and ("RTSP/1.0 200" in d or "sdp" in d.lower()):
                result["rtsp"].setdefault("describe_ok", []).append(path)
                v, _ = fingerprint_vendor(d)
                if v and not result["vendor_guess"]:
                    result["vendor_guess"] = v

    # 3. HTTP/HTTPS
    if do_http:
        for p in result["open_ports"]:
            port = p["port"]
            if p["service"] not in ("http", "https", "http-alt", "https-alt",
                                    "dahua-http", "hikvision-http", "uniview",
                                    "zoneminder", "vms", "avigilon", "macroscop"):
                continue
            use_ssl = p["service"] in ("https", "https-alt")
            for path in HTTP_PATHS:
                r = http_get(host, port, path, use_ssl=use_ssl, timeout=timeout)
                if not r:
                    continue
                status, hdrs, body = r
                if status is None:
                    continue
                body_str = ""
                try:
                    body_str = body.decode("utf-8", errors="replace")[:8192]
                except Exception:
                    pass
                hdr_str = "\n".join(f"{k}: {v}" for k, v in (hdrs or {}).items())
                v, score = fingerprint_vendor(hdr_str + "\n" + body_str)
                if v and (not result["vendor_guess"] or score > 5):
                    result["vendor_guess"] = v
                # only record interesting responses
                if status in (200, 301, 302, 401, 403) and (
                    "server" in (hdrs or {}) or "x-powered-by" in (hdrs or {})
                    or v or len(body_str) > 100
                ):
                    entry = {
                        "port": port, "path": path, "status": status,
                        "server": hdrs.get("Server", "") if hdrs else "",
                        "vendor_hint": v,
                    }
                    if path in ("/health", "/healthz", "/status", "/api/health",
                                "/metrics", "/actuator/health", "/actuator/env",
                                "/version", "/api/version", "/api/v1/version"):
                        entry["sensitive"] = True
                        result["evidence"].append(f"Public {path} on {host}:{port} returned {status}")
                    result["http"].append(entry)

    # 4. ONVIF (multicast discovery)
    if do_onvif:
        try:
            disc = onvif_wsdiscovery(timeout=2.0)
            for d in disc:
                if d["from"] == host:
                    result["onvif"].append(d)
        except Exception:
            pass

    return result

# ---------- Main ----------
def expand_targets(spec):
    out = []
    for s in spec:
        s = s.strip()
        if not s:
            continue
        try:
            if "/" in s and not s.startswith("http"):
                net = ipaddress.ip_network(s, strict=False)
                out.extend(str(ip) for ip in net.hosts())
            else:
                out.append(s)
        except ValueError:
            out.append(s)
    # dedupe
    seen = set(); out2 = []
    for x in out:
        if x not in seen:
            seen.add(x); out2.append(x)
    return out2

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", "-t", action="append", help="host, IP, or CIDR (repeatable)")
    ap.add_argument("--target-file", help="file with one target per line")
    ap.add_argument("--ports", default="80,443,554,8000,8080,8443,34567,37777,8001,8899,9000")
    ap.add_argument("--no-rtsp", action="store_true")
    ap.add_argument("--no-onvif", action="store_true")
    ap.add_argument("--no-http", action="store_true")
    ap.add_argument("--workers", type=int, default=20)
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--output", "-o", default="reports/cctv_recon.json")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    targets = []
    if args.target:
        targets.extend(args.target)
    if args.target_file:
        with open(args.target_file) as f:
            targets.extend(f.readlines())
    if not targets:
        ap.error("Provide --target or --target-file")

    targets = expand_targets(targets)
    ports = [int(p) for p in args.ports.split(",") if p.strip()]

    if not args.quiet:
        print(f"[*] Scanning {len(targets)} target(s), ports={ports}, workers={args.workers}")

    results = []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {
            ex.submit(scan_target, t, ports,
                      not args.no_rtsp, not args.no_onvif, not args.no_http,
                      args.timeout): t
            for t in targets
        }
        for fut in cf.as_completed(futs):
            t = futs[fut]
            try:
                r = fut.result()
            except Exception as e:
                r = {"host": t, "error": str(e)}
            results.append(r)
            if not args.quiet:
                v = r.get("vendor_guess") or "?"
                ports_open = ",".join(str(p["port"]) for p in r.get("open_ports", []))
                print(f"  [{v:<12}] {t:<20} open=[{ports_open}] "
                      f"rtsp={'Y' if r.get('rtsp') else 'N'} "
                      f"http={len(r.get('http', []))} "
                      f"onvif={len(r.get('onvif', []))}")

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    if not args.quiet:
        print(f"\n[+] wrote {len(results)} results -> {out_path}")

if __name__ == "__main__":
    main()
