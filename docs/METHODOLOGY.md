# Methodology — retroXgod CCTV/VMS Security Assessment

## Scope

This toolkit targets **publicly disclosed CVEs and known exploits** for major
CCTV / IP-camera / NVR / VMS vendors over the last 36 months, plus safe
reconnaissance utilities for authorized security assessments.

## Phases

### Phase 1 — CVE collection (passive)

- Source: NVD CVE 2.0 API (`https://services.nvd.nist.gov/rest/json/cves/2.0`)
- Method: keyword search per vendor, last 36 months, chunked into 120-day windows
  (NVD API limit).
- Output: per-vendor raw JSON + consolidated `INDEX.md` / `INDEX.csv`.
- Rate limit: 5 requests / 30 seconds without API key (6.5s sleep between calls).
- No active probing of any target.

### Phase 2 — Reconnaissance (low-impact active)

Allowed:
- TCP connect to common CCTV/VMS ports (80, 443, 554, 8000, 8080, 8443, 34567,
  37777, 8001, 8899, 9000, 6036, 8081, 8082, 7568, 10000).
- RTSP `OPTIONS` and `DESCRIBE` (read-only RTSP methods).
- ONVIF WS-Discovery multicast probe (UDP/3702, passive listener).
- HTTP `GET` / `HEAD` on known admin/info endpoints.
- Nmap service detection + safe scripts (`default`, `http-title`, `http-headers`,
  `ssl-cert`, `rtsp-methods`, `onvif-info`).

Not allowed (without explicit Tier-2 authorization):
- Authentication / login attempts.
- Credential testing (spraying, stuffing, brute force).
- File upload.
- State-changing requests.
- Exploit execution.
- Bypassing WAF / rate limit / CAPTCHA.
- Broad port scans beyond the CCTV/VMS port set.

### Phase 3 — CVE matching (passive)

- Heuristic correlation of vendor guess + exposed services against the local
  CVE database.
- Produces a prioritized list of CVEs to investigate further.
- Does **not** confirm exploitability.

### Phase 4 — Default-credential awareness (read-only)

- Checks for the **presence** of known default admin endpoints.
- Does **not** attempt to log in.
- Lists known default credentials for awareness only.

## Confidence levels

- **Confirmed** — directly demonstrated with non-destructive evidence.
- **Strong indication** — multiple reliable indicators, not fully demonstrated.
- **Possible** — plausible observation needing further validation.
- **Informational** — security-relevant context with no demonstrated weakness.

## Severity scoring

CVSS base scores from NVD are used directly. Severity buckets:

| CVSS | Severity |
|---|---|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.1–3.9 | Low |
| 0.0 | Informational |

## Prioritization

```
priority = exploitability × impact × exposure × confidence × asset_importance
```

Buckets:
- **P0 Critical** — unauthenticated RCE; active secret exposure; auth bypass with
  major impact; cross-tenant access.
- **P1 High** — authorization weakness on sensitive objects; high-impact
  injection; sensitive file exposure; serious account-takeover path.
- **P2 Medium** — stored XSS; moderate info disclosure; weak session controls;
  CORS / cache issues with real impact.
- **P3 Low** — missing defense-in-depth headers; low-value info leakage.
- **P4 Informational** — fingerprinting; public docs; expected headers.

## Stop conditions

Stop the action immediately if:
- The target appears out of scope.
- A request could modify or delete user data.
- Testing could cause denial of service.
- Credentials or private data are exposed.
- The action would affect third-party infrastructure.
- The next step needs intrusive exploitation without authorization.
- The owner's restrictions prohibit it.

A stop condition ends an action, not the engagement. Continue every remaining
safe, read-only, and low-impact phase.

## Evidence handling

- All evidence is stored under `evidence/` (gitignored).
- Secrets, tokens, cookies, and personal data are redacted before any report.
- Reproduction steps are recorded with timestamps, commands, and redacted output.
