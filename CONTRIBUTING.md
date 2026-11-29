# Contributing

Thanks for your interest in retroXgod.

## Scope

This toolkit covers **publicly disclosed CVEs and known exploits** for major
CCTV / IP-camera / NVR / VMS vendors, plus safe reconnaissance utilities for
authorized security assessments.

## What to contribute

- **New vendor coverage** — add a vendor to `tools/fetch_nvd_cves.py` and
  `scanners/cctv_recon.py` / `scanners/default_cred_audit.py`.
- **New CVE sources** — add a fetcher for CISA KEV, vendor PSIRTs, Exploit-DB,
  GitHub Advisories, etc.
- **New scanner checks** — additional safe, read-only probes.
- **Documentation** — methodology, vendor advisories, remediation guides.
- **Bug fixes** — especially in the recon and matching tools.

## What NOT to contribute

- **Working exploit code** that targets third-party systems without authorization.
- **Credential lists** beyond the awareness-only defaults already documented.
- **Bypass techniques** for WAF, rate limit, CAPTCHA, or authentication.
- **Destructive payloads** of any kind.

## Style

- Python 3, standard library only (no external runtime deps).
- Type hints where practical.
- Docstrings for public functions.
- Redact secrets and personal data in any example output.

## Pull request process

1. Fork the repo and create a feature branch.
2. Add or update tests where applicable.
3. Run the tools locally to verify they still work.
4. Update `CHANGELOG.md`.
5. Submit the PR with a clear description.

## Authorization

All contributors must confirm they have authorization to test any target
systems referenced in their contributions. Unauthorized testing is illegal
and will result in the contribution being rejected.
