# SecLens

**A passive, permission-based web security posture inspection CLI built with Python.**

SecLens makes one HTTP request to a URL you are authorized to assess, reviews selected response security headers, and creates a readable report. It is a lightweight configuration-review aid, not a vulnerability scanner.

> **Authorization:** Use only against websites you own or are explicitly authorized to assess.

## Features

- Reviews five common HTTP security response headers: HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
- Flags missing headers and selected invalid values for review.
- Text, JSON, and standalone HTML reports.
- Summary counts for PASS, REVIEW, and SKIP.
- Configurable request timeout.
- Redirects disabled; response body is not downloaded.
- Unit tests for checks, URL validation, and report rendering.

## Requirements

- Python 3.10+
- pip

## Install (Windows PowerShell)

    py -3 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    pip install -e ".[dev]"

If PowerShell blocks activation in the current terminal:

    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
    .\.venv\Scripts\Activate.ps1

## Usage

Default text report:

    seclens https://example.com

JSON report:

    seclens https://example.com --format json

HTML report saved to a file:

    seclens https://example.com --format html --output reports/review.html

Custom timeout:

    seclens https://example.com --timeout 12

The --json shortcut is also supported.

Run the test suite:

    pytest -q

Check the installed version:

    seclens --version

## Result meanings

| Status | Meaning |
|---|---|
| PASS | The header exists and passed the limited check performed by SecLens. This does not prove the value is secure. |
| REVIEW | The header is missing or a selected value check did not pass. |
| SKIP | The check is not applicable to the supplied transport, such as HSTS over plain HTTP. |

Severity is a general review priority, not a confirmed risk rating. Recommendations must be evaluated against the application's architecture and compatibility requirements.

## Scope and limitations

SecLens performs one GET request and does not follow redirects, crawl pages, scan ports, enumerate paths, or exploit vulnerabilities. It reviews only the response headers returned for that request. It does not inspect every route, subdomain, browser behavior, or application-specific policy.

## Project structure

    SecLens/
    ├── seclens/
    │   ├── __init__.py
    │   ├── checks.py
    │   ├── cli.py
    │   ├── http.py
    │   └── report.py
    ├── tests/
    │   ├── test_checks.py
    │   ├── test_http.py
    │   └── test_report.py
    ├── .gitignore
    ├── LICENSE
    ├── pyproject.toml
    └── README.md

## Roadmap

- [x] Passive security-header checks
- [x] Text and JSON reports
- [x] HTML report export
- [x] Basic value checks for selected headers
- [x] Bounded request timeout and redirect handling
- [x] Unit tests
- [ ] TLS certificate metadata review
- [ ] Configurable checks and severity mapping

## Disclaimer

SecLens is an educational defensive utility, not a substitute for a professional security assessment. Its output is informational and should not be treated as a vulnerability verdict.
