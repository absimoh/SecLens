# SecLens

**A passive, permission-based web security posture inspection CLI.**

SecLens reviews common HTTP response security headers for one URL you are authorized to assess. It is an intentionally bounded first release: one request, no redirects, no crawling, no port scanning, and no exploitation.

> **Authorization:** Use only against websites you own or are explicitly authorized to assess.

## Features

- Checks five common security response headers: HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
- Human-readable and JSON reports.
- Optional report file output.
- Redirects disabled and request timeout bounded.
- Unit tests for URL validation and header assessment.

## Requirements

- Python 3.10+
- pip

## Install (Windows PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

If script activation is blocked in the current terminal:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Usage

Text report:

```powershell
seclens https://example.com
```

JSON report:

```powershell
seclens https://example.com --json
```

Save output:

```powershell
seclens https://example.com --output review.txt
```

Run tests:

```powershell
pytest -q
```

## Result meanings

| Status | Meaning |
|---|---|
| PASS | The header exists. Presence alone does not prove its value is secure. |
| REVIEW | The header is absent and may deserve review. |
| SKIP | The check is not applicable to the supplied transport, such as HSTS over plain HTTP. |

Recommendations are informational and intentionally generic. Validate policy changes against the application and deployment architecture before applying them.

## Project structure

```text
seclens/
├── seclens/
│   ├── __init__.py
│   ├── checks.py
│   ├── cli.py
│   ├── http.py
│   └── report.py
├── tests/
│   ├── test_checks.py
│   └── test_http.py
├── .gitignore
├── LICENSE
└── pyproject.toml
```

## Roadmap

- [x] Passive security-header checks
- [x] Text and JSON reports
- [x] Unit tests for core validation and checks
- [ ] TLS certificate metadata review
- [ ] HTML report export
- [ ] Configurable checks and severity mapping

## Disclaimer

SecLens is an educational defensive utility, not a substitute for a professional security assessment. Its output is not a vulnerability verdict.
