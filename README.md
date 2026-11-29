# Security Engineering Lab

A small collection of security engineering experiments and utilities built while developing practical skills in networking, Linux, Python, and application security.

The repository is organized as a working lab rather than a collection of unrelated scripts. Each addition should solve a specific problem, include tests where practical, and document the reasoning behind the implementation.

## Current work

### Module 01 — HTTP Security Header Inspection

The first module implements a passive HTTP security header inspector.

It checks for a small set of commonly used defensive response headers:

- Content-Security-Policy
- Strict-Transport-Security
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy

The tool validates the target URL, follows redirects, applies a configurable request timeout, handles request and HTTP errors, and reports the inspection results either as human-readable output or JSON.

It is intentionally limited to passive inspection. It does not exploit endpoints, submit payloads, or attempt to bypass controls.

### Module 02 — TLS Certificate Inspection

The second module performs passive inspection of the TLS certificate presented by an HTTPS server.

It extracts:

- hostname
- certificate subject
- issuer
- serial number
- validity period
- remaining validity in days

The implementation uses Python's standard TLS stack and validates the HTTPS target before opening the connection.

It does not weaken certificate verification or attempt exploitation.

### Combined Site Security Report

The report layer combines the existing HTTP header and TLS certificate checks into one structured result. It does not calculate a security score; it reports observations from the underlying checks.

For HTTPS targets, it includes both HTTP security headers and TLS certificate details. For HTTP targets, the TLS section is reported as not applicable.

Run the combined report:

```bash
python -m security_engineering_lab.report_cli https://example.com
```

Use JSON output:

```bash
python -m security_engineering_lab.report_cli https://example.com --json
```

Installed console commands are also available after installation:

```bash
security-header-inspector https://example.com
tls-certificate-inspector https://example.com
security-site-report https://example.com
```


### Input validation and safe handling

The HTTP and TLS inspectors validate the URL authority before opening a network connection. Malformed host/port values and URLs containing embedded usernames or passwords are rejected. Inspection timeouts must be finite positive numbers; zero, negative values, NaN, and infinity are rejected before network access.

The tools follow HTTP redirects for header inspection and use the platform's default certificate-verifying TLS context for certificate inspection. Results are observations from the requested checks, not a complete vulnerability assessment. Use the utilities only against systems you own or are authorized to assess.

## Project layout

```text
security-engineering-lab/
├── src/
│   └── security_engineering_lab/
│       ├── __init__.py
│       ├── headers.py
│       ├── cli.py
│       ├── tls.py
│       ├── tls_cli.py
│       ├── report.py
│       └── report_cli.py
├── tests/
│   ├── test_headers.py
│   └── test_tls.py
├── .github/
│   └── workflows/
│       └── tests.yml
├── .gitignore
├── pyproject.toml
└── README.md
```

## Run

Create a virtual environment and install the project in editable mode:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Inspect HTTP security headers:

```bash
python -m security_engineering_lab.cli https://example.com
```

Use JSON output:

```bash
python -m security_engineering_lab.cli https://example.com --json
```

Set a custom HTTP timeout:

```bash
python -m security_engineering_lab.cli https://example.com --timeout 5
```

Inspect a TLS certificate:

```bash
python -m security_engineering_lab.tls_cli https://example.com
```

Use JSON output for TLS inspection:

```bash
python -m security_engineering_lab.tls_cli https://example.com --json
```

Run the test suite:

```bash
pytest
```

## Engineering coverage

### Module 01

- URL validation
- HTTP requests
- redirect handling
- request timeouts
- HTTP error handling
- structured result objects
- CLI design
- JSON serialization
- unit testing
- mocked network boundaries
- GitHub Actions CI

### Module 02

- HTTPS URL validation
- TCP connection handling
- TLS server-name indication
- certificate parsing
- certificate validity analysis
- remaining-validity calculation
- structured result objects
- CLI and JSON output
- configurable connection timeouts
- network and TLS error handling
- malformed-certificate handling
- mocked TLS tests

### Combined report

- orchestration of existing security checks
- HTTP/HTTPS protocol branching
- structured report modeling
- nested JSON serialization
- CLI integration testing

## Scope

This repository is for defensive learning and controlled experimentation. Network-facing features should only be used against systems you own or are authorized to assess.

## Direction

The lab will grow gradually across:

- network security
- Linux and system security
- application security
- security automation
- AI security
- LLM security

The focus is on understanding how systems behave, identifying weaknesses responsibly, and turning that understanding into maintainable engineering work.
