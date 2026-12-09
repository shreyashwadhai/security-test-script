# Security & QA Auditor (`/test-script`)

Zero-dependency-core Python (`>=3.9`) security and end-to-end QA audit script (uses optional `reportlab` when generating `.pdf` reports). It prints a clear console breakdown of **bugs found** and **what to improve**, and saves consolidated reports in **Markdown (`REPORT.md`), HTML (`REPORT.html`), and/or PDF (`REPORT.pdf`)** formats.

> **Scope note**: This directory currently implements the standalone single-file auditor (`security_audit.py`). See [TASKS.md](TASKS.md) for the exact status of implemented/tested capabilities versus the broader multi-module roadmap in `MASTER_SECURITY_FRAMEWORK_PROMPT.md`.

## Folder Structure

```text
test-script/
  security_audit.py        # Main Python auditor (AST + multi-language + headers/TLS/CORS/cookies + safety guards)
  package.json             # Convenience npm wrappers calling security_audit.py
  README.md                # Usage & safety documentation
  REPORT.md                # Single consolidated report generated on run
  TASKS.md                 # Implementation & verification status against master spec
  config/
    targets.example.json   # Explicit remote staging allowlist & local target template
    redaction.json         # Reference secret redaction patterns
  fixtures/
    synthetic-users.json   # Synthetic-only test accounts (reference fixture)
    synthetic-data.json    # Synthetic-only test records (reference fixture)
  tests/
    test_security_audit.py # Python unittest suite (unit + local fixture integration tests)
```

## Quick Start

Run directly with Python:

```powershell
python security_audit.py --profile deep --formats md,html,pdf
```

Or via npm:

```powershell
npm run security:deep
```

Run the test suite:

```powershell
python -m unittest tests/test_security_audit.py -v
```

### CLI Options

- `--repo <path>`: Target repository root (omitting `--repo` automatically scans the parent repository `..` when placed inside `<repo>/test-script/`, excluding `test-script/` itself).
- `--profile {quick,standard,deep}`: Controls request ceiling, timeouts, IaC depth, and bounded Git history secret scan (`deep`).
- `--target <url>`: Local/authorized HTTP(S) URL to probe (repeatable). Defaults to `localTargets` in `--targets-config`, or `http://127.0.0.1:3000` and `http://127.0.0.1:8000`.
- `--admin-path <path>`: Optional local admin route path to verify unauthenticated denial (e.g., `/api/admin/users`).
- `--targets-config <file.json>`: Optional JSON configuration following `config/targets.example.json`.
- `--run-existing-tests`: Optionally run safe existing `npm` test/lint/typecheck scripts in the target repository.
- `--out <file.md>` / `--no-file`: Base report path (default `REPORT.md`; sibling `.html`/`.pdf` derived automatically) or console-only output.
- `--formats <list>`: Comma-separated formats (`md`, `html`, `pdf`, `all`; default `md`). PDF export uses `reportlab`.
- `--fail-on {none,critical,high,any}`: Exit `1` threshold for confirmed findings (default `high`). Exit `2` = invalid repo path; Exit `3` = blocked/invalid target or scope config.

## Implemented Checks

1. **Secrets & Environment Hygiene**: Regex secret detection (`redact_text` + `sha256-...` fingerprints), `.gitignore` `.env` exclusion check, tracked `.env` Git index check, and bounded 50-commit Git history scan (`deep`).
2. **Python AST & Multi-Language Static Analysis**: Command execution, `eval`/`exec`/`pickle`, unsafe `yaml.load`, SSTI, ZipSlip (`extractall`), dynamic SQL, TLS `verify=False`, `debug=True`, weak password hashes, unverified JWTs, bare `except: pass`, DOM XSS sinks, `postMessage('*')`, client-bundled env secrets (`NEXT_PUBLIC_`/`VITE_`/`REACT_APP_` including `.env*`), CORS wildcards, SSRF, open redirects, mass assignment, unscoped IDOR patterns, weak cookie flags, stack trace exposure, and upload path traversal.
3. **Dependencies, IaC & Mobile**: `package.json` lockfile checks, `requirements.txt` pinning checks, Dockerfile root/unpinned `:latest`, Compose privileged/Docker socket mounts, GitHub Actions `pull_request_target`, public `.map` source maps, and `AndroidManifest.xml` debuggable/cleartext checks.
4. **Authorized Runtime Checks**: Security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options` / `frame-ancestors`, HTTPS `Strict-Transport-Security`), live HTTPS peer TLS/certificate validation, `Set-Cookie` flags (`HttpOnly`, `SameSite`, `Secure`), passive untrusted-`Origin` CORS checks, verbose `X-Powered-By` / stack-trace leaks, bounded 5-request rate-limit header/429 observation on local targets, and unauthenticated `--admin-path` denial.

## Safety Model

- **Local-only default**: Only `127.0.0.1`, `localhost`, and `::1` are probed automatically.
- **SSRF & remote block**: Private networks, cloud metadata (`169.254.169.254`), URL userinfo credentials, HTTPS-to-HTTP redirect downgrades, and unapproved remote domains are blocked unless explicitly enabled in a `--targets-config` JSON file with non-empty `writtenAuthorizationRef`, `approvedBy`, timezone-aware UTC `testWindowUtc`, `permittedCategories`, and optional `allowedPorts`/`allowedIPs`/`rateLimit`.
- **Redirect revalidation**: Redirects are never followed blindly; every hop is revalidated against the scope guard.
- **Secret redaction**: Raw credentials, tokens, sensitive query parameters, and sensitive response headers are redacted before printing or saving `REPORT.md`.

## Known Limitations

- Static AST and regex checks cannot trace complex cross-file dataflow or verify business logic enforcement.
- Active DAST (crawling, multi-role RBAC/IDOR execution, injection canary testing, file upload probing), SQLite scan history/comparison, and JSON reporting are not yet implemented in this script (tracked in [TASKS.md](TASKS.md)).
- External scanners (`semgrep`, `pip-audit`, `trivy`, `osv-scanner`, `govulncheck`, `owasp-zap`) are probed for availability only and are not automatically executed.
