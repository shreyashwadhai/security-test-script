# Implementation & Verification Status (`TASKS.md`)

This document tracks the current implementation status of `test-script` (`security_audit.py` and supporting assets) compared against `MASTER_SECURITY_FRAMEWORK_PROMPT.md`.

Only items whose implementation and automated tests demonstrate working behavior are marked `[x]`. Partial items are marked `[~]`, and unimplemented master-spec items are marked `[ ]`.

---

## 1. Current Implementation Scope (Verified)

### Security Boundaries & Scope Enforcement
- [x] **Local-only default & IP classification**: Blocks private, link-local (`169.254.169.254`), multicast, reserved, and unapproved remote hosts (`validate_target_url`, `classify_ip`). Verified by `test_scope_blocks_ssrf_and_unapproved_remote` and `test_unapproved_remote_target_returns_exit_code_3`.
- [x] **Redirect & downgrade protection**: Revalidates redirect targets (`_NoRedirectHandler` + `validate_target_url`) and blocks `https -> http` downgrades. Verified by `test_redirect_to_metadata_ip_and_downgrade_blocked`.
- [x] **Strict remote allowlist validation**: Rejects `null`/whitespace `writtenAuthorizationRef` and `approvedBy`, rejects naive `testWindowUtc` timestamps, enforces `allowedPorts` and `permittedCategories`, and checks DNS resolution against `allowedIPs`. Verified by `test_remote_allowlist_null_auth_and_naive_window_rejected`.
- [x] **URL credential / query redaction & secret redaction**: Strips URL `userinfo`, redacts sensitive query parameters (`sanitize_url_for_report`), redacts secrets/headers with `sha256-...` fingerprints (`redact_text`). Verified by `test_redaction_and_disposable_db_guard` and `test_live_local_vulnerable_vs_secure_fixture_servers`.
- [x] **Disposable database guard**: Blocks production markers and enforces disposable naming patterns (`validate_disposable_db`). Verified by `test_redaction_and_disposable_db_guard`.
- [~] **Remote rate-limit config enforcement**: `safe_http_request` implements per-host `maxRequestsPerSecond` and `maxTotalRequests` throttling from `remoteAllowlist.rateLimit` via `rate_state`; live remote HTTP throttling is not integration-tested due to local-only test boundaries.

### Reconnaissance, Static Analysis & Supply Chain
- [x] **Repository discovery & stack fingerprinting**: Detects languages, manifests, package managers, frameworks, databases, queues/caches, identity libs, AI SDKs, Docker/CI/IaC/WAF/mobile artifacts, and public `.map` files (`discover_repo`). Verified by `test_fullstack_python_js_mobile_iac_ai_and_verification`.
- [x] **Python AST semantic analysis**: Detects OS command injection (including `from subprocess import run`), `eval`/`exec`/`pickle`/`marshal`, unsafe `yaml.load` (allowing positional `SafeLoader`), SSTI (including `jinja2.Template` and `source=`), ZipSlip (allowing `filter='data'`/`'tar'`), dynamic SQL (including intra-function variable tracking), TLS `verify=False` (scoped to HTTP client calls), `debug=True`, weak password hashes, `jwt.decode` (`verify_signature=False` and `algorithms=['none']`), and bare `except: pass`. Verified by `test_fullstack_python_js_mobile_iac_ai_and_verification` and `test_ast_false_positive_guards_and_unique_ids`.
- [x] **Multi-language & `.env` static rules**: Runs `MULTI_LANG_RULES` across JS/TS/JSX/TSX/Vue/Svelte/HTML/Go/PHP/Java/Ruby, `.py` files, and `.env`/`.env.*` files while skipping single-line and `/* ... */` block comments. Verified by `test_fullstack_python_js_mobile_iac_ai_and_verification`.
- [x] **Secrets, `.gitignore` & Git history**: Scans source files with segment-aware fixture detection, verifies `.env` exclusion in `.gitignore` (CRLF & `**/.env` aware) and tracked `.env` files, and runs bounded 50-commit Git history secret checks on `deep` profile. Verified by `test_fullstack_python_js_mobile_iac_ai_and_verification`.
- [x] **Manifest & IaC checks**: Checks missing JS/TS lockfiles, unpinned `requirements.txt` packages, Dockerfile root `USER` / `:latest`, Compose privileged/socket mounts, GitHub Actions `pull_request_target`, and AndroidManifest debuggable/cleartext flags. Verified by `test_fullstack_python_js_mobile_iac_ai_and_verification`.
- [~] **External scanner & existing test integration**: Detects installed toolchain binaries (`semgrep`, `pip-audit`, `trivy`, `osv-scanner`, `govulncheck`, `owasp-zap`) and optionally runs safe `npm` scripts (`--run-existing-tests`), but does not invoke Semgrep/Bandit/pip-audit/npm-audit automatically.

### Runtime HTTP, TLS, Headers, Cookies, CORS & Reporting
- [x] **Runtime HTTP headers, cookies, CORS, debug & admin route checks**: Checks `Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`/CSP `frame-ancestors`, HSTS (for HTTPS), `Set-Cookie` (`HttpOnly`, `SameSite`, `Secure`), passive untrusted `Origin` CORS reflection/wildcard+credentials, `X-Powered-By`, body stack traces, bounded 5-request rate-limit check, and unauthenticated `--admin-path` probe; fixes `headers.http_and_tls` reporting `NEEDS_VALIDATION` when `reachable == 0`. Verified by `test_blocked_target_with_zero_reachable_does_not_pass_headers_check`, `test_live_local_vulnerable_vs_secure_fixture_servers`, and `test_live_local_server_headers_and_admin_probe`.
- [~] **Live HTTPS TLS peer inspection**: `inspect_live_tls` inspects peer TLS version and certificate validation errors for `https://` targets; requires an authorized live HTTPS endpoint to exercise end-to-end.
- [x] **False-positive filtering, deduplication & multi-format reporting**: Deduplicates findings, rejects comment-line false positives, assigns globally unique finding IDs, computes the 18-Lock scorecard, prints the console summary, and generates `REPORT.md`, self-contained `REPORT.html` dashboard, and A4 `REPORT.pdf` (via ReportLab) using `--formats md,html,pdf` / `all`. Verified by `test_fullstack_python_js_mobile_iac_ai_and_verification`, `test_ast_false_positive_guards_and_unique_ids`, and `test_html_and_pdf_report_generation_with_escaping`.

### Bugs Fixed in This Review Pass
1. `validate_target_url`: Fixed `None` (`null`) authorization metadata (`writtenAuthorizationRef` / `approvedBy`) bypassing validation via `str(None) == "None"`; fixed naive `testWindowUtc` raising unhandled `TypeError`; added URL `userinfo` rejection and `allowedPorts` check.
2. `safe_http_request`: Added `https -> http` redirect downgrade block, populated `raw_headers` / `set_cookies` / `body_preview` / `redirects` on `HTTPError` responses, closed `HTTPError` cleanly, and added `remoteAllowlist.rateLimit` throttling support.
3. `audit_runtime_http_tls_ratelimit`: Fixed `headers.http_and_tls` falsely returning `PASS` when `reachable == 0` and a `SCOPE-BLOCKED` finding existed; added `Set-Cookie` attribute checks, passive CORS `Origin` reflection check, HSTS/live TLS check, `X-Powered-By`/stack-trace checks, and explicit `NOT_TESTED` status for rate-limit on non-local targets.
4. `audit_code_ai_mobile`: Fixed `MULTI_LANG_RULES` being skipped entirely on `.py` files and `FE-CLIENT-ENV-SECRET` skipping `.env`/`.env.*` files; added `/* ... */` multi-line block comment handling.
5. `PythonAstAuditor`: Fixed false positive on positional `yaml.load(x, yaml.SafeLoader)`, false positive on `tarfile.extractall(..., filter='data')`, false positive on non-HTTP `get_*` calls with `verify=False`, missed direct imports (`from subprocess import run`, `from jinja2 import Template`), missed `jwt.decode(..., algorithms=['none'])`, and intra-function dynamic SQL variables.
6. `audit_secrets_and_env`: Fixed `is_fixture` substring bug (paths like `latest_auth.py` no longer downgraded as `test`) and `.gitignore` CRLF / `**/.env` matching.
7. `verify_and_dedupe_findings` / `compute_18_locks` / `run_audit`: Enforced globally unique finding IDs across files, fixed Lock 18 description under `--no-file`, and wired `localTargets` / `syntheticAuth.adminPath` from `--targets-config`.

---

## 2. Missing Functionality vs `MASTER_SECURITY_FRAMEWORK_PROMPT.md`

The current repository is a single-script zero-dependency auditor (`security_audit.py`), whereas `MASTER_SECURITY_FRAMEWORK_PROMPT.md` specifies a full modular `website-security-auditor/` platform. The following master-spec components remain unimplemented:

- [ ] **Phase 1 — Modular Platform Foundation**: Multi-package layout (`core/`, `plugins/`, `profiles/`, `config/*.yaml`), Python 3.12+ / Pydantic configuration validation, Typer + Rich CLI subcommands (`scan`, `report`, `history`, `compare`, `modules`, `validate-config`), async `httpx`/`aiohttp` request manager, emergency stop signal handler, and persistent audit log.
- [ ] **Phase 2 — Active Reconnaissance**: Playwright/HTTP crawler with depth limits, `robots.txt` & `sitemap.xml` parser, HTML link/form/JS route discovery, HTTP method enumeration, and query/form parameter extraction.
- [ ] **Phase 3 — Authentication & Multi-Role Authorization**: Active login/session/OTP/refresh-token/logout/fixation testing, live JWT verification/tampering checks, and multi-role RBAC/IDOR/BOLA/BFLA/tenant-isolation execution engine (currently `fixtures/synthetic-users.json` and `fixtures/synthetic-data.json` are static reference fixtures only).
- [ ] **Phase 4 — Active API & Controlled DAST Injection**: OpenAPI/Swagger parser, GraphQL, WebSocket & Socket.IO testers, and active canary-based SQLi, NoSQLi, reflected/stored/DOM XSS, CSRF, SSRF callback fixture, command injection, path traversal, SSTI, and CRLF testers.
- [ ] **Phase 5 — File Upload, Infrastructure & Integrated SAST/SCA**: Active synthetic file upload tester (extension, MIME, magic bytes, SVG, size, storage permissions), active authorized Redis/DB/cloud exposure checks, and direct execution/parsing of Semgrep, Bandit, `npm audit`, `pip-audit`, and OWASP ZAP.
- [ ] **Phase 6 — Business Logic Engine**: Configurable YAML/Python workflow state-transition, self-approval, ownership change, and duplicate/idempotency testers.
- [~] **Phase 7 — Validation Lifecycle, Risk Scoring, History & Multi-Format Reporting**: HTML dashboard (`render_html_report`) and ReportLab A4 PDF (`render_pdf_report`) plus Markdown (`REPORT.md`) are implemented and tested; remaining items are the full `DETECTED -> VALIDATING -> CONFIRMED / UNVERIFIED / FALSE_POSITIVE` HTTP evidence lifecycle, CVSS v4.0 + ASVS mapping, SQLite/SQLAlchemy scan history and baseline comparison (`compare`), and standalone JSON report export.
- [ ] **Phase 8 — Standalone Vulnerable & Secure Test Application**: Dedicated local vulnerable + secure multi-endpoint test web app (note: in-process HTTP transport doubles in `tests/test_security_audit.py` currently verify vulnerable vs. secure response handling).
