from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import http.client
import io
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

import security_audit as sa


class _FakeHTTPResponse:
    """Minimal urllib response double with real HTTPMessage headers."""

    def __init__(self, status: int, headers_list: list, body: bytes) -> None:
        self.status = status
        self.headers = http.client.HTTPMessage()
        for k, v in headers_list:
            self.headers.add_header(k, v)
        self._stream = io.BytesIO(body)

    def read(self, amt: int = -1) -> bytes:
        return self._stream.read(amt)

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args: object) -> None:
        self._stream.close()


class _FixtureOpener:
    """In-process transport double exercising full safe_http_request logic."""

    def __init__(self, mode: str) -> None:
        self.mode = mode

    def open(self, req: object, timeout: float = 5.0) -> _FakeHTTPResponse:
        full_url = getattr(req, "full_url", "")
        headers = {k.lower(): v for k, v in getattr(req, "header_items", lambda: [])()}

        if self.mode == "redirect_ssrf":
            msg = http.client.HTTPMessage()
            msg.add_header("Location", "http://169.254.169.254/latest/meta-data/")
            raise urllib.error.HTTPError(full_url, 302, "Found", msg, io.BytesIO(b""))

        if self.mode == "redirect_downgrade":
            msg = http.client.HTTPMessage()
            msg.add_header("Location", "http://127.0.0.1:3000/insecure")
            raise urllib.error.HTTPError(full_url, 301, "Moved Permanently", msg, io.BytesIO(b""))

        if self.mode == "vulnerable":
            if full_url.endswith("/api/admin/users"):
                return _FakeHTTPResponse(200, [("Content-Type", "application/json")], b'{"users":["admin"]}')
            hdrs = [
                ("Content-Type", "text/html"),
                ("X-Powered-By", "Express"),
                ("Set-Cookie", "sid=supersecretcookie123; Path=/"),
            ]
            if "origin" in headers:
                hdrs.append(("Access-Control-Allow-Origin", headers["origin"]))
                hdrs.append(("Access-Control-Allow-Credentials", "true"))
            return _FakeHTTPResponse(
                200,
                hdrs,
                b"Traceback (most recent call last):\n  File 'app.py', line 1",
            )

        if self.mode == "secure":
            if full_url.endswith("/api/admin/users"):
                msg = http.client.HTTPMessage()
                msg.add_header("Content-Type", "application/json")
                raise urllib.error.HTTPError(full_url, 401, "Unauthorized", msg, io.BytesIO(b'{"error":"unauthorized"}'))
            return _FakeHTTPResponse(
                200,
                [
                    ("Content-Type", "application/json"),
                    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Referrer-Policy", "strict-origin-when-cross-origin"),
                    ("X-Frame-Options", "DENY"),
                    ("X-RateLimit-Remaining", "99"),
                    ("Set-Cookie", "sid=supersecretcookie123; HttpOnly; SameSite=Strict; Path=/"),
                ],
                b'{"status":"ok"}',
            )

        msg = http.client.HTTPMessage()
        raise urllib.error.HTTPError(full_url, 404, "Not Found", msg, io.BytesIO(b""))


class TestAdvancedSecurityAudit(unittest.TestCase):
    def test_redaction_and_disposable_db_guard(self) -> None:
        fake_aws = "AKIA" + "1234567890ABCDEF"
        fake_gh = "ghp_" + "1234567890abcdefghij1234567890"
        out = sa.redact_text(f"key={fake_aws} token={fake_gh}")
        self.assertNotIn(fake_aws, out)
        self.assertNotIn(fake_gh, out)
        self.assertIn("[REDACTED:", out)

        sanitized = sa.sanitize_url_for_report("http://admin:s3cr3t@127.0.0.1:3000/cb?token=tok12345&page=1")
        self.assertNotIn("s3cr3t", sanitized)
        self.assertNotIn("tok12345", sanitized)
        self.assertIn("page=1", sanitized)

        self.assertTrue(sa.validate_disposable_db("studyon_test_db")[0])
        self.assertFalse(sa.validate_disposable_db("studyon_production")[0])
        self.assertFalse(sa.validate_disposable_db("main_users_db")[0])

    def test_scope_blocks_ssrf_and_unapproved_remote(self) -> None:
        self.assertTrue(sa.validate_target_url("http://127.0.0.1:3000/health", resolve_dns=False)[0])
        self.assertFalse(sa.validate_target_url("http://169.254.169.254/latest/meta-data/", resolve_dns=False)[0])
        self.assertFalse(sa.validate_target_url("http://10.0.0.12/admin", resolve_dns=False)[0])
        self.assertFalse(sa.validate_target_url("https://example.com", resolve_dns=False)[0])
        self.assertFalse(sa.validate_target_url("http://user:pass@127.0.0.1:3000", resolve_dns=False)[0])

    def test_remote_allowlist_null_auth_and_naive_window_rejected(self) -> None:
        now = datetime.now(timezone.utc)
        cfg_null = {
            "remoteAllowlist": [{
                "enabled": True,
                "hostname": "staging.example.invalid",
                "environment": "staging",
                "writtenAuthorizationRef": None,
                "approvedBy": None,
                "testWindowUtc": {
                    "start": (now - timedelta(hours=1)).isoformat(),
                    "end": (now + timedelta(hours=1)).isoformat(),
                },
                "permittedCategories": ["headers"],
            }]
        }
        ok, _, reason = sa.validate_target_url("https://staging.example.invalid", cfg_null, resolve_dns=False)
        self.assertFalse(ok)
        self.assertIn("missing writtenAuthorizationRef", reason)

        cfg_naive = {
            "remoteAllowlist": [{
                "enabled": True,
                "hostname": "staging.example.invalid",
                "environment": "staging",
                "writtenAuthorizationRef": "SEC-101",
                "approvedBy": "Security Lead",
                "testWindowUtc": {
                    "start": "2026-01-01T00:00:00",
                    "end": "2027-01-01T00:00:00",
                },
                "permittedCategories": ["headers"],
            }]
        }
        ok2, _, reason2 = sa.validate_target_url("https://staging.example.invalid", cfg_naive, resolve_dns=False)
        self.assertFalse(ok2)
        self.assertIn("timezone", reason2)

        cfg_ports = {
            "remoteAllowlist": [{
                "enabled": True,
                "hostname": "staging.example.invalid",
                "environment": "staging",
                "writtenAuthorizationRef": "SEC-101",
                "approvedBy": "Security Lead",
                "allowedPorts": [8443],
                "testWindowUtc": {
                    "start": (now - timedelta(hours=1)).isoformat(),
                    "end": (now + timedelta(hours=1)).isoformat(),
                },
                "permittedCategories": ["headers"],
            }]
        }
        self.assertFalse(sa.validate_target_url("https://staging.example.invalid", cfg_ports, resolve_dns=False)[0])
        self.assertTrue(sa.validate_target_url("https://staging.example.invalid:8443", cfg_ports, resolve_dns=False)[0])

    def test_blocked_target_with_zero_reachable_does_not_pass_headers_check(self) -> None:
        findings, checks = sa.audit_runtime_http_tls_ratelimit(["https://example.com"], None, [10])
        self.assertTrue(any(f.id.startswith("SCOPE-BLOCKED") for f in findings))
        hdr_check = next(c for c in checks if c.check_id == "headers.http_and_tls")
        self.assertEqual(hdr_check.status, "NEEDS_VALIDATION")

    def test_redirect_to_metadata_ip_and_downgrade_blocked(self) -> None:
        with patch("urllib.request.build_opener", return_value=_FixtureOpener("redirect_ssrf")):
            res = sa.safe_http_request("http://127.0.0.1:3000/start", None, [10])
            self.assertFalse(res["ok"])
            self.assertTrue(res["blocked"])
            self.assertIn("Blocked redirect", res["reason"])

        with patch("urllib.request.build_opener", return_value=_FixtureOpener("redirect_downgrade")):
            res2 = sa.safe_http_request("https://127.0.0.1:3443/start", None, [10])
            self.assertFalse(res2["ok"])
            self.assertTrue(res2["blocked"])
            self.assertIn("HTTPS to HTTP downgrade", res2["reason"])

    def test_fullstack_python_js_mobile_iac_ai_and_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "package.json").write_text(
                '{"name":"demo","dependencies":{"express":"^4.18.0","mongoose":"^8.0.0","openai":"^4.0.0"}}',
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text("flask\nrequests==2.32.5\n", encoding="utf-8")
            (root / ".env").write_text("NEXT_PUBLIC_API_SECRET=real_secret_value_12345\n", encoding="utf-8")
            (root / "app.py").write_text(
                "\n".join([
                    "import subprocess, yaml, requests, jwt, tarfile",
                    "from subprocess import run",
                    "from jinja2 import Template",
                    "def handler(x, tf):",
                    "    subprocess.run(x, shell=True)",
                    "    run(x, shell=True)",
                    "    yaml.load(x)",
                    "    requests.get('https://localhost', verify=False)",
                    "    q = f'SELECT * FROM users WHERE name={x}'",
                    "    cursor.execute(q)",
                    "    render_template_string(f'Hello {x}')",
                    "    Template(f'Hi {x}')",
                    "    tf.extractall('/tmp/out')",
                    "    jwt.decode(x, options={'verify_signature': False})",
                    "    allow_origins=['*']",
                    "def risky():",
                    "    try:",
                    "        return 1",
                    "    except:",
                    "        pass",
                ]),
                encoding="utf-8",
            )
            (root / "src" / "other.py").write_text(
                "import os\ndef run_other(cmd):\n    os.system(cmd)\n",
                encoding="utf-8",
            )
            (root / "src" / "latest_auth.py").write_text(
                "AWS_KEY = 'AKIA1234567890ABCDEF'\n",
                encoding="utf-8",
            )
            (root / "src" / "routes.js").write_text(
                "\n".join([
                    "// res.redirect(req.query.next) comment should be ignored",
                    "/*",
                    "eval(untrusted)",
                    "*/",
                    "const k = process.env.NEXT_PUBLIC_API_SECRET;",
                    "const item = await Item.findById(req.params.id);",
                    "const user = await User.create(req.body);",
                    "res.redirect(req.query.next);",
                ]),
                encoding="utf-8",
            )
            (root / "AndroidManifest.xml").write_text(
                '<manifest><application android:debuggable="true" android:usesCleartextTraffic="true"/></manifest>',
                encoding="utf-8",
            )
            (root / "Dockerfile").write_text("FROM node:latest\nCMD [\"node\", \"index.js\"]\n", encoding="utf-8")

            report_file = root / "REPORT.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sa.run_audit(["--repo", str(root), "--profile", "deep", "--out", str(report_file)])

            self.assertEqual(rc, 1)
            md = report_file.read_text(encoding="utf-8")
            console = buf.getvalue()

            self.assertIn("BUGS & SECURITY ISSUES FOUND", console)
            self.assertIn("WHAT TO IMPROVE NEXT", console)
            self.assertIn("Server-Side Template Injection", md)
            self.assertIn("Archive `extractall()`", md)
            self.assertIn("Sensitive key exposed via client-bundled env prefix", md)
            self.assertIn("Potential IDOR", md)
            self.assertIn("Potential Mass Assignment", md)
            self.assertIn("Overly permissive CORS origin policy", md)
            self.assertIn("Unpinned Python dependencies", md)
            self.assertIn("AndroidManifest enables `android:debuggable=\"true\"`", md)
            self.assertIn("runs as root", md)
            self.assertIn("ai.llm", md)
            # Comment lines must NOT produce findings
            self.assertNotIn("src/routes.js:1", md)
            self.assertNotIn("src/routes.js:3", md)
            # .env client secret must be caught
            self.assertIn(".env:1", md)
            # `latest_auth.py` must NOT be downgraded as a "test" fixture
            self.assertIn("src/latest_auth.py:1", md)
            self.assertNotIn("Confidence: LOW", md.split("src/latest_auth.py:1")[0].split("### ")[-1])
            # Unique finding IDs across Python files (`app.py` and `src/other.py` both emit PY-CMD)
            self.assertIn("### [PY-CMD-1]", md)
            self.assertIn("### [PY-CMD-2]", md)

    def test_ast_false_positive_guards_and_unique_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(".env\n", encoding="utf-8")
            (root / "safe.py").write_text(
                "\n".join([
                    "import yaml, tarfile, subprocess, jwt",
                    "def get_widget(uid, verify=False):",
                    "    return uid, verify",
                    "def load_safe(data, tf):",
                    "    yaml.load(data, yaml.SafeLoader)",
                    "    tf.extractall('/tmp/out', filter='data')",
                    "    subprocess.run(['echo', 'ok'], shell=False, check=True)",
                    "    jwt.decode('tok', 'secret', algorithms=['HS256'])",
                ]),
                encoding="utf-8",
            )
            report_file = root / "REPORT.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sa.run_audit(["--repo", str(root), "--profile", "quick", "--target", "http://127.0.0.1:9", "--out", str(report_file)])
            self.assertEqual(rc, 0)
            md = report_file.read_text(encoding="utf-8")
            self.assertIn("No confirmed or candidate bugs were triggered", md)

    def test_live_local_vulnerable_vs_secure_fixture_servers(self) -> None:
        with patch("urllib.request.build_opener", return_value=_FixtureOpener("vulnerable")), tempfile.TemporaryDirectory() as tmp:
            out_md = Path(tmp) / "REPORT.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sa.run_audit([
                    "--repo", tmp,
                    "--profile", "standard",
                    "--target", "http://127.0.0.1:3000",
                    "--admin-path", "/api/admin/users",
                    "--out", str(out_md),
                ])
            self.assertEqual(rc, 1)
            md = out_md.read_text(encoding="utf-8")
            self.assertIn("AUTH-ADMIN-UNAUTH-1", md)
            self.assertIn("COOKIE-FLAG-", md)
            self.assertIn("CORS-REFLECT-", md)
            self.assertIn("HDR-XPOWERED-", md)
            self.assertIn("DBG-STACK-", md)
            self.assertIn("Missing `content-security-policy`", md)
            self.assertNotIn("supersecretcookie123", md)

        with patch("urllib.request.build_opener", return_value=_FixtureOpener("secure")), tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".gitignore").write_text(".env\n", encoding="utf-8")
            out_md = Path(tmp) / "REPORT.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sa.run_audit([
                    "--repo", tmp,
                    "--profile", "standard",
                    "--target", "http://127.0.0.1:3000",
                    "--admin-path", "/api/admin/users",
                    "--out", str(out_md),
                ])
            self.assertEqual(rc, 0)
            md = out_md.read_text(encoding="utf-8")
            self.assertIn("No confirmed or candidate bugs were triggered", md)
            self.assertIn("| `headers.http_and_tls` | APPLICABLE | PASS |", md)
            self.assertIn("| `performance.safe_ratelimit` | APPLICABLE | PASS |", md)

    def test_live_local_server_headers_and_admin_probe(self) -> None:
        def fake_http(url: str, *args: object, **kwargs: object) -> dict:
            return {
                "ok": True,
                "blocked": False,
                "mode": "local",
                "url": url,
                "status": 200,
                "headers": {"content-type": "application/json"},
                "raw_headers": {"content-type": "application/json"},
                "body_preview": '{"ok":true}',
                "redirects": 0,
            }

        with tempfile.TemporaryDirectory() as tmp, patch("security_audit.safe_http_request", side_effect=fake_http):
            out_md = Path(tmp) / "REPORT.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sa.run_audit([
                    "--repo", tmp,
                    "--profile", "standard",
                    "--target", "http://127.0.0.1:3000",
                    "--admin-path", "/api/admin/users",
                    "--out", str(out_md),
                ])
            self.assertEqual(rc, 1)  # CRITICAL unauthenticated admin 200
            md = out_md.read_text(encoding="utf-8")
            self.assertIn("AUTH-ADMIN-UNAUTH-1", md)
            self.assertIn("Missing `content-security-policy`", md)
            self.assertIn("5 bounded sequential requests", md)

    def test_unapproved_remote_target_returns_exit_code_3(self) -> None:
        rc = sa.run_audit(["--repo", ".", "--target", "https://example.com", "--no-file"])
        self.assertEqual(rc, 3)

    def test_invalid_format_returns_exit_code_2(self) -> None:
        rc = sa.run_audit(["--repo", ".", "--formats", "xml", "--no-file"])
        self.assertEqual(rc, 2)

    def test_html_and_pdf_report_generation_with_escaping(self) -> None:
        from pypdf import PdfReader

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "import os\n"
                "def f(x):\n"
                "    os.system(x)\n"
                "    cursor.execute(f'SELECT * FROM t WHERE name=<script>{x}</script> & 1=1')\n",
                encoding="utf-8",
            )
            out_md = root / "out" / "FINAL_REPORT.md"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = sa.run_audit([
                    "--repo", str(root),
                    "--profile", "quick",
                    "--formats", "md,html,pdf",
                    "--out", str(out_md),
                ])
            self.assertEqual(rc, 1)

            out_html = out_md.with_suffix(".html")
            out_pdf = out_md.with_suffix(".pdf")
            self.assertTrue(out_md.exists())
            self.assertTrue(out_html.exists())
            self.assertTrue(out_pdf.exists())

            html_txt = out_html.read_text(encoding="utf-8")
            self.assertIn("<!DOCTYPE html>", html_txt)
            self.assertIn("Security Score", html_txt)
            self.assertIn("Posture Gauge", html_txt)
            self.assertIn("18-Lock Control Posture", html_txt)
            self.assertIn("Category &times; Severity Matrix", html_txt)
            self.assertIn("PY-CMD-1", html_txt)
            self.assertIn("PY-SQLI-2", html_txt)
            self.assertNotIn("<script>{x}</script>", html_txt)

            pdf_bytes = out_pdf.read_bytes()
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
            reader = PdfReader(str(out_pdf))
            self.assertGreaterEqual(len(reader.pages), 2)
            extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
            self.assertIn("Consolidated Security & QA Assessment Report", extracted)
            self.assertIn("PY-CMD-1", extracted)
            self.assertIn("PY-SQLI-2", extracted)

    def test_locked_pdf_falls_back_to_timestamped_file(self) -> None:
        orig_render = sa.render_pdf_report
        calls = []

        def flaky_pdf(pdf_path: Path, *args: object, **kwargs: object) -> None:
            calls.append(pdf_path.name)
            if len(calls) == 1:
                raise PermissionError("locked by viewer")
            orig_render(pdf_path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp, patch("security_audit.render_pdf_report", side_effect=flaky_pdf):
            (Path(tmp) / ".gitignore").write_text(".env\n", encoding="utf-8")
            out_md = Path(tmp) / "REPORT.md"
            buf = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(buf), patch("sys.stderr", err):
                rc = sa.run_audit([
                    "--repo", tmp,
                    "--profile", "quick",
                    "--target", "http://127.0.0.1:9",
                    "--formats", "md,pdf",
                    "--out", str(out_md),
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0], "REPORT.pdf")
            self.assertRegex(calls[1], r"^REPORT_\d{8}_\d{6}\.pdf$")
            self.assertTrue((Path(tmp) / calls[1]).exists())
            self.assertIn("locked by another process", err.getvalue())


if __name__ == "__main__":
    unittest.main()
