#!/usr/bin/env python3
"""
Advanced Authorized Security & End-to-End QA Auditor (Python 3.9+, Zero Dependencies).

Covers:
- Deep multi-language repository reconnaissance & threat-model summary.
- Semantic Python AST analysis (SQLi, CMDi, SSTI, ZipSlip, pickle/yaml, JWT, TLS, debug, weak hashes).
- Multi-language static analysis (JS/TS/React/Next/Express/Go/PHP/Java/Ruby: XSS, IDOR, mass-assignment,
  CORS, SSRF, open redirects, prototype pollution, upload traversal, webhook HMAC, client env secrets).
- AI/LLM agent security checks (when AI SDKs exist) & Mobile/Native checks (when Android/iOS exist).
- Secrets, .env/.gitignore hygiene, bounded Git history scan, dependency lockfiles/audits, Docker/CI/IaC.
- Strict local-only network safety boundary (DNS/SSRF/metadata IP guard, manual redirect validation).
- Safe local HTTP header, bounded rate-limit, TLS/crypto runtime capability, and optional scanner detection.
- Independent false-positive challenge pass + clear console dashboard + single consolidated REPORT.md.
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import html as html_mod
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request


# ---------------------------------------------------------------------------
# Constants & Profiles
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

PROFILE_CONFIGS: Dict[str, Dict[str, Any]] = {
    "quick": {"global_timeout_s": 120, "max_requests": 20, "git_history": False},
    "standard": {"global_timeout_s": 300, "max_requests": 100, "git_history": False},
    "deep": {"global_timeout_s": 600, "max_requests": 200, "git_history": True},
}

IGNORED_DIRS = {
    "node_modules", ".git", "dist", "build", ".next", ".nuxt", "out",
    "coverage", "vendor", "__pycache__", ".venv", "venv", "target",
    ".terraform", ".gradle", ".idea", ".vscode", ".pytest_cache", ".mypy_cache",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".tar", ".gz", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
    ".exe", ".dll", ".so", ".dylib", ".apk", ".ipa", ".lockb", ".pyc",
}

BASELINE_18_LOCKS = [
    (1, "Secrets and API keys"),
    (2, "Environment files"),
    (3, "Admin routes"),
    (4, "Data ownership / IDOR"),
    (5, "Input and queries"),
    (6, "Password storage"),
    (7, "XSS and DOM safety"),
    (8, "Login abuse / rate-limit controls"),
    (9, "API authorization"),
    (10, "CORS policy"),
    (11, "Security headers & TLS"),
    (12, "Production debug exposure"),
    (13, "Dependencies & supply chain"),
    (14, "Unused/deprecated surfaces"),
    (15, "File uploads"),
    (16, "Database & infrastructure security"),
    (17, "Git history secrets"),
    (18, "Full report & top improvements"),
]


@dataclass
class Finding:
    id: str
    title: str
    severity: str       # CRITICAL | HIGH | MEDIUM | LOW | INFO
    confidence: str     # HIGH | MEDIUM | LOW
    status: str         # CONFIRMED | NEEDS_VALIDATION | REJECTED
    category: str
    locks: List[int]
    component: str
    location: str
    preconditions: str
    what_is_wrong: str
    why_it_matters: str
    how_to_improve: str
    evidence: str
    cwe: str = ""
    owasp: str = ""
    retest: str = ""
    fp_notes: str = "Verify dataflow reachability and existing upstream middleware."


@dataclass
class CheckStatus:
    check_id: str
    applicability: str  # APPLICABLE | NOT_APPLICABLE
    status: str         # PASS | FAIL | NEEDS_VALIDATION | NOT_TESTED | NOT_APPLICABLE
    locks: List[int]
    summary: str


@dataclass
class ImprovementTip:
    priority: str
    area: str
    recommendation: str


# ---------------------------------------------------------------------------
# Redaction & Secret Fingerprinting
# ---------------------------------------------------------------------------

SECRET_RULES: List[Tuple[str, str, str, re.Pattern[str]]] = [
    ("SEC-AWS-KEY", "AWS Access Key ID", "HIGH",
     re.compile(r"\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b")),
    ("SEC-GITHUB-TOKEN", "GitHub Token", "HIGH",
     re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b")),
    ("SEC-GITHUB-PAT", "GitHub Fine-Grained PAT", "HIGH",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("SEC-OPENAI-KEY", "OpenAI / AI API Key", "HIGH",
     re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("SEC-ANTHROPIC-KEY", "Anthropic API Key", "HIGH",
     re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("SEC-GOOGLE-KEY", "Google API Key", "HIGH",
     re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("SEC-STRIPE-KEY", "Stripe Secret Key", "HIGH",
     re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b")),
    ("SEC-SLACK-TOKEN", "Slack Token", "HIGH",
     re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("SEC-PRIVATE-KEY", "PEM Private Key", "CRITICAL",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("SEC-JWT", "Hardcoded JWT", "MEDIUM",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("SEC-DB-URI", "Database URI with Embedded Credentials", "HIGH",
     re.compile(r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqps?)://[^\s:@/'\"]+:[^\s@/'\"]+@[^\s/'\"]+")),
    ("SEC-GENERIC-SECRET", "Hardcoded Secret Assignment", "MEDIUM",
     re.compile(r"(?i)\b(?:api_?key|secret_?key|jwt_?secret|client_?secret|auth_?token|private_?key|db_?password)\b\s*[:=]\s*['\"]([^'\"\r\n]{8,})['\"]")),
]

PLACEHOLDER_RE = re.compile(
    r"(?i)(example|placeholder|changeme|your_?|dummy|synthetic|test_?only|redacted|xxxx|<[^>]+>|\$\{[^}]+\}|process\.env\.|os\.environ)"
)

SENSITIVE_HEADER_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "proxy-authorization", "x-csrf-token",
}


def sha256_fp(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def redact_text(text: str) -> str:
    out = text
    for rule_id, _, _, pattern in SECRET_RULES:
        def _repl(m: re.Match[str], rid: str = rule_id) -> str:
            val = m.group(0)
            if rid == "SEC-GENERIC-SECRET" and PLACEHOLDER_RE.search(val):
                return val
            return f"[REDACTED:{rid}:sha256-{sha256_fp(val)}]"
        out = pattern.sub(_repl, out)
    return out


# ---------------------------------------------------------------------------
# Scope, SSRF & Disposable-DB Safety Guard
# ---------------------------------------------------------------------------

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def classify_ip(ip_str: str) -> Tuple[bool, bool, str]:
    clean = ip_str.strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False, True, "Invalid IP literal"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return True, False, "Loopback"
    if ip.is_link_local:
        return False, True, "Link-local / Cloud metadata range"
    if ip.is_private:
        return False, True, "Private network range"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False, True, "Reserved/unspecified range"
    return False, False, "Public IP"


def validate_disposable_db(db_name_or_uri: str) -> Tuple[bool, str]:
    if not db_name_or_uri:
        return False, "No database identifier provided"
    if re.search(r"(prod|production|live|primary-cust)", db_name_or_uri, re.I):
        return False, "Database identifier contains production marker; write operations blocked"
    if not re.search(r"(test|local|dev|sandbox|ci|ephemeral)", db_name_or_uri, re.I):
        return False, "Database identifier lacks disposable pattern (test/local/dev/sandbox/ci)"
    return True, "Disposable test database verified"


def sanitize_url_for_report(url: str) -> str:
    """Strip userinfo and redact sensitive query parameter values for safe reporting."""
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    query = parsed.query
    if query:
        pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
        redacted_pairs = []
        for k, v in pairs:
            if re.search(r"(pass|pwd|secret|token|key|auth|session|jwt|code)", k, re.I) and v:
                redacted_pairs.append((k, f"[REDACTED:sha256-{sha256_fp(v)}]"))
            else:
                redacted_pairs.append((k, v))
        query = urllib.parse.urlencode(redacted_pairs)
    rebuilt = urllib.parse.urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, ""))
    return redact_text(rebuilt)


def validate_target_url(
    url: str,
    allowlist_cfg: Optional[Dict[str, Any]] = None,
    category: str = "headers",
    resolve_dns: bool = True,
) -> Tuple[bool, str, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, "blocked", f"Unsupported scheme '{parsed.scheme}'; only http/https allowed"
    if parsed.username is not None or parsed.password is not None:
        return False, "blocked", "URLs containing userinfo credentials are not permitted"
    try:
        port = parsed.port
    except ValueError:
        return False, "blocked", "Invalid port in URL"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "blocked", "Missing hostname in URL"

    if host in LOCAL_HOSTS:
        if resolve_dns and host == "localhost":
            try:
                for info in socket.getaddrinfo(host, None):
                    ip = info[4][0]
                    is_lb, _, reason = classify_ip(ip)
                    if not is_lb:
                        return False, "blocked", f"localhost resolved to non-loopback {ip} ({reason})"
            except OSError:
                pass
        return True, "local", "Permitted local loopback target"

    if not allowlist_cfg:
        return False, "blocked", f"Remote host '{host}' blocked (local-only default enforced)"

    entries = allowlist_cfg.get("remoteAllowlist", [])
    match = next(
        (e for e in entries if e.get("enabled") is True and str(e.get("hostname", "")).lower() == host),
        None,
    )
    if not match:
        return False, "blocked", f"Remote host '{host}' is not enabled in remoteAllowlist"
    if str(match.get("environment", "")).lower() == "production" and not match.get("explicitProductionOverride"):
        return False, "blocked", f"Production host '{host}' blocked without explicitProductionOverride"

    raw_auth_ref = match.get("writtenAuthorizationRef")
    raw_approved_by = match.get("approvedBy")
    auth_ref = raw_auth_ref.strip() if isinstance(raw_auth_ref, str) else ""
    approved_by = raw_approved_by.strip() if isinstance(raw_approved_by, str) else ""
    if not auth_ref or not approved_by or "REQUIRED" in auth_ref.upper() or "REQUIRED" in approved_by.upper():
        return False, "blocked", f"Remote host '{host}' missing writtenAuthorizationRef or approvedBy"

    win = match.get("testWindowUtc") or {}
    try:
        start = datetime.fromisoformat(str(win.get("start", "")).replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(win.get("end", "")).replace("Z", "+00:00"))
        if start.tzinfo is None or end.tzinfo is None:
            return False, "blocked", f"testWindowUtc for '{host}' must include explicit UTC timezone"
        now = datetime.now(timezone.utc)
        if not (start <= now <= end):
            return False, "blocked", f"Current UTC time outside approved testWindowUtc for '{host}'"
    except (ValueError, TypeError):
        return False, "blocked", f"Invalid testWindowUtc for '{host}'"

    allowed_ports = match.get("allowedPorts")
    if allowed_ports:
        eff_port = port or (443 if parsed.scheme == "https" else 80)
        if eff_port not in {int(p) for p in allowed_ports}:
            return False, "blocked", f"Port {eff_port} not in allowedPorts for '{host}'"

    permitted = match.get("permittedCategories") or []
    if category not in permitted and "*" not in permitted:
        return False, "blocked", f"Category '{category}' not permitted for '{host}'"

    if resolve_dns:
        try:
            allowed_ips = set(match.get("allowedIPs") or [])
            infos = socket.getaddrinfo(host, None)
            if not infos:
                return False, "blocked", f"DNS resolution returned no addresses for '{host}'"
            for info in infos:
                ip = info[4][0]
                _, is_restricted, reason = classify_ip(ip)
                if is_restricted and ip not in allowed_ips:
                    return False, "blocked", f"Resolved IP {ip} blocked: {reason}"
                if allowed_ips and ip not in allowed_ips:
                    return False, "blocked", f"Resolved IP {ip} not in allowedIPs"
        except OSError as exc:
            return False, "blocked", f"DNS resolution failed for '{host}': {exc}"

    return True, "remote", f"Authorized remote target ({match.get('environment')})"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _get_remote_rate_limit(allowlist_cfg: Optional[Dict[str, Any]], host: str) -> Tuple[Optional[float], Optional[int]]:
    if not allowlist_cfg:
        return None, None
    for entry in allowlist_cfg.get("remoteAllowlist", []):
        if entry.get("enabled") is True and str(entry.get("hostname", "")).lower() == host:
            rl = entry.get("rateLimit") or {}
            rps = rl.get("maxRequestsPerSecond")
            max_total = rl.get("maxTotalRequests")
            return (float(rps) if rps else None), (int(max_total) if max_total else None)
    return None, None


def safe_http_request(
    url: str,
    allowlist_cfg: Optional[Dict[str, Any]],
    budget: List[int],
    method: str = "GET",
    extra_headers: Optional[Dict[str, str]] = None,
    category: str = "headers",
    timeout_s: float = 5.0,
    max_redirects: int = 3,
    rate_state: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    current = url
    # Bypass system/env proxies so local loopback requests never leave localhost
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    req_headers = {"User-Agent": "ViTric-Python-Security-QA/2.0 (Authorized-Assessment)"}
    if extra_headers:
        req_headers.update(extra_headers)

    allowed, mode, reason = validate_target_url(current, allowlist_cfg, category=category)
    if not allowed:
        return {"ok": False, "blocked": True, "reason": reason, "url": sanitize_url_for_report(current)}

    for hops in range(max_redirects + 1):
        if budget[0] <= 0:
            return {"ok": False, "blocked": True, "reason": "Request ceiling reached", "url": sanitize_url_for_report(current)}

        parsed_cur = urllib.parse.urlparse(current)
        cur_host = (parsed_cur.hostname or "").lower()
        if mode == "remote" and rate_state is not None:
            rps, max_total = _get_remote_rate_limit(allowlist_cfg, cur_host)
            counts = rate_state.setdefault("counts", {})
            last_ts = rate_state.setdefault("last_ts", {})
            used = counts.get(cur_host, 0)
            if max_total is not None and used >= max_total:
                return {"ok": False, "blocked": True, "reason": f"Remote host '{cur_host}' maxTotalRequests ({max_total}) reached", "url": sanitize_url_for_report(current)}
            if rps and rps > 0 and cur_host in last_ts:
                min_interval = 1.0 / rps
                elapsed = time.monotonic() - last_ts[cur_host]
                if elapsed < min_interval:
                    time.sleep(min_interval - elapsed)
            counts[cur_host] = used + 1
            last_ts[cur_host] = time.monotonic()

        budget[0] -= 1
        req = urllib.request.Request(current, method=method, headers=req_headers)
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                hdrs = {
                    k.lower(): (f"[REDACTED:HEADER:sha256-{sha256_fp(v)}]" if k.lower() in SENSITIVE_HEADER_KEYS else v)
                    for k, v in resp.headers.items()
                }
                raw_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                body = resp.read(2048).decode("utf-8", errors="replace")
                return {
                    "ok": True, "blocked": False, "mode": mode, "url": sanitize_url_for_report(current),
                    "status": resp.status, "headers": hdrs, "raw_headers": raw_hdrs,
                    "set_cookies": set_cookies,
                    "body_preview": redact_text(body[:512]), "redirects": hops,
                }
        except urllib.error.HTTPError as err:
            try:
                if err.code in (301, 302, 303, 307, 308) and err.headers and err.headers.get("Location"):
                    next_url = urllib.parse.urljoin(current, err.headers["Location"])
                    if parsed_cur.scheme == "https" and urllib.parse.urlparse(next_url).scheme == "http":
                        return {"ok": False, "blocked": True, "reason": "Blocked redirect: HTTPS to HTTP downgrade", "url": sanitize_url_for_report(current)}
                    ok_next, next_mode, next_reason = validate_target_url(next_url, allowlist_cfg, category=category)
                    if not ok_next:
                        return {"ok": False, "blocked": True, "reason": f"Blocked redirect: {next_reason}", "url": sanitize_url_for_report(current)}
                    current = next_url
                    mode = next_mode
                    continue
                hdrs = {
                    k.lower(): (f"[REDACTED:HEADER:sha256-{sha256_fp(v)}]" if k.lower() in SENSITIVE_HEADER_KEYS else v)
                    for k, v in (err.headers.items() if err.headers else [])
                }
                raw_hdrs = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
                set_cookies = (err.headers.get_all("Set-Cookie") or []) if err.headers else []
                try:
                    err_body = err.read(2048).decode("utf-8", errors="replace")
                except Exception:
                    err_body = ""
                return {
                    "ok": True, "blocked": False, "mode": mode, "url": sanitize_url_for_report(current),
                    "status": err.code, "headers": hdrs, "raw_headers": raw_hdrs,
                    "set_cookies": set_cookies,
                    "body_preview": redact_text(err_body[:512]), "redirects": hops,
                }
            finally:
                err.close()
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            return {"ok": False, "blocked": False, "unreachable": True, "url": sanitize_url_for_report(current), "reason": str(exc)}

    return {"ok": False, "blocked": True, "reason": f"Exceeded {max_redirects} redirects", "url": sanitize_url_for_report(current)}


# ---------------------------------------------------------------------------
# Reconnaissance, Toolchain Detection & Architecture Mapping
# ---------------------------------------------------------------------------

def _probe_bin(cmd: List[str]) -> str:
    exe = shutil.which(cmd[0])
    if not exe:
        return "not-installed"
    try:
        out = subprocess.check_output(cmd, text=True, timeout=4, stderr=subprocess.STDOUT, errors="replace").strip()
        return (out.splitlines()[0] if out else "available")[:80]
    except (subprocess.SubprocessError, OSError):
        return "installed (version probe failed)"


def detect_toolchain() -> Dict[str, str]:
    tools = {
        "python": sys.version.split()[0],
        "git": _probe_bin(["git", "--version"]),
        "node": _probe_bin(["node", "--version"]),
        "docker": _probe_bin(["docker", "--version"]),
        "openssl": _probe_bin(["openssl", "version"]),
        "semgrep": _probe_bin(["semgrep", "--version"]),
        "pip-audit": _probe_bin(["pip-audit", "--version"]),
        "trivy": _probe_bin(["trivy", "--version"]),
        "osv-scanner": _probe_bin(["osv-scanner", "--version"]),
        "govulncheck": _probe_bin(["govulncheck", "-version"]),
        "owasp-zap": _probe_bin(["zap.sh", "-version"]),
    }
    return tools


def inspect_git_state(repo_root: Path) -> Dict[str, Any]:
    if not (repo_root / ".git").exists() or not shutil.which("git"):
        return {"is_git": False, "dirty_count": 0, "branch": None}
    try:
        branch = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"], text=True, timeout=4).strip()
        porcelain = subprocess.check_output(["git", "-C", str(repo_root), "status", "--porcelain"], text=True, timeout=4)
        dirty = len([l for l in porcelain.splitlines() if l.strip()])
        return {"is_git": True, "dirty_count": dirty, "branch": branch}
    except (subprocess.SubprocessError, OSError):
        return {"is_git": True, "dirty_count": -1, "branch": None}


def discover_repo(repo_root: Path, self_script_path: Path) -> Dict[str, Any]:
    files: List[Path] = []
    languages: Dict[str, int] = {}
    manifests: List[Path] = []
    env_files: List[Path] = []
    docker_files: List[Path] = []
    ci_files: List[Path] = []
    iac_files: List[Path] = []
    waf_proxy_files: List[Path] = []
    mobile_files: List[Path] = []
    public_source_maps: List[Path] = []
    existing_scripts: List[Tuple[str, str, str]] = []

    frameworks: Set[str] = set()
    databases: Set[str] = set()
    queues_caches: Set[str] = set()
    identity_providers: Set[str] = set()
    ai_sdks: Set[str] = set()
    pkg_managers: Set[str] = set()

    ext_lang = {
        ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
        ".jsx": "React/JSX", ".ts": "TypeScript", ".tsx": "TypeScript/React",
        ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin",
        ".rb": "Ruby", ".php": "PHP", ".cs": "C#/.NET", ".dart": "Dart/Flutter",
        ".swift": "Swift", ".sql": "SQL", ".tf": "Terraform",
    }

    harness_dir = self_script_path.resolve().parent
    for root, dirs, filenames in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        if repo_root.resolve() != harness_dir and Path(root).resolve() == repo_root.resolve():
            dirs[:] = [d for d in dirs if (Path(root) / d).resolve() != harness_dir]
        for name in sorted(filenames):
            full = Path(root) / name
            if full.is_symlink():
                continue
            rel = full.relative_to(repo_root)
            rel_posix = rel.as_posix()
            if re.match(r"^(?:FINAL_)?REPORT(?:_\d{8}_\d{6})?\.(?:md|html|pdf)$", rel_posix):
                continue
            files.append(rel)

            ext = full.suffix.lower()
            if ext in ext_lang:
                languages[ext_lang[ext]] = languages.get(ext_lang[ext], 0) + 1

            lower = name.lower()
            if lower == ".env" or lower.startswith(".env."):
                env_files.append(rel)
            if lower in {"package.json", "requirements.txt", "pyproject.toml", "pipfile", "go.mod", "cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile", "composer.json", "pubspec.yaml"}:
                manifests.append(rel)
            if lower == "package-lock.json":
                pkg_managers.add("npm")
            elif lower == "pnpm-lock.yaml":
                pkg_managers.add("pnpm")
            elif lower == "yarn.lock":
                pkg_managers.add("yarn")
            elif lower in {"requirements.txt", "pyproject.toml"}:
                pkg_managers.add("pip")
            elif lower == "go.mod":
                pkg_managers.add("go")
            elif lower == "cargo.toml":
                pkg_managers.add("cargo")

            if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile") or re.match(r"docker-compose.*\.ya?ml$", lower):
                docker_files.append(rel)
            if ".github/workflows/" in rel_posix or lower in {".gitlab-ci.yml", "jenkinsfile", "azure-pipelines.yml"}:
                ci_files.append(rel)
            if ext == ".tf" or lower in {"chart.yaml", "vercel.json", "netlify.toml", "fly.toml", "render.yaml"} or re.search(r"(k8s|kubernetes|helm|terraform|pulumi)", rel_posix, re.I):
                iac_files.append(rel)
            if re.search(r"(nginx\.conf|caddyfile|safeline|traefik|haproxy|waf)", rel_posix, re.I):
                waf_proxy_files.append(rel)
            if lower in {"androidmanifest.xml", "info.plist", "pubspec.yaml"} or ext in {".apk", ".ipa"} or rel_posix.startswith(("android/", "ios/")):
                mobile_files.append(rel)
            if ext == ".map" and re.search(r"(public|static|assets)/", rel_posix, re.I):
                public_source_maps.append(rel)

            # Inspect manifests for stack intelligence
            if lower == "package.json":
                try:
                    pkg = json.loads(full.read_text(encoding="utf-8", errors="replace"))
                    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
                    for d in deps:
                        dl = d.lower()
                        if dl in {"next", "react", "vue", "nuxt", "@angular/core", "svelte", "express", "fastify", "@nestjs/core", "hono", "koa"}:
                            frameworks.add(d)
                        if dl in {"mongoose", "mongodb", "pg", "mysql2", "prisma", "@prisma/client", "sequelize", "typeorm", "drizzle-orm", "sqlite3", "better-sqlite3"}:
                            databases.add(d)
                        if dl in {"redis", "ioredis", "bull", "bullmq", "amqplib", "kafkajs"}:
                            queues_caches.add(d)
                        if dl in {"passport", "next-auth", "@auth/core", "@clerk/nextjs", "firebase-admin", "auth0", "express-session", "jsonwebtoken", "jose"}:
                            identity_providers.add(d)
                        if dl in {"openai", "@anthropic-ai/sdk", "@google/genai", "@google/generative-ai", "langchain", "ai", "llamaindex"}:
                            ai_sdks.add(d)
                    for s_name, s_cmd in (pkg.get("scripts") or {}).items():
                        if re.match(r"^(test|lint|typecheck|type-check|check)$", s_name, re.I):
                            existing_scripts.append((rel_posix, s_name, str(s_cmd)))
                except (OSError, json.JSONDecodeError):
                    pass
            elif lower in {"requirements.txt", "pyproject.toml"}:
                try:
                    txt = full.read_text(encoding="utf-8", errors="replace").lower()
                    for fw in ("django", "flask", "fastapi", "starlette", "tornado"):
                        if fw in txt:
                            frameworks.add(fw)
                    for db in ("sqlalchemy", "psycopg", "pymongo", "asyncpg", "motor"):
                        if db in txt:
                            databases.add(db)
                    for qc in ("redis", "celery", "dramatiq", "pika", "kombu"):
                        if qc in txt:
                            queues_caches.add(qc)
                    for idp in ("authlib", "pyjwt", "python-jose", "passlib", "argon2-cffi", "bcrypt"):
                        if idp in txt:
                            identity_providers.add(idp)
                    for ai in ("openai", "anthropic", "langchain", "llama-index", "google-genai"):
                        if ai in txt:
                            ai_sdks.add(ai)
                except OSError:
                    pass

    return {
        "repo_root": repo_root,
        "self_rel": self_script_path.resolve().relative_to(repo_root.resolve()).as_posix()
        if self_script_path.resolve().is_relative_to(repo_root.resolve()) else None,
        "files": files,
        "languages": languages,
        "manifests": manifests,
        "pkg_managers": sorted(pkg_managers),
        "frameworks": sorted(frameworks),
        "databases": sorted(databases),
        "queues_caches": sorted(queues_caches),
        "identity_providers": sorted(identity_providers),
        "ai_sdks": sorted(ai_sdks),
        "env_files": env_files,
        "docker_files": docker_files,
        "ci_files": ci_files,
        "iac_files": iac_files,
        "waf_proxy_files": waf_proxy_files,
        "mobile_files": mobile_files,
        "public_source_maps": public_source_maps,
        "existing_scripts": existing_scripts,
    }


# ---------------------------------------------------------------------------
# Python AST Semantic Security & QA Auditor
# ---------------------------------------------------------------------------

def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _kw_bool(call: ast.Call, key: str) -> Optional[bool]:
    for kw in call.keywords:
        if kw.arg == key and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, bool):
            return kw.value.value
    return None


def _is_dynamic_arg(arg: ast.AST) -> bool:
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        return True
    return False


class PythonAstAuditor(ast.NodeVisitor):
    """Deep semantic Python AST auditor."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.findings: List[Finding] = []
        self._seq = 0
        self._imports: Dict[str, str] = {}
        self._dynamic_vars: Set[str] = set()

    def _add(self, **kwargs: Any) -> None:
        self._seq += 1
        code = kwargs.pop("code")
        self.findings.append(Finding(id=f"PY-{code}-{self._seq}", component=self.rel_path, **kwargs))

    def _is_dynamic_expr(self, expr: ast.AST) -> bool:
        if _is_dynamic_arg(expr):
            return True
        if isinstance(expr, ast.Name) and expr.id in self._dynamic_vars:
            return True
        return False

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            self._imports[bound] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name
            self._imports[bound] = alias.name
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev = self._dynamic_vars
        self._dynamic_vars = set()
        self.generic_visit(node)
        self._dynamic_vars = prev

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        prev = self._dynamic_vars
        self._dynamic_vars = set()
        self.generic_visit(node)
        self._dynamic_vars = prev

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_dynamic_arg(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self._dynamic_vars.add(t.id)
        else:
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in self._dynamic_vars:
                    self._dynamic_vars.discard(t.id)
        self.generic_visit(node)

    def _resolved_name(self, raw_name: str) -> str:
        parts = raw_name.split(".", 1)
        if parts[0] in self._imports:
            mapped = self._imports[parts[0]]
            return f"{mapped}.{parts[1]}" if len(parts) > 1 else mapped
        return raw_name

    def visit_Call(self, node: ast.Call) -> None:
        raw_name = _call_name(node.func)
        name = self._resolved_name(raw_name)
        line = getattr(node, "lineno", 1)
        loc = f"{self.rel_path}:{line}"

        # 1. OS Command Injection
        if name in {"os.system", "os.popen"} or (
            name in {
                "subprocess.run", "subprocess.Popen", "subprocess.call",
                "subprocess.check_output", "subprocess.check_call",
            }
            and _kw_bool(node, "shell") is True
        ):
            self._add(
                code="CMD", title="OS command execution via shell interpreter",
                severity="HIGH", confidence="HIGH", status="CONFIRMED",
                category="C. API & Injection", locks=[5], location=loc,
                preconditions="Attacker-controlled data reaches command arguments.",
                what_is_wrong=f"`{name}` invokes a shell (`shell=True` or `os.system`).",
                why_it_matters="Shell metacharacters allow arbitrary OS command execution.",
                how_to_improve="Use `subprocess.run(['bin', arg], shell=False, check=True)` with validated arguments.",
                evidence=f"AST Call `{name}` at `{loc}`.", cwe="CWE-78", owasp="A03:2021 Injection",
            )

        # 2. Eval / Exec / Pickle / Marshal
        if name in {"eval", "exec", "pickle.loads", "pickle.load", "marshal.loads"}:
            self._add(
                code="EVAL", title=f"Dangerous dynamic evaluation / deserialization (`{name}`)",
                severity="HIGH", confidence="HIGH", status="NEEDS_VALIDATION",
                category="C. API & Injection", locks=[5], location=loc,
                preconditions="Untrusted input or model output reaches sink.",
                what_is_wrong=f"`{name}` executes arbitrary code or deserializes arbitrary Python objects.",
                why_it_matters="Leads to Remote Code Execution if tainted data reaches this call.",
                how_to_improve="Use `ast.literal_eval` or `json.loads` with schema validation instead.",
                evidence=f"AST Call `{name}` at `{loc}`.",
                cwe="CWE-502" if "pickle" in name else "CWE-95", owasp="A08:2021 Integrity Failures",
            )

        # 3. YAML unsafe load
        if name == "yaml.load":
            has_safe_kw = any(kw.arg == "Loader" and "Safe" in self._resolved_name(_call_name(kw.value)) for kw in node.keywords)
            has_safe_pos = len(node.args) >= 2 and "Safe" in self._resolved_name(_call_name(node.args[1]))
            if not (has_safe_kw or has_safe_pos):
                self._add(
                    code="YAML", title="Unsafe `yaml.load()` without SafeLoader",
                    severity="HIGH", confidence="HIGH", status="CONFIRMED",
                    category="C. API & Injection", locks=[5], location=loc,
                    preconditions="Untrusted YAML parsed by application.",
                    what_is_wrong="`yaml.load()` invoked without `Loader=yaml.SafeLoader`.",
                    why_it_matters="Allows arbitrary Python object instantiation / RCE from YAML.",
                    how_to_improve="Replace with `yaml.safe_load(...)`.",
                    evidence=f"AST Call `yaml.load` missing SafeLoader at `{loc}`.",
                    cwe="CWE-502", owasp="A08:2021 Integrity Failures",
                )

        # 4. Server-Side Template Injection (SSTI)
        if name in {"render_template_string", "flask.render_template_string", "jinja2.Template"}:
            tmpl_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "source"), None)
            if tmpl_arg is not None and self._is_dynamic_expr(tmpl_arg):
                self._add(
                    code="SSTI", title="Potential Server-Side Template Injection (dynamic template string)",
                    severity="CRITICAL", confidence="HIGH", status="CONFIRMED",
                    category="C. API & Injection", locks=[5, 7], location=loc,
                    preconditions="User input concatenated into template string.",
                    what_is_wrong=f"`{name}` compiles a dynamically formatted string instead of a static template.",
                    why_it_matters="Attackers can inject `{{...}}` expressions to achieve full RCE.",
                    how_to_improve="Use static template files (`render_template`) and pass user values strictly as context variables.",
                    evidence=f"Dynamic string passed to `{name}` at `{loc}`.",
                    cwe="CWE-1336", owasp="A03:2021 Injection",
                )

        # 5. Archive extraction ZipSlip (tarfile / zipfile extractall)
        if name.endswith(".extractall"):
            has_safe_filter = any(
                kw.arg == "filter" and isinstance(kw.value, ast.Constant) and kw.value.value in ("data", "tar")
                for kw in node.keywords
            )
            if not has_safe_filter:
                self._add(
                    code="ZIPSLIP", title="Archive `extractall()` without path-traversal guard review",
                    severity="MEDIUM", confidence="MEDIUM", status="NEEDS_VALIDATION",
                    category="E. Data & File Handling", locks=[15], location=loc,
                    preconditions="User-uploaded tar/zip archive extracted.",
                    what_is_wrong=f"`{name}` extracts archive entries without guaranteed `../` path validation.",
                    why_it_matters="Crafted archives (ZipSlip) can overwrite files outside the destination directory.",
                    how_to_improve="Validate each member's resolved path starts with destination root (or use `filter='data'` on Python 3.12+).",
                    evidence=f"AST Call `{name}` at `{loc}`.",
                    cwe="CWE-22", owasp="A01:2021 Broken Access Control",
                )

        # 6. Dynamic SQL
        if name.endswith((".execute", ".executemany", ".raw")) and node.args and self._is_dynamic_expr(node.args[0]):
            self._add(
                code="SQLI", title="Dynamic string formatting inside SQL execution call",
                severity="HIGH", confidence="HIGH", status="CONFIRMED",
                category="C. API & Injection", locks=[5], location=loc,
                preconditions="User-controlled variable interpolated in query.",
                what_is_wrong=f"`{name}()` builds SQL via f-string, `%`, `.format()`, or `+`.",
                why_it_matters="Enables SQL injection to bypass auth or dump/modify database tables.",
                how_to_improve="Use parameterized placeholders (`%s`, `?`) with bound parameter tuples.",
                evidence=f"Dynamic SQL argument passed to `{name}` at `{loc}`.",
                cwe="CWE-89", owasp="A03:2021 Injection",
            )

        # 7. TLS verify=False
        http_client_match = (
            name.startswith(("requests.", "httpx."))
            or name.endswith((".get", ".post", ".put", ".patch", ".delete", ".head", ".request"))
        )
        if _kw_bool(node, "verify") is False and http_client_match:
            self._add(
                code="TLS", title="TLS certificate verification disabled (`verify=False`)",
                severity="HIGH", confidence="HIGH", status="CONFIRMED",
                category="I. Headers & TLS", locks=[11], location=loc,
                preconditions="Outbound HTTPS call executed.",
                what_is_wrong=f"`{name}` explicitly disables TLS peer verification.",
                why_it_matters="Exposes outbound traffic and credentials to MITM interception.",
                how_to_improve="Remove `verify=False` and trust the proper CA bundle.",
                evidence=f"Keyword `verify=False` on `{name}` at `{loc}`.",
                cwe="CWE-295", owasp="A02:2021 Cryptographic Failures",
            )

        # 8. Debug mode
        if name.endswith(".run") and _kw_bool(node, "debug") is True:
            self._add(
                code="DEBUG", title="Web server launched with `debug=True`",
                severity="MEDIUM", confidence="HIGH", status="CONFIRMED",
                category="C. Production Debug Exposure", locks=[12], location=loc,
                preconditions="Server run in reachable environment.",
                what_is_wrong=f"`{name}(..., debug=True)` enables interactive debugger/stack traces.",
                why_it_matters="Leaks internals and (in Flask/Werkzeug) exposes a code-execution console.",
                how_to_improve="Gate debug behind an explicit default-false env var and use gunicorn/uvicorn in production.",
                evidence=f"`debug=True` on `{name}` at `{loc}`.",
                cwe="CWE-489", owasp="A05:2021 Security Misconfiguration",
            )

        # 9. Weak password hash
        if name in {"hashlib.md5", "hashlib.sha1", "hashlib.sha256"}:
            src_seg = ast.unparse(node) if hasattr(ast, "unparse") else name
            if re.search(r"pass|pwd|secret", src_seg, re.I):
                self._add(
                    code="HASH", title=f"Fast hash `{name}` used in password context",
                    severity="HIGH", confidence="MEDIUM", status="NEEDS_VALIDATION",
                    category="A. Identity & Auth", locks=[6], location=loc,
                    preconditions="Used for storing user passwords.",
                    what_is_wrong=f"`{name}` is not a slow salted password KDF.",
                    why_it_matters="Fast hashes are trivially brute-forced via GPUs if leaked.",
                    how_to_improve="Use `argon2-cffi` (Argon2id) or `bcrypt` with per-user salts.",
                    evidence=f"AST Call `{src_seg}` at `{loc}`.",
                    cwe="CWE-328", owasp="A02:2021 Cryptographic Failures",
                )

        # 10. JWT verify_signature=False or algorithms=['none']
        if name == "jwt.decode":
            for kw in node.keywords:
                if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                    for k_node, v_node in zip(kw.value.keys, kw.value.values):
                        if (
                            isinstance(k_node, ast.Constant)
                            and k_node.value == "verify_signature"
                            and isinstance(v_node, ast.Constant)
                            and v_node.value is False
                        ):
                            self._add(
                                code="JWT", title="JWT signature verification disabled",
                                severity="CRITICAL", confidence="HIGH", status="CONFIRMED",
                                category="A. Identity & Auth", locks=[9], location=loc,
                                preconditions="JWT accepted from client request.",
                                what_is_wrong="`jwt.decode(..., options={'verify_signature': False})` skips signature checks.",
                                why_it_matters="Any caller can forge `admin`/user claims without signing keys.",
                                how_to_improve="Require signature verification with an explicit algorithm allowlist, issuer, and audience.",
                                evidence=f"AST verified `verify_signature: False` at `{loc}`.",
                                cwe="CWE-347", owasp="A07:2021 Auth Failures",
                            )
                if kw.arg == "algorithms" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                    for elt in kw.value.elts:
                        if isinstance(elt, ast.Constant) and str(elt.value).lower() == "none":
                            self._add(
                                code="JWT-ALG", title="JWT `none` algorithm permitted in `jwt.decode()`",
                                severity="CRITICAL", confidence="HIGH", status="CONFIRMED",
                                category="A. Identity & Auth", locks=[9], location=loc,
                                preconditions="JWT accepted from client request.",
                                what_is_wrong="`jwt.decode(..., algorithms=[..., 'none'])` accepts unsigned tokens.",
                                why_it_matters="Attackers can forge unsigned tokens with arbitrary claims.",
                                how_to_improve="Allowlist only strong signing algorithms (e.g. `['HS256']` or `['RS256']`).",
                                evidence=f"AST verified `'none'` in `algorithms` at `{loc}`.",
                                cwe="CWE-347", owasp="A07:2021 Auth Failures",
                            )

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            loc = f"{self.rel_path}:{node.lineno}"
            self._add(
                code="BARE-EXCEPT", title="Silent bare `except: pass` swallows failures",
                severity="LOW", confidence="HIGH", status="CONFIRMED",
                category="QA & Error Handling", locks=[12], location=loc,
                preconditions="Exception raised inside try block.",
                what_is_wrong="Bare `except: pass` silently hides all runtime/security errors.",
                why_it_matters="Masks broken authorization checks, DB failures, and bugs.",
                how_to_improve="Catch specific exceptions and log or handle them explicitly.",
                evidence=f"Bare `except: pass` at `{loc}`.",
                cwe="CWE-390", owasp="A09:2021 Logging Failures",
            )
        self.generic_visit(node)


# ---------------------------------------------------------------------------
# Multi-Language Pattern Rules (JS/TS/Go/PHP/Java/Ruby/Frontend/API/Auth)
# ---------------------------------------------------------------------------

MULTI_LANG_RULES: List[Dict[str, Any]] = [
    {
        "id": "FE-XSS-SINK", "exts": {".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".html"},
        "regex": re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|v-html\s*=|\[innerHTML\]|bypassSecurityTrustHtml|document\.write\s*\()"),
        "title": "Unsafe HTML/DOM injection sink (potential XSS)", "severity": "HIGH", "locks": [7], "cwe": "CWE-79", "owasp": "A03:2021 Injection",
        "what": "Direct raw HTML insertion bypasses framework auto-escaping.",
        "why": "Untrusted data reaching DOM sinks allows Cross-Site Scripting (XSS).",
        "fix": "Use safe framework text binding or sanitize strictly with DOMPurify.",
    },
    {
        "id": "FE-POSTMESSAGE-WILDCARD", "exts": {".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte"},
        "regex": re.compile(r"\.postMessage\s*\([^,]+,\s*['\"]\*['\"]\s*\)"),
        "title": "Unrestricted `postMessage` targetOrigin (`*`)", "severity": "MEDIUM", "locks": [7], "cwe": "CWE-345", "owasp": "A01:2021 Broken Access Control",
        "what": "`postMessage` broadcasts to any window origin (`*`).",
        "why": "Malicious framed/opened pages can intercept sensitive cross-window messages.",
        "fix": "Specify exact trusted target origin and check `event.origin` in listeners.",
    },
    {
        "id": "FE-CLIENT-ENV-SECRET", "exts": {".js", ".jsx", ".ts", ".tsx", ".vue", ".env", ".local"},
        "regex": re.compile(r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|API_KEY)"),
        "title": "Sensitive key exposed via client-bundled env prefix", "severity": "HIGH", "locks": [1, 7], "cwe": "CWE-200", "owasp": "A01:2021 Broken Access Control",
        "what": "Public client bundle prefix (`NEXT_PUBLIC_` / `VITE_` / `REACT_APP_`) used on secret-named variable.",
        "why": "Bundlers inline these values into browser JavaScript readable by every visitor.",
        "fix": "Move sensitive secrets to server-only env vars without public prefixes.",
    },
    {
        "id": "API-CORS-WILDCARD", "exts": {".js", ".mjs", ".ts", ".py", ".go", ".rb", ".php", ".java"},
        "regex": re.compile(r"(?:origin\s*:\s*(?:true|['\"]\*['\"])|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\])"),
        "title": "Overly permissive CORS origin policy (`*` or reflected `origin: true`)", "severity": "HIGH", "locks": [10], "cwe": "CWE-942", "owasp": "A05:2021 Security Misconfiguration",
        "what": "CORS permits wildcard `*` or arbitrary reflected origins.",
        "why": "Paired with credentials, untrusted sites can read authenticated API responses.",
        "fix": "Restrict CORS `origin` to an explicit trusted-origin allowlist.",
    },
    {
        "id": "API-SSRF-FETCH", "exts": {".js", ".mjs", ".ts", ".py", ".go"},
        "regex": re.compile(r"(?:fetch|axios\.(?:get|post|request)|requests\.(?:get|post))\s*\([^)]*(?:req\.(?:body|query|params)|request\.(?:args|form|json))"),
        "title": "Potential SSRF: outbound request using user-supplied URL", "severity": "HIGH", "locks": [5, 9], "cwe": "CWE-918", "owasp": "A10:2021 SSRF",
        "what": "Request input is passed directly to an outbound HTTP client.",
        "why": "Allows probing internal services or cloud metadata endpoints (`169.254.169.254`).",
        "fix": "Allowlist hostnames/schemes and block private/link-local IPs post-DNS lookup.",
    },
    {
        "id": "API-OPEN-REDIRECT", "exts": {".js", ".mjs", ".ts", ".py"},
        "regex": re.compile(r"(?:res\.redirect|redirect)\s*\([^)]*(?:req\.(?:query|body|params)|request\.args)"),
        "title": "Potential Open Redirect from request parameter", "severity": "MEDIUM", "locks": [5], "cwe": "CWE-601", "owasp": "A01:2021 Broken Access Control",
        "what": "Redirect destination comes directly from client input.",
        "why": "Attackers craft trusted-domain links that bounce users to phishing sites.",
        "fix": "Allow only relative paths starting with `/` (and not `//`) or allowlisted hosts.",
    },
    {
        "id": "API-MASS-ASSIGN-TENANT", "exts": {".js", ".mjs", ".ts", ".py"},
        "regex": re.compile(r"(?:req\.body\.(?:role|isAdmin|tenantId|orgId)|create\s*\(\s*req\.body\s*\)|update\s*\([^,]+,\s*req\.body\s*\))"),
        "title": "Potential Mass Assignment or client-trusted role/tenant field", "severity": "HIGH", "locks": [4, 9], "cwe": "CWE-915", "owasp": "A01:2021 Broken Access Control",
        "what": "Raw `req.body` passed to ORM create/update, or `role`/`tenantId` read directly from client body.",
        "why": "Users can escalate privileges (`role: 'admin'`) or pivot into another tenant.",
        "fix": "Explicitly pick allowlisted fields and derive `userId`/`tenantId` from verified session/JWT context.",
    },
    {
        "id": "API-IDOR-UNSCOPED", "exts": {".js", ".mjs", ".ts"},
        "regex": re.compile(r"(?:findById|findByPk|findByIdAndUpdate|findByIdAndDelete)\s*\(\s*req\.params\."),
        "title": "Potential IDOR: primary-key lookup by `req.params` without visible owner/tenant filter", "severity": "MEDIUM", "locks": [4, 9], "cwe": "CWE-639", "owasp": "A01:2021 Broken Access Control",
        "what": "Record fetched/modified directly by URL ID without `userId`/`tenantId` in the query predicate.",
        "why": "Authenticated users may read or modify other users' records by changing the ID.",
        "fix": "Scope query by `{ _id: req.params.id, ownerId: req.user.id }` (or verify ownership before returning/mutating).",
    },
    {
        "id": "AUTH-COOKIE-WEAK", "exts": {".js", ".mjs", ".ts", ".py"},
        "regex": re.compile(r"(?:httpOnly\s*[:=]\s*(?:false|False)|sameSite\s*[:=]\s*['\"]none['\"]|SESSION_COOKIE_HTTPONLY\s*=\s*False)"),
        "title": "Weak session cookie flags (`httpOnly: false` or `sameSite: none`)", "severity": "MEDIUM", "locks": [6, 9], "cwe": "CWE-1004", "owasp": "A07:2021 Auth Failures",
        "what": "Cookie weakens HttpOnly or SameSite protections.",
        "why": "Increases session theft via XSS and cross-site request forgery exposure.",
        "fix": "Set `httpOnly: true`, `secure: true` (HTTPS), and `sameSite: 'lax'` or `'strict'`.",
    },
    {
        "id": "AUTH-JWT-UNVERIFIED-JS", "exts": {".js", ".mjs", ".ts"},
        "regex": re.compile(r"(?:jwt\.decode\s*\(|algorithms\s*:\s*\[[^\]]*['\"]none['\"])"),
        "title": "JWT decoded without signature verification or `none` algorithm allowed", "severity": "HIGH", "locks": [9], "cwe": "CWE-347", "owasp": "A07:2021 Auth Failures",
        "what": "`jwt.decode()` or `algorithms: ['none']` skips cryptographic signature checks.",
        "why": "Allows trivial token forgery.",
        "fix": "Use `jwt.verify()` with explicit non-`none` algorithms, `issuer`, and `audience`.",
    },
    {
        "id": "JS-CMD-EXEC", "exts": {".js", ".mjs", ".cjs", ".ts"},
        "regex": re.compile(r"\b(?:child_process\.exec|execSync|eval\s*\(|new\s+Function\s*\()"),
        "title": "Dynamic code or shell command execution sink", "severity": "HIGH", "locks": [5], "cwe": "CWE-78", "owasp": "A03:2021 Injection",
        "what": "Shell-invoking or dynamic JS evaluation API used.",
        "why": "Tainted arguments enable OS command injection or RCE.",
        "fix": "Use `execFile`/`spawn` with `shell: false` and avoid `eval`/`new Function`.",
    },
    {
        "id": "JS-SQL-NOSQL", "exts": {".js", ".mjs", ".ts", ".php", ".go", ".rb"},
        "regex": re.compile(r"(?:\b(?:query|execute|raw)\s*\(\s*`[^`]*\$\{|\$where\s*:)"),
        "title": "Potential SQL template interpolation or NoSQL `$where` injection", "severity": "HIGH", "locks": [5, 16], "cwe": "CWE-89", "owasp": "A03:2021 Injection",
        "what": "Dynamic SQL string interpolation or Mongo `$where` operator detected.",
        "why": "Allows query logic manipulation or JS evaluation in DB.",
        "fix": "Use parameterized queries and standard indexed operators.",
    },
    {
        "id": "JS-TLS-BYPASS", "exts": {".js", ".mjs", ".ts", ".go"},
        "regex": re.compile(r"(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)"),
        "title": "TLS certificate verification disabled", "severity": "HIGH", "locks": [11], "cwe": "CWE-295", "owasp": "A02:2021 Cryptographic Failures",
        "what": "Peer certificate validation disabled on TLS client.",
        "why": "Exposes connections to MITM tampering.",
        "fix": "Remove bypass and configure trusted CAs.",
    },
    {
        "id": "API-DEBUG-STACK", "exts": {".js", ".mjs", ".ts", ".py"},
        "regex": re.compile(r"(?:res\.(?:status\([^)]*\)\.)?json\([^)]*err\.stack|stack\s*:\s*err\.stack|traceback\.format_exc\s*\(\))"),
        "title": "Potential stack trace leakage in API response", "severity": "MEDIUM", "locks": [12], "cwe": "CWE-209", "owasp": "A05:2021 Security Misconfiguration",
        "what": "Error stack/traceback referenced near response serialization.",
        "why": "Exposes internal file paths, framework versions, and query details.",
        "fix": "Log detailed traces server-side only; return generic correlation IDs to clients.",
    },
    {
        "id": "API-UPLOAD-TRAVERSAL", "exts": {".js", ".mjs", ".ts", ".py"},
        "regex": re.compile(r"(?:path\.(?:join|resolve)|os\.path\.join)\([^)]*(?:originalname|filename|file\.name)"),
        "title": "Potential path traversal using client upload filename", "severity": "HIGH", "locks": [15], "cwe": "CWE-22", "owasp": "A01:2021 Broken Access Control",
        "what": "Client-supplied filename joined directly into filesystem path.",
        "why": "`../../` filenames can overwrite arbitrary server files.",
        "fix": "Generate UUID filenames, enforce extension/MIME/size allowlists, and verify resolved directory containment.",
    },
]


# ---------------------------------------------------------------------------
# Specialized Auditors (Secrets, Dependencies, IaC, AI/LLM, Mobile, Runtime)
# ---------------------------------------------------------------------------

def _is_harness_internal(repo_root: Path, rel_posix: str) -> bool:
    return (repo_root / "security_audit.py").exists() and not (repo_root / "src").exists() and rel_posix.startswith(("tests/", "checks/", "scripts/"))


def audit_secrets_and_env(repo_root: Path, discovery: Dict[str, Any]) -> Tuple[List[Finding], List[CheckStatus]]:
    findings: List[Finding] = []
    checks: List[CheckStatus] = []
    scanned = 0

    for rel in discovery["files"]:
        rel_posix = rel.as_posix()
        if rel_posix == discovery.get("self_rel") or _is_harness_internal(repo_root, rel_posix):
            continue
        if rel_posix.endswith(".json") and "redaction" in rel_posix:
            continue
        if rel.suffix.lower() in BINARY_EXTS:
            continue

        full = repo_root / rel
        try:
            if full.stat().st_size > 1024 * 1024:
                continue
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        scanned += 1
        for idx, line in enumerate(lines, start=1):
            if len(line) > 4000:
                continue
            for rule_id, rule_name, sev, pat in SECRET_RULES:
                m = pat.search(line)
                if not m:
                    continue
                val = m.group(0)
                if rule_id == "SEC-GENERIC-SECRET" and PLACEHOLDER_RE.search(val):
                    continue
                is_fixture = bool(re.search(r"(?:^|[/_.-])(examples?|samples?|fixtures?|tests?|mocks?|__tests__|__mocks__|spec)(?:[/_.-]|$)", rel_posix, re.I))
                findings.append(Finding(
                    id=f"{rule_id}-{len(findings)+1}",
                    title=f"Potential {rule_name} exposed in source",
                    severity=sev, confidence="LOW" if is_fixture else "HIGH",
                    status="NEEDS_VALIDATION" if is_fixture else "CONFIRMED",
                    category="F. Secrets & Source Control", locks=[1], component=rel_posix,
                    location=f"{rel_posix}:{idx}",
                    preconditions="Read access to repository source.",
                    what_is_wrong=f"Line {idx} matched `{rule_id}` ({rule_name}). Redacted fingerprint: `sha256-{sha256_fp(val)}`.",
                    why_it_matters="Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.",
                    how_to_improve="Move secret to server-side environment/secret management and rotate/revoke the credential.",
                    evidence=f"Pattern `{rule_id}` matched at `{rel_posix}:{idx}` (`sha256-{sha256_fp(val)}`).",
                    cwe="CWE-798", owasp="A07:2021 Auth Failures",
                    retest=f"Remove secret from `{rel_posix}:{idx}` and re-run.",
                ))

    checks.append(CheckStatus(
        check_id="secrets.static", applicability="APPLICABLE",
        status="FAIL" if any(f.status == "CONFIRMED" for f in findings) else ("NEEDS_VALIDATION" if findings else "PASS"),
        locks=[1], summary=f"Scanned {scanned} text file(s); {len(findings)} secret candidate(s).",
    ))

    gitignore = repo_root / ".gitignore"
    env_issues = 0
    if discovery["files"]:
        gi_text = gitignore.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n") if gitignore.exists() else ""
        if not gitignore.exists() or not re.search(r"(^|\n)\s*(?:\*\*/)?\.env(\b|\.|\/|\*)", gi_text):
            env_issues += 1
            findings.append(Finding(
                id="ENV-GITIGNORE-1", title="Missing explicit `.env` exclusion in `.gitignore`",
                severity="MEDIUM", confidence="HIGH", status="CONFIRMED",
                category="F. Secrets & Source Control", locks=[2], component="Repository Config",
                location=".gitignore" if gitignore.exists() else "(missing .gitignore)",
                preconditions="Developer creates local `.env` and runs `git add`.",
                what_is_wrong="`.gitignore` lacks an explicit `.env` ignore rule.",
                why_it_matters="Local secrets may be accidentally committed into Git.",
                how_to_improve="Add `.env`, `.env.*`, and `!.env.example` to `.gitignore`.",
                evidence="No `.env` ignore pattern found in `.gitignore`.", cwe="CWE-200", owasp="A05:2021 Security Misconfiguration",
            ))

    if (repo_root / ".git").exists() and shutil.which("git"):
        try:
            out = subprocess.check_output(["git", "-C", str(repo_root), "ls-files", "--", ".env", ".env.*", "*.env"], text=True, timeout=5, stderr=subprocess.DEVNULL)
            for tracked in [l.strip() for l in out.splitlines() if l.strip() and not re.search(r"(example|sample|template)$", l, re.I)]:
                env_issues += 1
                findings.append(Finding(
                    id=f"ENV-TRACKED-{env_issues}", title=f"Tracked environment file `{tracked}` in Git",
                    severity="HIGH", confidence="HIGH", status="CONFIRMED",
                    category="F. Secrets & Source Control", locks=[2], component="Git Index", location=tracked,
                    preconditions="Repository clone access.",
                    what_is_wrong=f"`{tracked}` is tracked in Git.",
                    why_it_matters="Anyone with repo access obtains runtime credentials inside the file.",
                    how_to_improve=f"Run `git rm --cached {tracked}`, ignore `.env`, and rotate every credential inside.",
                    evidence=f"`git ls-files` confirmed `{tracked}` is tracked.", cwe="CWE-538",
                ))
        except (subprocess.SubprocessError, OSError):
            pass

    checks.append(CheckStatus(
        check_id="secrets.env", applicability="APPLICABLE",
        status="FAIL" if env_issues else "PASS",
        locks=[2], summary=f"Checked `.gitignore` and {len(discovery['env_files'])} `.env` file(s); {env_issues} issue(s).",
    ))
    return findings, checks


def _iter_uncommented_lines(lines: Sequence[str], ext: str) -> List[Tuple[int, str]]:
    """Yield (1-based line_no, text) skipping single-line and C-style /* ... */ block comments."""
    out: List[Tuple[int, str]] = []
    in_block = False
    is_c_style = ext in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".php", ".cs", ".rs", ".kt", ".swift"}
    for idx, raw in enumerate(lines, start=1):
        s = raw.strip()
        if is_c_style:
            if in_block:
                end_pos = raw.find("*/")
                if end_pos == -1:
                    continue
                in_block = False
                raw = raw[end_pos + 2:]
                s = raw.strip()
            if s.startswith("/*"):
                end_pos = s.find("*/", 2)
                if end_pos == -1:
                    in_block = True
                    continue
                s = s[end_pos + 2:].strip()
                raw = s
            if not s or s.startswith(("//", "*")):
                continue
            # Strip trailing // comments not preceded by ':' (preserve http://, https://)
            raw = re.sub(r"(?<!:)\s+//.*$", "", raw)
        else:
            if not s or s.startswith("#"):
                continue
        if raw.strip():
            out.append((idx, raw))
    return out


def audit_code_ai_mobile(repo_root: Path, discovery: Dict[str, Any]) -> Tuple[List[Finding], List[CheckStatus]]:
    findings: List[Finding] = []
    checks: List[CheckStatus] = []
    py_count = 0
    other_count = 0

    for rel in discovery["files"]:
        rel_posix = rel.as_posix()
        if rel_posix == discovery.get("self_rel") or _is_harness_internal(repo_root, rel_posix):
            continue
        ext = rel.suffix.lower()
        name_lower = rel.name.lower()
        is_env_file = name_lower == ".env" or name_lower.startswith(".env.")
        full = repo_root / rel

        if ext == ".py":
            py_count += 1
            try:
                src = full.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(src, filename=rel_posix)
                auditor = PythonAstAuditor(rel_posix)
                auditor.visit(tree)
                findings.extend(auditor.findings)
            except SyntaxError as exc:
                findings.append(Finding(
                    id=f"PY-SYNTAX-{len(findings)+1}", title=f"Python syntax error in `{rel_posix}`",
                    severity="MEDIUM", confidence="HIGH", status="CONFIRMED",
                    category="QA & Reliability", locks=[12], component=rel_posix, location=f"{rel_posix}:{exc.lineno or 1}",
                    preconditions="Module imported or executed.",
                    what_is_wrong=f"SyntaxError: {exc.msg}", why_it_matters="Module fails to load or execute.",
                    how_to_improve="Fix the syntax error and verify with `python -m py_compile`.",
                    evidence=f"ast.parse failed at line {exc.lineno}: {exc.msg}",
                ))
            except OSError:
                pass

        rules = [
            r for r in MULTI_LANG_RULES
            if (ext in r["exts"] or (is_env_file and ".env" in r["exts"]))
        ]
        if rules:
            if ext != ".py":
                other_count += 1
            try:
                lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for idx, line in _iter_uncommented_lines(lines, ext):
                for rule in rules:
                    if rule["regex"].search(line):
                        findings.append(Finding(
                            id=f"{rule['id']}-{len(findings)+1}", title=rule["title"],
                            severity=rule["severity"], confidence="MEDIUM", status="NEEDS_VALIDATION",
                            category="C/D/B. Application Security", locks=rule["locks"],
                            component=rel_posix, location=f"{rel_posix}:{idx}",
                            preconditions="Endpoint/component reachable with attacker input.",
                            what_is_wrong=rule["what"], why_it_matters=rule["why"], how_to_improve=rule["fix"],
                            evidence=f"Pattern `{rule['id']}` matched at `{rel_posix}:{idx}`.",
                            cwe=rule["cwe"], owasp=rule["owasp"],
                        ))

    # Source maps in public assets
    for sm in discovery["public_source_maps"]:
        findings.append(Finding(
            id=f"FE-SOURCEMAP-{len(findings)+1}", title=f"Public source map exposed: `{sm.as_posix()}`",
            severity="LOW", confidence="HIGH", status="CONFIRMED",
            category="D. Browser & Frontend", locks=[12], component=sm.as_posix(), location=sm.as_posix(),
            preconditions="Static asset served publicly.",
            what_is_wrong="Production/public asset directory includes `.map` source map.",
            why_it_matters="Reveals original unminified frontend source code and internal route names.",
            how_to_improve="Disable public `.map` files in production builds or restrict access to internal error-tracking uploads.",
            evidence=f"Found `{sm.as_posix()}` in public/static directory.", cwe="CWE-540",
        ))

    checks.append(CheckStatus(
        check_id="code.ast_and_static",
        applicability="APPLICABLE" if (py_count + other_count) > 0 else "NOT_APPLICABLE",
        status="FAIL" if any(f.status == "CONFIRMED" for f in findings) else ("NEEDS_VALIDATION" if findings else ("PASS" if py_count + other_count > 0 else "NOT_APPLICABLE")),
        locks=[3, 4, 5, 6, 7, 9, 10, 11, 12, 14, 15],
        summary=f"Audited {py_count} Python AST file(s) and {other_count} other source file(s).",
    ))

    # K. AI/LLM Security (only if AI SDKs detected)
    if discovery["ai_sdks"]:
        checks.append(CheckStatus(
            check_id="ai.llm", applicability="APPLICABLE", status="NEEDS_VALIDATION", locks=[5, 9],
            summary=f"AI/LLM SDKs detected ({', '.join(discovery['ai_sdks'])}). Validate indirect prompt injection, tool allowlists, and RAG tenant isolation using synthetic docs.",
        ))
    else:
        checks.append(CheckStatus("ai.llm", "NOT_APPLICABLE", "NOT_APPLICABLE", [], "No AI/LLM SDKs detected."))

    # L. Mobile/Native (only if mobile artifacts detected)
    if discovery["mobile_files"]:
        mob_findings = 0
        for mf in discovery["mobile_files"]:
            if mf.name == "AndroidManifest.xml":
                try:
                    xml = (repo_root / mf).read_text(encoding="utf-8", errors="replace")
                    if re.search(r'android:debuggable\s*=\s*["\']true["\']', xml, re.I):
                        mob_findings += 1
                        findings.append(Finding(
                            id=f"MOB-DEBUG-{mob_findings}", title="AndroidManifest enables `android:debuggable=\"true\"`",
                            severity="HIGH", confidence="HIGH", status="CONFIRMED", category="L. Mobile/Native",
                            locks=[12], component=mf.as_posix(), location=mf.as_posix(), preconditions="APK built with this manifest.",
                            what_is_wrong="`android:debuggable=\"true\"` set in AndroidManifest.xml.",
                            why_it_matters="Allows runtime debugger attachment and app data extraction.",
                            how_to_improve="Remove `android:debuggable=\"true\"` from release manifests.",
                            evidence=f"Found `android:debuggable=\"true\"` in `{mf.as_posix()}`.", cwe="CWE-489",
                        ))
                    if re.search(r'android:usesCleartextTraffic\s*=\s*["\']true["\']', xml, re.I):
                        mob_findings += 1
                        findings.append(Finding(
                            id=f"MOB-CLEARTEXT-{mob_findings}", title="AndroidManifest allows cleartext HTTP traffic",
                            severity="MEDIUM", confidence="HIGH", status="CONFIRMED", category="L. Mobile/Native",
                            locks=[11], component=mf.as_posix(), location=mf.as_posix(), preconditions="App makes HTTP calls.",
                            what_is_wrong="`android:usesCleartextTraffic=\"true\"` enabled.",
                            why_it_matters="Permits unencrypted HTTP traffic vulnerable to network sniffing.",
                            how_to_improve="Set `usesCleartextTraffic=\"false\"` and enforce HTTPS via Network Security Config.",
                            evidence=f"Found `usesCleartextTraffic=\"true\"` in `{mf.as_posix()}`.", cwe="CWE-319",
                        ))
                except OSError:
                    pass
        checks.append(CheckStatus(
            check_id="mobile.native", applicability="APPLICABLE",
            status="FAIL" if mob_findings else "NEEDS_VALIDATION", locks=[11, 12],
            summary=f"Found {len(discovery['mobile_files'])} mobile artifact(s); {mob_findings} manifest issue(s). Local MobSF recommended if binary analysis required.",
        ))
    else:
        checks.append(CheckStatus("mobile.native", "NOT_APPLICABLE", "NOT_APPLICABLE", [], "No Android/iOS artifacts detected; MobSF is NOT_APPLICABLE."))

    return findings, checks


def audit_deps_iac_waf(repo_root: Path, discovery: Dict[str, Any], profile: str, run_existing_tests: bool) -> Tuple[List[Finding], List[CheckStatus]]:
    findings: List[Finding] = []
    checks: List[CheckStatus] = []

    # Dependencies & Lockfiles
    dep_issues = 0
    for m_rel in discovery["manifests"]:
        if m_rel.name == "package.json":
            try:
                pkg = json.loads((repo_root / m_rel).read_text(encoding="utf-8"))
                deps = len(pkg.get("dependencies") or {}) + len(pkg.get("devDependencies") or {})
                parent = (repo_root / m_rel).parent
                has_lock = any((parent / lf).exists() for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb"))
                if deps > 0 and not has_lock:
                    dep_issues += 1
                    findings.append(Finding(
                        id=f"DEP-LOCK-{dep_issues}", title=f"Missing lockfile for `{m_rel.as_posix()}`",
                        severity="LOW", confidence="HIGH", status="CONFIRMED", category="G. Supply Chain",
                        locks=[13], component=m_rel.as_posix(), location=m_rel.as_posix(), preconditions="Package install.",
                        what_is_wrong="`package.json` declares dependencies without a lockfile.",
                        why_it_matters="Allows non-deterministic builds and transitive version drift.",
                        how_to_improve="Commit `package-lock.json`/`pnpm-lock.yaml` and use frozen installs in CI.",
                        evidence=f"{deps} dependencies declared without lockfile.", cwe="CWE-829",
                    ))
            except (OSError, json.JSONDecodeError):
                pass
        elif m_rel.name.lower() == "requirements.txt":
            try:
                req_lines = (repo_root / m_rel).read_text(encoding="utf-8", errors="replace").splitlines()
                unpinned = []
                for rl in req_lines:
                    cleaned = rl.split("#", 1)[0].strip()
                    if not cleaned or cleaned.startswith(("-", "--")):
                        continue
                    if not any(op in cleaned for op in ("==", "===", "@", "git+", "http://", "https://")):
                        unpinned.append(cleaned.split("[", 1)[0].strip())
                if unpinned:
                    dep_issues += 1
                    findings.append(Finding(
                        id=f"DEP-PIN-{dep_issues}", title=f"Unpinned Python dependencies in `{m_rel.as_posix()}`",
                        severity="LOW", confidence="HIGH", status="CONFIRMED", category="G. Supply Chain",
                        locks=[13], component=m_rel.as_posix(), location=m_rel.as_posix(), preconditions="Package install via pip.",
                        what_is_wrong=f"`{m_rel.as_posix()}` contains unpinned requirement(s): {', '.join(unpinned[:5])}.",
                        why_it_matters="Unpinned dependencies allow non-deterministic builds and unexpected supply-chain upgrades.",
                        how_to_improve="Pin exact versions (`pkg==x.y.z`) or generate a hashed lockfile (`pip-compile --generate-hashes` / `uv.lock`).",
                        evidence=f"{len(unpinned)} unpinned package spec(s) in `{m_rel.as_posix()}`.", cwe="CWE-829",
                    ))
            except OSError:
                pass
    checks.append(CheckStatus(
        check_id="dependencies.audit",
        applicability="APPLICABLE" if discovery["manifests"] else "NOT_APPLICABLE",
        status="FAIL" if dep_issues else ("PASS" if discovery["manifests"] else "NOT_APPLICABLE"),
        locks=[13],
        summary=f"Checked {len(discovery['manifests'])} manifest(s); {dep_issues} lockfile/pinning issue(s).",
    ))

    # Containers, CI/CD, IaC
    iac_targets = discovery["docker_files"] + discovery["ci_files"] + discovery["iac_files"]
    iac_issues = 0
    for rel in iac_targets:
        rel_posix = rel.as_posix()
        try:
            txt = (repo_root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if rel.name.lower().startswith("dockerfile") or rel.name.lower().endswith(".dockerfile"):
            if not re.search(r"^\s*USER\s+(?!root\b)\S+", txt, re.M):
                iac_issues += 1
                findings.append(Finding(
                    id=f"IAC-ROOT-{iac_issues}", title=f"Container `{rel_posix}` runs as root",
                    severity="MEDIUM", confidence="HIGH", status="CONFIRMED", category="H. Containers & IaC",
                    locks=[16], component=rel_posix, location=rel_posix, preconditions="Container executed without user override.",
                    what_is_wrong="Dockerfile missing non-root `USER` instruction.",
                    why_it_matters="Container compromise runs as UID 0 inside container.",
                    how_to_improve="Create and switch to a dedicated non-root `USER` before `CMD`.",
                    evidence=f"No non-root `USER` in `{rel_posix}`.", cwe="CWE-250",
                ))
            if re.search(r"^\s*FROM\s+\S+:latest\b", txt, re.M):
                iac_issues += 1
                findings.append(Finding(
                    id=f"IAC-LATEST-{iac_issues}", title=f"Dockerfile `{rel_posix}` uses unpinned `:latest` tag",
                    severity="LOW", confidence="HIGH", status="CONFIRMED", category="H. Containers & IaC",
                    locks=[13], component=rel_posix, location=rel_posix, preconditions="Image build.",
                    what_is_wrong="Floating `:latest` base image tag used.",
                    why_it_matters="Breaks build reproducibility and can pull breaking/compromised layers.",
                    how_to_improve="Pin base image to an explicit version tag and SHA-256 digest.",
                    evidence=f"`FROM ...:latest` in `{rel_posix}`.", cwe="CWE-829",
                ))
        if "docker-compose" in rel.name.lower() and re.search(r"privileged\s*:\s*true|/var/run/docker\.sock", txt, re.I):
            iac_issues += 1
            findings.append(Finding(
                id=f"IAC-PRIV-{iac_issues}", title=f"Privileged container or Docker socket mount in `{rel_posix}`",
                severity="HIGH", confidence="HIGH", status="CONFIRMED", category="H. Containers & IaC",
                locks=[16], component=rel_posix, location=rel_posix, preconditions="Compose stack running.",
                what_is_wrong="`privileged: true` or `/var/run/docker.sock` mount configured.",
                why_it_matters="Allows trivial container escape to host.",
                how_to_improve="Remove privileged flags and Docker socket mounts.",
                evidence=f"Privileged/socket directive in `{rel_posix}`.", cwe="CWE-250",
            ))
        if ".github/workflows/" in rel_posix and re.search(r"pull_request_target", txt, re.I):
            iac_issues += 1
            findings.append(Finding(
                id=f"CI-PRT-{iac_issues}", title=f"GitHub Actions workflow `{rel_posix}` uses `pull_request_target`",
                severity="HIGH", confidence="MEDIUM", status="NEEDS_VALIDATION", category="H. CI/CD Security",
                locks=[12], component=rel_posix, location=rel_posix, preconditions="Fork PR triggers workflow checking out PR head.",
                what_is_wrong="`pull_request_target` runs with repository write token and secrets.",
                why_it_matters="Checking out or running untrusted PR code leaks CI secrets.",
                how_to_improve="Switch to `pull_request` or never execute untrusted PR code under `pull_request_target`.",
                evidence=f"`pull_request_target` found in `{rel_posix}`.", cwe="CWE-829",
            ))

    checks.append(CheckStatus(
        check_id="infrastructure.iac",
        applicability="APPLICABLE" if iac_targets else "NOT_APPLICABLE",
        status="FAIL" if any(f.status == "CONFIRMED" and "IAC-" in f.id for f in findings) else ("NEEDS_VALIDATION" if iac_issues else ("PASS" if iac_targets else "NOT_APPLICABLE")),
        locks=[16],
        summary=f"Reviewed {len(iac_targets)} container/IaC/CI file(s); {iac_issues} item(s)." if iac_targets else "No Docker/IaC/CI files detected.",
    ))

    # WAF / Proxy posture
    if discovery["waf_proxy_files"]:
        checks.append(CheckStatus(
            check_id="waf.availability", applicability="APPLICABLE", status="NEEDS_VALIDATION", locks=[8, 11],
            summary=f"Proxy/WAF files found ({', '.join(p.as_posix() for p in discovery['waf_proxy_files'])}). Verify origin IP isolation, rate limits, and logging.",
        ))
    else:
        checks.append(CheckStatus("waf.availability", "NOT_APPLICABLE", "NOT_APPLICABLE", [], "No reverse-proxy, WAF, or SafeLine configs present."))

    # Deep Git history secret check (bounded 50 commits, redacted)
    if PROFILE_CONFIGS[profile]["git_history"] and (repo_root / ".git").exists() and shutil.which("git"):
        hist_hits = 0
        try:
            log = subprocess.check_output(
                ["git", "-C", str(repo_root), "log", "-n", "50", "--pretty=format:COMMIT:%h", "-p", "--unified=0"],
                text=True, timeout=12, stderr=subprocess.DEVNULL, errors="replace",
            )
            cur_commit, cur_file = "?", "?"
            for ln in log.splitlines():
                if ln.startswith("COMMIT:"):
                    cur_commit = ln[7:15]
                elif ln.startswith("+++ b/"):
                    cur_file = ln[6:]
                elif ln.startswith("+") and not ln.startswith("+++"):
                    added = ln[1:]
                    for rule_id, rule_name, _, pat in SECRET_RULES:
                        m = pat.search(added)
                        if m and not (rule_id == "SEC-GENERIC-SECRET" and PLACEHOLDER_RE.search(m.group(0))):
                            hist_hits += 1
                            findings.append(Finding(
                                id=f"GIT-HIST-{hist_hits}", title=f"Historical {rule_name} in commit `{cur_commit}`",
                                severity="HIGH", confidence="MEDIUM", status="CONFIRMED",
                                category="F. Secrets & Source Control", locks=[17], component="Git History",
                                location=f"commit {cur_commit} ({cur_file})", preconditions="Git history access.",
                                what_is_wrong=f"Historical commit `{cur_commit}` added `{rule_id}` match.",
                                why_it_matters="Committed secrets remain recoverable in Git history.",
                                how_to_improve="Rotate/revoke credential immediately; coordinate authorized `git filter-repo` cleanup.",
                                evidence=f"Matched `{rule_id}` in `{cur_file}` (`sha256-{sha256_fp(m.group(0))}`). Raw value withheld.",
                                cwe="CWE-798",
                            ))
                            break
                    if hist_hits >= 15:
                        break
        except (subprocess.SubprocessError, OSError):
            pass
        checks.append(CheckStatus("secrets.git_history", "APPLICABLE", "FAIL" if hist_hits else "PASS", [17], f"Inspected up to 50 commits; {hist_hits} historical secret(s)."))
    else:
        checks.append(CheckStatus(
            "secrets.git_history",
            "NOT_APPLICABLE" if not (repo_root / ".git").exists() else "APPLICABLE",
            "NOT_APPLICABLE" if not (repo_root / ".git").exists() else "NOT_TESTED",
            [17],
            "Skipped (not a Git repo or quick/standard profile).",
        ))

    # Optional existing safe QA/unit scripts
    if run_existing_tests and discovery["existing_scripts"] and shutil.which("npm"):
        ran = []
        failed = 0
        for manifest_rel, script_name, cmd in discovery["existing_scripts"][:3]:
            if re.search(r"(seed|migrate|reset|deploy|push|clean)", cmd, re.I):
                continue
            pkg_dir = (repo_root / manifest_rel).parent
            npm_bin = "npm.cmd" if os.name == "nt" else "npm"
            try:
                subprocess.check_call([npm_bin, "run", script_name], cwd=str(pkg_dir), timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                ran.append(f"{script_name}=PASS")
            except (subprocess.SubprocessError, OSError):
                failed += 1
                ran.append(f"{script_name}=FAIL")
                findings.append(Finding(
                    id=f"QA-TEST-{failed}", title=f"Existing script `{script_name}` failed in `{manifest_rel}`",
                    severity="MEDIUM", confidence="HIGH", status="CONFIRMED", category="QA & Regression",
                    locks=[], component=manifest_rel, location=manifest_rel, preconditions="Running existing suite.",
                    what_is_wrong=f"`npm run {script_name}` exited non-zero.",
                    why_it_matters="Failing lint/test/typecheck indicates code or regression defects.",
                    how_to_improve=f"Run `npm run {script_name}` locally and resolve errors.",
                    evidence=f"`npm run {script_name}` failed in `{pkg_dir}`.",
                ))
        checks.append(CheckStatus("existing.unit", "APPLICABLE", "FAIL" if failed else "PASS", [], f"Executed: {', '.join(ran) or 'none'}"))

    return findings, checks


def inspect_live_tls(url: str, timeout_s: float = 4.0) -> Optional[Dict[str, Any]]:
    """Inspect peer TLS version, cipher, and certificate metadata for an authorized https:// URL."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    host = parsed.hostname
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout_s) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                return {
                    "ok": True,
                    "version": ssock.version() or "unknown",
                    "cipher": (ssock.cipher() or ("unknown",))[0],
                    "notAfter": cert.get("notAfter", ""),
                }
    except ssl.SSLCertVerificationError as exc:
        return {"ok": False, "cert_error": str(exc)}
    except (OSError, ssl.SSLError) as exc:
        return {"ok": False, "error": str(exc)}


def audit_runtime_http_tls_ratelimit(
    targets: Sequence[str],
    allowlist_cfg: Optional[Dict[str, Any]],
    budget: List[int],
    admin_path: Optional[str] = None,
) -> Tuple[List[Finding], List[CheckStatus]]:
    findings: List[Finding] = []
    checks: List[CheckStatus] = []
    reachable = 0
    local_rl_recorded = False
    rate_state: Dict[str, Any] = {}

    for url in targets:
        safe_url = sanitize_url_for_report(url)
        res = safe_http_request(url, allowlist_cfg, budget, method="GET", category="headers", rate_state=rate_state)
        if res.get("blocked"):
            findings.append(Finding(
                id=f"SCOPE-BLOCKED-{len(findings)+1}", title=f"Target `{safe_url}` blocked by safety scope guard",
                severity="INFO", confidence="HIGH", status="NEEDS_VALIDATION", category="Authorization Scope",
                locks=[11], component="Scope Guard", location=safe_url, preconditions="Non-allowlisted destination.",
                what_is_wrong=res["reason"], why_it_matters="Out-of-scope URLs are never probed.",
                how_to_improve="Test local disposable servers (`127.0.0.1`) or configure explicit `--targets-config`.",
                evidence=res["reason"],
            ))
            continue
        if not res.get("ok"):
            continue
        reachable += 1
        eff_url = res.get("url") or safe_url
        hdrs = res.get("headers") or {}
        raw_hdrs = res.get("raw_headers") or {}

        for h_name, sev, fix in [
            ("content-security-policy", "MEDIUM", "Add a restrictive `Content-Security-Policy` header."),
            ("x-content-type-options", "LOW", "Set `X-Content-Type-Options: nosniff`."),
            ("referrer-policy", "LOW", "Set `Referrer-Policy: strict-origin-when-cross-origin`."),
        ]:
            if h_name not in hdrs:
                findings.append(Finding(
                    id=f"HDR-{h_name.upper()}-{len(findings)+1}", title=f"Missing `{h_name}` security header on `{eff_url}`",
                    severity=sev, confidence="HIGH", status="CONFIRMED", category="I. Security Headers",
                    locks=[11], component="HTTP Headers", location=eff_url, preconditions="Local/authorized HTTP endpoint reachable.",
                    what_is_wrong=f"GET `{eff_url}` (HTTP {res['status']}) omitted `{h_name}`.",
                    why_it_matters="Weakens defense-in-depth against XSS and MIME sniffing.",
                    how_to_improve=fix, evidence=f"HTTP {res['status']} missing `{h_name}`.", cwe="CWE-693",
                ))
        if "x-frame-options" not in hdrs and "frame-ancestors" not in hdrs.get("content-security-policy", "").lower():
            findings.append(Finding(
                id=f"HDR-CLICKJACK-{len(findings)+1}", title=f"Missing clickjacking header on `{eff_url}`",
                severity="MEDIUM", confidence="HIGH", status="CONFIRMED", category="D/I. Clickjacking",
                locks=[11], component="HTTP Headers", location=eff_url, preconditions="Endpoint reachable.",
                what_is_wrong="Neither `X-Frame-Options` nor CSP `frame-ancestors` present.",
                why_it_matters="Pages can be embedded in adversarial iframes.",
                how_to_improve="Set `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`.",
                evidence=f"HTTP {res['status']} lacked framing headers.", cwe="CWE-1021",
            ))

        # HTTPS-specific HSTS and peer TLS checks
        if eff_url.startswith("https://"):
            if "strict-transport-security" not in hdrs:
                findings.append(Finding(
                    id=f"HDR-HSTS-{len(findings)+1}", title=f"Missing `strict-transport-security` header on `{eff_url}`",
                    severity="MEDIUM", confidence="HIGH", status="CONFIRMED", category="I. Security Headers",
                    locks=[11], component="HTTP Headers", location=eff_url, preconditions="HTTPS endpoint reachable.",
                    what_is_wrong=f"HTTPS response from `{eff_url}` omitted `Strict-Transport-Security`.",
                    why_it_matters="Allows SSL-stripping downgrade attacks on initial HTTP navigation.",
                    how_to_improve="Set `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                    evidence=f"HTTPS {res['status']} missing `strict-transport-security`.", cwe="CWE-319",
                ))
            tls_info = inspect_live_tls(eff_url)
            if tls_info and tls_info.get("cert_error"):
                findings.append(Finding(
                    id=f"TLS-CERT-{len(findings)+1}", title=f"TLS certificate validation failed on `{eff_url}`",
                    severity="MEDIUM", confidence="HIGH", status="CONFIRMED", category="I. Headers & TLS",
                    locks=[11], component="TLS Endpoint", location=eff_url, preconditions="HTTPS connection attempted.",
                    what_is_wrong=f"Certificate validation failed: {tls_info['cert_error']}.",
                    why_it_matters="Untrusted or expired certificates expose users to MITM attacks.",
                    how_to_improve="Install a valid CA-signed certificate matching the target hostname.",
                    evidence=tls_info["cert_error"], cwe="CWE-295",
                ))
            elif tls_info and tls_info.get("ok") and tls_info.get("version") in {"TLSv1", "TLSv1.1", "SSLv3"}:
                findings.append(Finding(
                    id=f"TLS-PROTO-{len(findings)+1}", title=f"Deprecated TLS protocol `{tls_info['version']}` negotiated on `{eff_url}`",
                    severity="HIGH", confidence="HIGH", status="CONFIRMED", category="I. Headers & TLS",
                    locks=[11], component="TLS Endpoint", location=eff_url, preconditions="HTTPS connection.",
                    what_is_wrong=f"Server negotiated deprecated `{tls_info['version']}`.",
                    why_it_matters="Legacy TLS versions suffer known cryptographic weaknesses.",
                    how_to_improve="Disable TLS 1.0/1.1 and enforce TLS 1.2+ / TLS 1.3.",
                    evidence=f"Negotiated {tls_info['version']} ({tls_info.get('cipher')}).", cwe="CWE-326",
                ))

        # Live Set-Cookie attribute checks (use raw_headers / set_cookies; never log raw cookie values)
        set_cookies = list(res.get("set_cookies") or [])
        if not set_cookies and raw_hdrs.get("set-cookie"):
            set_cookies = [raw_hdrs["set-cookie"]]
        for sc in set_cookies:
            cookie_name = sc.split("=", 1)[0].strip() or "<cookie>"
            attrs = sc.lower()
            weak_reasons = []
            if "httponly" not in attrs:
                weak_reasons.append("missing HttpOnly")
            if "samesite" not in attrs:
                weak_reasons.append("missing SameSite")
            elif "samesite=none" in attrs and "secure" not in attrs:
                weak_reasons.append("SameSite=None without Secure")
            if eff_url.startswith("https://") and "secure" not in attrs:
                weak_reasons.append("missing Secure over HTTPS")
            if weak_reasons:
                findings.append(Finding(
                    id=f"COOKIE-FLAG-{len(findings)+1}",
                    title=f"Weak attributes on cookie `{cookie_name}` at `{eff_url}`",
                    severity="MEDIUM", confidence="HIGH", status="CONFIRMED",
                    category="A. Identity & Auth", locks=[6, 11], component="HTTP Cookies",
                    location=eff_url, preconditions="Endpoint sets cookie in response.",
                    what_is_wrong=f"`Set-Cookie` for `{cookie_name}` has: {', '.join(weak_reasons)}.",
                    why_it_matters="Weakens protection against XSS cookie theft and CSRF.",
                    how_to_improve="Set `HttpOnly; Secure; SameSite=Lax` (or `Strict`) on session cookies.",
                    evidence=f"`Set-Cookie` (`{cookie_name}=<redacted>`) flags: {', '.join(weak_reasons)}.",
                    cwe="CWE-1004", owasp="A07:2021 Auth Failures",
                ))

        # Passive CORS check with inert untrusted Origin header
        cors_res = safe_http_request(
            url, allowlist_cfg, budget, method="GET",
            extra_headers={"Origin": "https://untrusted.example.invalid"},
            category="headers", rate_state=rate_state,
        )
        if cors_res.get("ok"):
            c_hdrs = cors_res.get("headers") or {}
            acao = c_hdrs.get("access-control-allow-origin", "").strip()
            acac = c_hdrs.get("access-control-allow-credentials", "").strip().lower()
            if acao == "*" and acac == "true":
                findings.append(Finding(
                    id=f"CORS-WILDCARD-CREDS-{len(findings)+1}",
                    title=f"Dangerous CORS wildcard with credentials on `{eff_url}`",
                    severity="HIGH", confidence="HIGH", status="CONFIRMED",
                    category="B/C. CORS Policy", locks=[10], component="CORS Headers",
                    location=eff_url, preconditions="Cross-origin request received.",
                    what_is_wrong="Response sets both `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true`.",
                    why_it_matters="Indicates broken/overly permissive CORS configuration.",
                    how_to_improve="Replace `*` with an explicit trusted origin allowlist.",
                    evidence="ACAO=`*`, ACAC=`true`.", cwe="CWE-942", owasp="A05:2021 Security Misconfiguration",
                ))
            elif acao == "https://untrusted.example.invalid":
                sev = "HIGH" if acac == "true" else "MEDIUM"
                findings.append(Finding(
                    id=f"CORS-REFLECT-{len(findings)+1}",
                    title=f"CORS reflects arbitrary untrusted `Origin` on `{eff_url}`",
                    severity=sev, confidence="HIGH", status="CONFIRMED",
                    category="B/C. CORS Policy", locks=[10], component="CORS Headers",
                    location=eff_url, preconditions="Request includes untrusted `Origin` header.",
                    what_is_wrong=f"Server echoed `Origin: https://untrusted.example.invalid` in `Access-Control-Allow-Origin` (credentials={acac or 'false'}).",
                    why_it_matters="Any third-party website can read API responses across origins.",
                    how_to_improve="Validate `Origin` against an exact allowlist before setting `Access-Control-Allow-Origin`.",
                    evidence=f"GET `{eff_url}` with `Origin: https://untrusted.example.invalid` returned `Access-Control-Allow-Origin: {acao}`.",
                    cwe="CWE-942", owasp="A05:2021 Security Misconfiguration",
                ))

        # Verbose technology header or stack trace exposure
        if "x-powered-by" in hdrs:
            findings.append(Finding(
                id=f"HDR-XPOWERED-{len(findings)+1}",
                title=f"Verbose `X-Powered-By` header disclosed on `{eff_url}`",
                severity="LOW", confidence="HIGH", status="CONFIRMED",
                category="I. Security Headers", locks=[11, 12], component="HTTP Headers",
                location=eff_url, preconditions="Endpoint reachable.",
                what_is_wrong=f"Response exposes `X-Powered-By: {hdrs['x-powered-by']}`.",
                why_it_matters="Assists attackers with targeted framework fingerprinting.",
                how_to_improve="Disable `X-Powered-By` (e.g., `app.disable('x-powered-by')` or `helmet()`).",
                evidence=f"`X-Powered-By: {hdrs['x-powered-by']}`.", cwe="CWE-200",
            ))
        preview = res.get("body_preview") or ""
        if re.search(r"(Traceback \(most recent call last\):|^\s*at\s+\S+\s+\([^)]+:\d+:\d+\))", preview, re.M):
            findings.append(Finding(
                id=f"DBG-STACK-{len(findings)+1}",
                title=f"Stack trace leaked in HTTP response from `{eff_url}`",
                severity="MEDIUM", confidence="HIGH", status="CONFIRMED",
                category="C. Production Debug Exposure", locks=[12], component="HTTP Response",
                location=eff_url, preconditions="Endpoint returns error/debug body.",
                what_is_wrong="HTTP response body contains raw server stack trace.",
                why_it_matters="Exposes internal paths, code structure, and runtime details.",
                how_to_improve="Disable debug error rendering in non-dev environments and return generic error IDs.",
                evidence="Stack trace signature observed in redacted body preview.", cwe="CWE-209",
            ))

        # Bounded 5-request rate-limit header check on local disposable target only
        if res.get("mode") == "local":
            saw_rl = any("ratelimit" in k or k == "retry-after" for k in hdrs)
            for _ in range(4):
                r2 = safe_http_request(url, allowlist_cfg, budget, method="GET", category="headers", rate_state=rate_state)
                if r2.get("ok"):
                    if r2.get("status") == 429 or any("ratelimit" in k or k == "retry-after" for k in (r2.get("headers") or {})):
                        saw_rl = True
            local_rl_recorded = True
            checks.append(CheckStatus(
                "performance.safe_ratelimit", "APPLICABLE",
                "PASS" if saw_rl else "NEEDS_VALIDATION", [8],
                f"5 bounded sequential requests to `{eff_url}`; rate-limit header/429 observed={saw_rl}.",
            ))

        # Optional unauthenticated admin route sanity probe on local disposable target
        if admin_path and res.get("mode") == "local":
            adm_url = urllib.parse.urljoin(url.rstrip("/") + "/", admin_path.lstrip("/"))
            adm_res = safe_http_request(adm_url, allowlist_cfg, budget, method="GET", category="auth", rate_state=rate_state)
            if adm_res.get("ok") and adm_res.get("status") == 200:
                safe_adm = adm_res.get("url") or sanitize_url_for_report(adm_url)
                findings.append(Finding(
                    id="AUTH-ADMIN-UNAUTH-1", title=f"Admin route `{safe_adm}` returned HTTP 200 without auth",
                    severity="CRITICAL", confidence="HIGH", status="CONFIRMED",
                    category="B. Authorization & Admin Routes", locks=[3, 9], component="Admin API", location=safe_adm,
                    preconditions="Unauthenticated GET request to configured admin path.",
                    what_is_wrong=f"GET `{safe_adm}` returned 200 without Authorization/Cookie headers.",
                    why_it_matters="Unauthenticated users may access administrative functionality.",
                    how_to_improve="Enforce authentication and admin role middleware on all admin endpoints.",
                    evidence=f"Unauthenticated GET `{safe_adm}` -> HTTP 200.", cwe="CWE-306", owasp="A01:2021 Broken Access Control",
                ))

    tls13 = getattr(ssl, "HAS_TLSv1_3", False)
    ssl_ver = ssl.OPENSSL_VERSION
    tls_note = f"Runtime {ssl_ver}: TLS 1.3={tls13}; P-384/X25519MLKEM768 depend on endpoint TLS stack & OpenSSL >=3.5."
    if reachable == 0:
        checks.append(CheckStatus("headers.http_and_tls", "APPLICABLE", "NEEDS_VALIDATION", [11], f"No reachable live server on {', '.join(sanitize_url_for_report(t) for t in targets)}. {tls_note}"))
        checks.append(CheckStatus("performance.safe_ratelimit", "APPLICABLE", "NEEDS_VALIDATION", [8], "Skipped: no reachable local HTTP target."))
    else:
        if not local_rl_recorded:
            checks.append(CheckStatus("performance.safe_ratelimit", "APPLICABLE", "NOT_TESTED", [8], "Skipped active rate-limit probe on non-local target."))
        if any(f.status == "CONFIRMED" and (f.id.startswith(("HDR-", "TLS-", "COOKIE-")) or 11 in f.locks) for f in findings):
            checks.append(CheckStatus("headers.http_and_tls", "APPLICABLE", "FAIL", [11], f"Probed {reachable} endpoint(s); security header/TLS/cookie issues found. {tls_note}"))
        else:
            checks.append(CheckStatus("headers.http_and_tls", "APPLICABLE", "PASS", [11], f"Probed {reachable} endpoint(s). {tls_note}"))

    return findings, checks


# ---------------------------------------------------------------------------
# Independent Verification / False-Positive Challenger
# ---------------------------------------------------------------------------

def verify_and_dedupe_findings(raw_findings: List[Finding], repo_root: Path) -> List[Finding]:
    verified: List[Finding] = []
    seen_keys: Set[Tuple[str, str]] = set()
    seen_ids: Set[str] = set()

    for f in raw_findings:
        key = (f.title, f.location)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        m = re.match(r"^(.+?):(\d+)$", f.location)
        if m and f.status == "NEEDS_VALIDATION":
            fp = repo_root / m.group(1)
            line_no = int(m.group(2))
            if fp.exists():
                try:
                    lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
                    if 1 <= line_no <= len(lines):
                        txt = lines[line_no - 1].strip()
                        if txt.startswith(("//", "#", "/*", "*", "--")):
                            f.status = "REJECTED"
                            f.fp_notes = f"Independent verifier rejected: line {line_no} is a comment."
                except OSError:
                    pass

        if f.id in seen_ids:
            prefix = f.id.rsplit("-", 1)[0] if "-" in f.id else f.id
            n = 2
            while f"{prefix}-{n}" in seen_ids:
                n += 1
            f.id = f"{prefix}-{n}"
        seen_ids.add(f.id)
        verified.append(f)
    return verified


# ---------------------------------------------------------------------------
# Console Output & Single Consolidated REPORT.md
# ---------------------------------------------------------------------------

def compute_18_locks(
    checks: List[CheckStatus],
    findings: List[Finding],
    report_written: bool = True,
    report_labels: Optional[Sequence[str]] = None,
) -> List[Tuple[int, str, str, str]]:
    rows = []
    for num, label in BASELINE_18_LOCKS:
        if num == 18:
            if report_written:
                lbl_str = ", ".join(report_labels) if report_labels else "REPORT.md"
                ref = f"{lbl_str} + console dashboard"
            else:
                ref = "Console dashboard only (--no-file)"
            rows.append((num, label, "PASS", ref))
            continue
        rel_checks = [c for c in checks if num in c.locks]
        rel_findings = [f for f in findings if num in f.locks and f.status != "REJECTED"]
        if any(f.status == "CONFIRMED" for f in rel_findings):
            rows.append((num, label, "FAIL", ", ".join(f.id for f in rel_findings if f.status == "CONFIRMED")))
        elif any(f.status == "NEEDS_VALIDATION" for f in rel_findings) or any(c.status == "NEEDS_VALIDATION" for c in rel_checks):
            rows.append((num, label, "NEEDS_VALIDATION", ", ".join(c.check_id for c in rel_checks)))
        elif not rel_checks or all(c.status == "NOT_APPLICABLE" for c in rel_checks):
            rows.append((num, label, "NOT_APPLICABLE", ", ".join(c.check_id for c in rel_checks) or "No matching surface"))
        else:
            rows.append((num, label, "PASS", ", ".join(c.check_id for c in rel_checks)))
    return rows


def build_improvements(findings: List[Finding], checks: List[CheckStatus], discovery: Dict[str, Any], toolchain: Dict[str, str]) -> List[ImprovementTip]:
    tips: List[ImprovementTip] = []
    seen: Set[str] = set()
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9)):
        if f.status == "REJECTED" or f.title in seen:
            continue
        seen.add(f.title)
        tips.append(ImprovementTip(f.severity, f.location, f.how_to_improve))
        if len(tips) >= 5:
            break
    if not discovery["manifests"]:
        tips.append(ImprovementTip("INFO", "Target Repo", "Point `--repo <app-root>` at your application repository to inspect frontend, backend, database, and IaC layers."))
    if any(c.check_id == "headers.http_and_tls" and c.status == "NEEDS_VALIDATION" for c in checks):
        tips.append(ImprovementTip("INFO", "Runtime Target", "Start your local dev server and pass `--target http://127.0.0.1:<port>` to verify live CSP, HSTS, CORS, and rate-limit headers."))
    missing_tools = [t for t in ("semgrep", "trivy", "osv-scanner", "pip-audit") if toolchain.get(t) == "not-installed"]
    if missing_tools:
        tips.append(ImprovementTip("INFO", "Optional Scanners", f"Install {', '.join(missing_tools)} for deeper cross-file taint and CVE scanning."))
    return tips


def print_console_report(
    repo_root: Path,
    profile: str,
    discovery: Dict[str, Any],
    findings: List[Finding],
    tips: List[ImprovementTip],
    locks: List[Tuple[int, str, str, str]],
    requests_used: int,
    use_color: bool,
    report_paths: Optional[Sequence[Path]] = None,
) -> None:
    def c(code: str, txt: str) -> str:
        return f"\033[{code}m{txt}\033[0m" if use_color else txt

    sev_color = {"CRITICAL": "91;1", "HIGH": "31;1", "MEDIUM": "33;1", "LOW": "36", "INFO": "90"}
    confirmed = [f for f in findings if f.status == "CONFIRMED"]
    needs_val = [f for f in findings if f.status == "NEEDS_VALIDATION"]
    rejected = [f for f in findings if f.status == "REJECTED"]

    print("=" * 80)
    print(c("1;37", "  ADVANCED SECURITY & QA AUDITOR (AUTHORIZED LOCAL-FIRST ASSESSMENT)"))
    print("=" * 80)
    print(f"  Target Repo   : {repo_root}")
    print(f"  Profile       : {profile}  |  Files: {len(discovery['files'])}  |  HTTP Requests: {requests_used}")
    langs = ", ".join(f"{k}({v})" for k, v in sorted(discovery["languages"].items(), key=lambda kv: -kv[1])) or "None"
    print(f"  Languages     : {langs}")
    if discovery["frameworks"] or discovery["databases"]:
        print(f"  Stack         : Frameworks=[{', '.join(discovery['frameworks']) or 'None'}] DBs=[{', '.join(discovery['databases']) or 'None'}]")
    print(f"  Findings      : {c('31;1', str(len(confirmed)) + ' Confirmed')}  |  {c('33', str(len(needs_val)) + ' Needs Validation')}  |  {len(rejected)} Rejected")
    print("-" * 80)

    print(c("1;37", "\n[1] BUGS & SECURITY ISSUES FOUND"))
    active = sorted([f for f in findings if f.status != "REJECTED"], key=lambda x: SEVERITY_ORDER.get(x.severity, 9))
    if not active:
        print(c("32", "  No confirmed or candidate code/config bugs detected in scanned files."))
    else:
        for idx, f in enumerate(active, start=1):
            badge = c(sev_color.get(f.severity, "37"), f"[{f.severity}]")
            print(f"\n  {idx}. {badge} {c('1', f.title)} ({f.status})")
            print(f"     Where   : {f.location}")
            print(f"     Bug     : {f.what_is_wrong}")
            print(f"     Impact  : {f.why_it_matters}")
            print(f"     Fix     : {c('32', f.how_to_improve)}")

    print(c("1;37", "\n[2] WHAT TO IMPROVE NEXT (TOP ACTIONS)"))
    for idx, tip in enumerate(tips, start=1):
        print(f"  {idx}. [{tip.priority}] ({tip.area}) -> {tip.recommendation}")

    print(c("1;37", "\n[3] 18-LOCK CHECKLIST SCORECARD"))
    for num, label, status, ref in locks:
        col = "32" if status == "PASS" else ("31;1" if status == "FAIL" else ("33" if status == "NEEDS_VALIDATION" else "90"))
        print(f"  Lock {num:02d} | {label:<34} | {c(col, f'{status:<16}')} | {ref}")

    print("-" * 80)
    for rp in (report_paths or ()):
        print(f"  Report Saved        : {rp}")
    print("  Disclaimer: Automated checks never guarantee 'fully secure'; review NEEDS_VALIDATION & scope.")
    print("=" * 80)


def _build_report_context(
    repo_root: Path,
    profile: str,
    discovery: Dict[str, Any],
    git_state: Dict[str, Any],
    toolchain: Dict[str, str],
    findings: List[Finding],
    checks: List[CheckStatus],
    tips: List[ImprovementTip],
    locks: List[Tuple[int, str, str, str]],
    requests_used: int,
    max_requests: int,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    confirmed = [f for f in findings if f.status == "CONFIRMED"]
    needs_val = [f for f in findings if f.status == "NEEDS_VALIDATION"]
    rejected = [f for f in findings if f.status == "REJECTED"]
    active = sorted([f for f in findings if f.status != "REJECTED"], key=lambda x: SEVERITY_ORDER.get(x.severity, 9))
    langs = ", ".join(f"{k} ({v})" for k, v in sorted(discovery["languages"].items(), key=lambda kv: -kv[1])) or "None"

    sev_counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in active:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    conf_sev = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    for f in confirmed:
        conf_sev[f.severity] = conf_sev.get(f.severity, 0) + 1

    penalty = (
        conf_sev["CRITICAL"] * 25
        + conf_sev["HIGH"] * 15
        + conf_sev["MEDIUM"] * 7
        + conf_sev["LOW"] * 2
    )
    security_score = max(0, 100 - penalty)
    if conf_sev["CRITICAL"] > 0:
        overall_risk = "CRITICAL"
    elif conf_sev["HIGH"] > 0:
        overall_risk = "HIGH"
    elif conf_sev["MEDIUM"] > 0 or sev_counts["HIGH"] > 0:
        overall_risk = "MEDIUM"
    elif conf_sev["LOW"] > 0 or needs_val:
        overall_risk = "LOW"
    else:
        overall_risk = "MINIMAL"

    owasp_counts: Dict[str, int] = {}
    for f in active:
        key = f.owasp or "Unmapped / General"
        owasp_counts[key] = owasp_counts.get(key, 0) + 1

    return {
        "now": now,
        "repo_root": repo_root,
        "profile": profile,
        "discovery": discovery,
        "git_state": git_state,
        "toolchain": toolchain,
        "findings": findings,
        "confirmed": confirmed,
        "needs_val": needs_val,
        "rejected": rejected,
        "active": active,
        "langs": langs,
        "sev_counts": sev_counts,
        "security_score": security_score,
        "overall_risk": overall_risk,
        "owasp_counts": owasp_counts,
        "checks": checks,
        "tips": tips,
        "locks": locks,
        "requests_used": requests_used,
        "max_requests": max_requests,
    }


def render_single_markdown_report(
    repo_root: Path,
    profile: str,
    discovery: Dict[str, Any],
    git_state: Dict[str, Any],
    toolchain: Dict[str, str],
    findings: List[Finding],
    checks: List[CheckStatus],
    tips: List[ImprovementTip],
    locks: List[Tuple[int, str, str, str]],
    requests_used: int,
    max_requests: int,
) -> str:
    ctx = _build_report_context(
        repo_root, profile, discovery, git_state, toolchain,
        findings, checks, tips, locks, requests_used, max_requests,
    )

    lines = [
        "# Consolidated Security & QA Assessment Report",
        "",
        "## 1. Executive Summary",
        f"- **Generated At**: {ctx['now']}",
        f"- **Target Repository**: `{repo_root}`",
        f"- **Profile**: `{profile}`",
        f"- **Git State**: branch=`{git_state.get('branch') or 'N/A'}`, pre-existing dirty entries={git_state.get('dirty_count', 0)} (preserved untouched)",
        f"- **Findings**: **{len(ctx['confirmed'])} Confirmed**, **{len(ctx['needs_val'])} Needs Validation**, **{len(ctx['rejected'])} Rejected**",
        f"- **Bounded HTTP Requests**: {requests_used} / {max_requests} (local/authorized scope only)",
        "- **Security Disclaimer**: This automated assessment covers only inspected surfaces and local/authorized endpoints. It does **not** certify the application is \"fully secure.\"",
        "",
        "## 2. Discovered Architecture & Threat-Model Summary",
        f"- **Languages**: {ctx['langs']}",
        f"- **Package Managers**: {', '.join(discovery['pkg_managers']) or 'UNKNOWN / NONE'}",
        f"- **Frameworks**: {', '.join(discovery['frameworks']) or 'UNKNOWN / NONE'}",
        f"- **Databases / ORMs**: {', '.join(discovery['databases']) or 'UNKNOWN / NONE'}",
        f"- **Queues / Caches**: {', '.join(discovery['queues_caches']) or 'NONE'}",
        f"- **Identity / Auth Libs**: {', '.join(discovery['identity_providers']) or 'NONE'}",
        f"- **AI/LLM SDKs**: {', '.join(discovery['ai_sdks']) or 'NONE'}",
        f"- **Containers / IaC / CI**: {len(discovery['docker_files'])} Docker, {len(discovery['iac_files'])} IaC, {len(discovery['ci_files'])} CI workflow(s)",
        f"- **Mobile Artifacts**: {len(discovery['mobile_files'])} detected",
        "- **Trust Boundaries**: (1) Untrusted Client -> Edge/CORS/Headers -> API; (2) AuthN/AuthZ -> Business Logic & DB Ownership; (3) Server -> Outbound URLs/SSRF/LLM Tools; (4) Source Control & CI Secrets.",
        "",
        "## 3. Prioritized Improvements (Top Actions)",
    ]
    for idx, tip in enumerate(tips, start=1):
        lines.append(f"{idx}. **[{tip.priority}]** (`{tip.area}`): {tip.recommendation}")

    lines.extend(["", "## 4. Bugs & Security Findings Detail", ""])
    active = ctx["active"]
    if not active:
        lines.append("No confirmed or candidate bugs were triggered in the inspected files.")
    else:
        for f in active:
            lines.extend([
                f"### [{f.id}] {f.title}",
                f"- Status: {f.status}",
                f"- Severity: {f.severity}",
                f"- Confidence: {f.confidence}",
                f"- CWE / OWASP mapping: {' / '.join(x for x in (f.cwe, f.owasp) if x) or 'N/A'}",
                f"- Affected component: {f.component}",
                f"- File and line / endpoint: {f.location}",
                f"- Preconditions: {f.preconditions}",
                f"- Evidence: {f.evidence}",
                f"- Security impact: {f.why_it_matters}",
                f"- Root cause: {f.what_is_wrong}",
                f"- Minimal remediation: {f.how_to_improve}",
                f"- Retest procedure: {f.retest or 'Re-run security_audit.py after fixing.'}",
                f"- False-positive considerations: {f.fp_notes}",
                "",
            ])

    lines.extend([
        "## 5. Baseline 18-Lock Checklist",
        "",
        "| # | Control | Status | Reference |",
        "| --- | --- | --- | --- |",
    ])
    for num, label, status, ref in locks:
        lines.append(f"| {num} | {label} | {status} | {ref} |")

    lines.extend([
        "",
        "## 6. Check Matrix & Unresolved Items",
        "",
        "| Check ID | Applicability | Status | Summary |",
        "| --- | --- | --- | --- |",
    ])
    for c in checks:
        lines.append(f"| `{c.check_id}` | {c.applicability} | {c.status} | {c.summary} |")

    lines.extend(["", "## 7. Toolchain & Optional Scanners", ""])
    for tool, ver in toolchain.items():
        lines.append(f"- **{tool}**: `{ver}`")

    lines.extend([
        "",
        "## 8. Scope, Limitations & Residual Risks",
        "- **Enforced Safety Controls**: Local loopback default, DNS/SSRF private/metadata IP blocker, zero DoS/load tests, zero destructive DB operations, and SHA-256 secret redaction.",
        "- **Residual Risks**: Static AST/pattern checks cannot fully verify cross-module runtime dataflow or business logic; items marked `NEEDS_VALIDATION` require a running local test target, synthetic auth credentials, or optional scanners.",
    ])
    return "\n".join(lines) + "\n"


def render_html_report(
    repo_root: Path,
    profile: str,
    discovery: Dict[str, Any],
    git_state: Dict[str, Any],
    toolchain: Dict[str, str],
    findings: List[Finding],
    checks: List[CheckStatus],
    tips: List[ImprovementTip],
    locks: List[Tuple[int, str, str, str]],
    requests_used: int,
    max_requests: int,
) -> str:
    """Render an easy-to-understand offline HTML5 analytical dashboard report."""
    ctx = _build_report_context(
        repo_root, profile, discovery, git_state, toolchain,
        findings, checks, tips, locks, requests_used, max_requests,
    )
    e = lambda v: html_mod.escape(str(v), quote=True)
    sev_colors = {
        "CRITICAL": "#b91c1c", "HIGH": "#dc2626", "MEDIUM": "#d97706",
        "LOW": "#0284c7", "INFO": "#475569", "MINIMAL": "#15803d",
    }
    status_colors = {
        "PASS": "#15803d", "FAIL": "#dc2626", "NEEDS_VALIDATION": "#d97706",
        "NOT_TESTED": "#64748b", "NOT_APPLICABLE": "#64748b",
        "CONFIRMED": "#dc2626", "REJECTED": "#64748b",
    }

    lock_counts = {"PASS": 0, "FAIL": 0, "NEEDS_VALIDATION": 0, "NOT_APPLICABLE": 0}
    for _, _, st, _ in locks:
        lock_counts[st] = lock_counts.get(st, 0) + 1
    total_locks = max(1, len(locks))
    applicable_locks = max(1, total_locks - lock_counts["NOT_APPLICABLE"])
    lock_pass_pct = int(round((lock_counts["PASS"] / applicable_locks) * 100))

    chk_counts = {"PASS": 0, "FAIL": 0, "NEEDS_VALIDATION": 0, "NOT_TESTED": 0, "NOT_APPLICABLE": 0}
    for c in checks:
        chk_counts[c.status] = chk_counts.get(c.status, 0) + 1

    # SVG Donut Gauge for Security Score (circumference r=44 -> ~276.46)
    circ = 276.46
    dash = round((ctx["security_score"] / 100.0) * circ, 2)
    risk_col = sev_colors.get(ctx["overall_risk"], "#475569")
    score_col = "#15803d" if ctx["security_score"] >= 85 else ("#d97706" if ctx["security_score"] >= 60 else "#dc2626")

    score_explain = (
        "Strong static posture on inspected surfaces; address any NEEDS_VALIDATION runtime items by testing against a live local server."
        if len(ctx["confirmed"]) == 0
        else f"{len(ctx['confirmed'])} confirmed issue(s) require remediation, prioritized from Critical/High downward."
    )

    total_active = max(1, len(ctx["active"]))
    max_sev = max(ctx["sev_counts"].values() or [1], default=1)
    sev_bars_html = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        cnt = ctx["sev_counts"][sev]
        pct_bar = int((cnt / max_sev) * 100) if max_sev > 0 and cnt > 0 else 0
        pct_share = int(round((cnt / total_active) * 100)) if ctx["active"] else 0
        col = sev_colors[sev]
        sev_bars_html.append(
            f"<div class='bar-row'><span class='bar-lbl'>{sev}</span>"
            f"<div class='bar-track'><div class='bar-fill' style='width:{pct_bar}%;background:{col}'></div></div>"
            f"<span class='bar-val'>{cnt} ({pct_share}%)</span></div>"
        )

    lock_seg_bars = []
    for st, lbl, col in [
        ("PASS", "Passed", "#15803d"),
        ("FAIL", "Failed", "#dc2626"),
        ("NEEDS_VALIDATION", "Needs Validation", "#d97706"),
        ("NOT_APPLICABLE", "Not Applicable", "#94a3b8"),
    ]:
        cnt = lock_counts.get(st, 0)
        w = round((cnt / total_locks) * 100, 2)
        if cnt > 0:
            lock_seg_bars.append(f"<div style='width:{w}%;background:{col}' title='{lbl}: {cnt}'></div>")

    lock_summary_rows = "".join(
        f"<tr><td><span class='pill' style='background:{status_colors.get(st, '#64748b')}'>{st}</span></td>"
        f"<td><strong>{lock_counts[st]}</strong></td>"
        f"<td>{int(round((lock_counts[st] / total_locks) * 100))}%</td></tr>"
        for st in ("PASS", "FAIL", "NEEDS_VALIDATION", "NOT_APPLICABLE")
    )

    cat_sev_map: Dict[str, Dict[str, int]] = {}
    for f in ctx["active"]:
        bucket = cat_sev_map.setdefault(f.category, {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0, "TOTAL": 0})
        bucket[f.severity] = bucket.get(f.severity, 0) + 1
        bucket["TOTAL"] += 1
    cat_matrix_rows = "".join(
        f"<tr><td>{e(cat)}</td><td>{m['CRITICAL']}</td><td>{m['HIGH']}</td><td>{m['MEDIUM']}</td><td>{m['LOW']}</td><td><strong>{m['TOTAL']}</strong></td></tr>"
        for cat, m in sorted(cat_sev_map.items(), key=lambda kv: (-kv[1]["TOTAL"], kv[0]))
    ) or "<tr><td colspan='6'>Zero active findings across all categories.</td></tr>"

    owasp_rows = "".join(
        f"<tr><td>{e(k)}</td><td><strong>{v}</strong></td></tr>"
        for k, v in sorted(ctx["owasp_counts"].items(), key=lambda kv: (-kv[1], kv[0]))
    ) or "<tr><td colspan='2'>No active findings mapped.</td></tr>"

    tips_rows = "".join(
        f"<tr><td>{idx}</td><td><span class='pill' style='background:{sev_colors.get(t.priority, '#475569')}'>{e(t.priority)}</span></td>"
        f"<td><code>{e(t.area)}</code></td><td>{e(t.recommendation)}</td></tr>"
        for idx, t in enumerate(tips, start=1)
    ) or "<tr><td colspan='4'>No immediate remediation actions required.</td></tr>"

    if not ctx["active"]:
        findings_html = (
            "<div class='ok-box'><strong>All Clear on Inspected Surfaces:</strong> "
            "No confirmed or candidate bugs were triggered in the scanned files and reachable authorized endpoints. "
            "Review any items marked <code>NEEDS_VALIDATION</code> in the tables below.</div>"
        )
    else:
        cards = []
        for f in ctx["active"]:
            sc = sev_colors.get(f.severity, "#475569")
            stc = status_colors.get(f.status, "#475569")
            mapping = " / ".join(x for x in (f.cwe, f.owasp) if x) or "N/A"
            search_blob = f"{f.id} {f.title} {f.component} {f.location} {f.category} {f.cwe} {f.owasp}".lower()
            cards.append(
                f"<article class='finding-card' data-sev='{e(f.severity)}' data-status='{e(f.status)}' data-search='{e(search_blob)}'>"
                f"<header class='finding-hdr'>"
                f"<div><span class='pill' style='background:{sc}'>{e(f.severity)}</span> "
                f"<span class='pill' style='background:{stc}'>{e(f.status)}</span> "
                f"<span class='pill muted'>Confidence: {e(f.confidence)}</span></div>"
                f"<h3>[{e(f.id)}] {e(f.title)}</h3>"
                f"</header>"
                f"<dl class='meta-grid'>"
                f"<dt>Component</dt><dd><code>{e(f.component)}</code></dd>"
                f"<dt>Location</dt><dd><code>{e(f.location)}</code></dd>"
                f"<dt>CWE / OWASP</dt><dd>{e(mapping)}</dd>"
                f"<dt>Preconditions</dt><dd>{e(f.preconditions)}</dd>"
                f"<dt>What Is Wrong</dt><dd>{e(f.what_is_wrong)}</dd>"
                f"<dt>Why It Matters</dt><dd>{e(f.why_it_matters)}</dd>"
                f"<dt>Sanitized Evidence</dt><dd><code>{e(f.evidence)}</code></dd>"
                f"<dt>How To Fix</dt><dd>{e(f.how_to_improve)}</dd>"
                f"<dt>Retest Procedure</dt><dd>{e(f.retest or 'Re-run security_audit.py after fixing.')}</dd>"
                f"<dt>FP Considerations</dt><dd>{e(f.fp_notes)}</dd>"
                f"</dl></article>"
            )
        findings_html = "\n".join(cards)

    lock_rows = "".join(
        f"<tr data-status='{e(status)}'><td><strong>{num:02d}</strong></td><td>{e(label)}</td>"
        f"<td><span class='pill' style='background:{status_colors.get(status, '#475569')}'>{e(status)}</span></td>"
        f"<td><code>{e(ref)}</code></td></tr>"
        for num, label, status, ref in locks
    )
    check_rows = "".join(
        f"<tr data-status='{e(c.status)}'><td><code>{e(c.check_id)}</code></td><td>{e(c.applicability)}</td>"
        f"<td><span class='pill' style='background:{status_colors.get(c.status, '#475569')}'>{e(c.status)}</span></td>"
        f"<td>{e(c.summary)}</td></tr>"
        for c in checks
    )
    tool_rows = "".join(
        f"<tr><td><strong>{e(tool)}</strong></td>"
        f"<td><span class='pill' style='background:{'#64748b' if ver == 'not-installed' else '#15803d'}'>"
        f"{'Missing' if ver == 'not-installed' else 'Available'}</span></td>"
        f"<td><code>{e(ver)}</code></td></tr>"
        for tool, ver in toolchain.items()
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security &amp; QA Analytical Dashboard Report</title>
<style>
  :root {{ --bg:#f1f5f9; --card:#ffffff; --ink:#0f172a; --muted:#475569; --border:#e2e8f0; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); line-height:1.5; }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:24px; }}
  .hero {{ background:linear-gradient(135deg,#0f172a,#1e293b); color:#f8fafc; padding:26px 30px; border-radius:14px; margin-bottom:20px; }}
  .hero h1 {{ margin:0 0 8px; font-size:1.55rem; }}
  .hero p {{ margin:4px 0; color:#cbd5e1; font-size:0.9rem; }}
  .plain-banner {{ background:#eff6ff; border:1px solid #bfdbfe; color:#1e3a8a; border-radius:10px; padding:14px 18px; margin-bottom:20px; font-size:0.94rem; }}
  .kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(165px,1fr)); gap:14px; margin-bottom:20px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:15px; }}
  .kpi .lbl {{ font-size:0.75rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }}
  .kpi .val {{ font-size:1.7rem; font-weight:700; margin-top:4px; }}
  .kpi .sub {{ font-size:0.8rem; color:var(--muted); margin-top:2px; }}
  .grid-2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(330px,1fr)); gap:16px; margin-bottom:20px; }}
  .grid-3 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(290px,1fr)); gap:16px; margin-bottom:20px; }}
  section.panel {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:20px; }}
  h2 {{ margin:0 0 14px; font-size:1.12rem; border-bottom:1px solid var(--border); padding-bottom:8px; display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; }}
  .gauge-wrap {{ display:flex; align-items:center; gap:18px; flex-wrap:wrap; }}
  .seg-bar {{ display:flex; height:16px; border-radius:999px; overflow:hidden; background:#e2e8f0; margin:10px 0 14px; }}
  .table-wrap {{ overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.88rem; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ background:#f8fafc; font-weight:600; color:#334155; }}
  tbody tr:hover {{ background:#f8fafc; }}
  code {{ background:#f1f5f9; padding:2px 6px; border-radius:4px; font-size:0.84em; word-break:break-word; }}
  .pill {{ display:inline-block; color:#fff; padding:2px 9px; border-radius:999px; font-size:0.74rem; font-weight:600; white-space:nowrap; }}
  .pill.muted {{ background:#64748b; }}
  .bar-row {{ display:flex; align-items:center; gap:10px; margin:9px 0; font-size:0.86rem; }}
  .bar-lbl {{ width:78px; font-weight:600; }}
  .bar-track {{ flex:1; height:12px; background:#e2e8f0; border-radius:999px; overflow:hidden; }}
  .bar-fill {{ height:100%; border-radius:999px; }}
  .bar-val {{ width:78px; text-align:right; font-weight:600; font-variant-numeric:tabular-nums; }}
  .filter-bar {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; align-items:center; }}
  .filter-btn {{ border:1px solid var(--border); background:#f8fafc; color:var(--ink); padding:5px 11px; border-radius:999px; font-size:0.8rem; cursor:pointer; font-weight:600; }}
  .filter-btn.active {{ background:#0f172a; color:#fff; border-color:#0f172a; }}
  .search-inp {{ border:1px solid var(--border); border-radius:8px; padding:6px 10px; font-size:0.85rem; min-width:210px; }}
  .finding-card {{ border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:14px; background:#fcfcfd; }}
  .finding-hdr h3 {{ margin:8px 0 10px; font-size:1.0rem; }}
  .meta-grid {{ display:grid; grid-template-columns:180px 1fr; gap:6px 14px; margin:0; font-size:0.88rem; }}
  .meta-grid dt {{ font-weight:600; color:var(--muted); }}
  .meta-grid dd {{ margin:0; }}
  .ok-box {{ background:#f0fdf4; border:1px solid #bbf7d0; color:#166534; padding:14px; border-radius:8px; }}
  .disclaimer {{ font-size:0.84rem; color:var(--muted); margin:8px 0 0; }}
  .hidden {{ display:none !important; }}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <h1>Security &amp; QA Analytical Dashboard</h1>
    <p><strong>Target Repository:</strong> <code>{e(repo_root)}</code></p>
    <p><strong>Generated:</strong> {e(ctx['now'])} &nbsp;|&nbsp; <strong>Profile:</strong> {e(profile)} &nbsp;|&nbsp; <strong>Git Branch:</strong> {e(git_state.get('branch') or 'N/A')} (dirty={git_state.get('dirty_count', 0)}) &nbsp;|&nbsp; <strong>Bounded HTTP Requests:</strong> {requests_used} / {max_requests}</p>
  </header>

  <div class="plain-banner">
    <strong>Plain-English Summary:</strong> {e(score_explain)}
    Across applicable 18-Lock controls, <strong>{lock_counts['PASS']}</strong> passed, <strong>{lock_counts['FAIL']}</strong> failed, and <strong>{lock_counts['NEEDS_VALIDATION']}</strong> require runtime or optional scanner verification.
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="lbl">Security Score</div><div class="val" style="color:{score_col}">{ctx['security_score']}/100</div><div class="sub">Based on confirmed issues</div></div>
    <div class="kpi"><div class="lbl">Overall Risk</div><div class="val" style="color:{risk_col}">{e(ctx['overall_risk'])}</div><div class="sub">Worst confirmed severity</div></div>
    <div class="kpi"><div class="lbl">Confirmed Bugs</div><div class="val" style="color:#dc2626">{len(ctx['confirmed'])}</div><div class="sub">Verified code/runtime flaws</div></div>
    <div class="kpi"><div class="lbl">Needs Validation</div><div class="val" style="color:#d97706">{len(ctx['needs_val'])}</div><div class="sub">Candidate items to review</div></div>
    <div class="kpi"><div class="lbl">Applicable Locks Pass</div><div class="val" style="color:#15803d">{lock_pass_pct}%</div><div class="sub">{lock_counts['PASS']} of {applicable_locks} applicable</div></div>
    <div class="kpi"><div class="lbl">Files Scanned</div><div class="val" style="color:#0f172a">{len(discovery['files'])}</div><div class="sub">Rejected FPs: {len(ctx['rejected'])}</div></div>
  </div>

  <div class="grid-3">
    <section class="panel">
      <h2>Posture Gauge</h2>
      <div class="gauge-wrap">
        <svg width="112" height="112" viewBox="0 0 112 112" aria-label="Security Score Gauge">
          <circle cx="56" cy="56" r="44" fill="none" stroke="#e2e8f0" stroke-width="11"/>
          <circle cx="56" cy="56" r="44" fill="none" stroke="{score_col}" stroke-width="11"
                  stroke-dasharray="{dash} {circ}" stroke-linecap="round" transform="rotate(-90 56 56)"/>
          <text x="56" y="61" text-anchor="middle" font-size="20" font-weight="700" fill="#0f172a">{ctx['security_score']}</text>
        </svg>
        <div>
          <div style="font-weight:700;font-size:1.05rem;color:{risk_col}">Risk: {e(ctx['overall_risk'])}</div>
          <div class="disclaimer">100 = zero confirmed defects. Critical (-25), High (-15), Medium (-7), Low (-2).</div>
        </div>
      </div>
    </section>

    <section class="panel">
      <h2>Findings by Severity</h2>
      {''.join(sev_bars_html)}
    </section>

    <section class="panel">
      <h2>18-Lock Control Posture</h2>
      <div class="seg-bar">{''.join(lock_seg_bars)}</div>
      <div class="table-wrap">
        <table><thead><tr><th>Status</th><th>Locks</th><th>Share</th></tr></thead><tbody>{lock_summary_rows}</tbody></table>
      </div>
    </section>
  </div>

  <div class="grid-2">
    <section class="panel">
      <h2>Category &times; Severity Matrix</h2>
      <div class="table-wrap">
        <table><thead><tr><th>Category</th><th>Crit</th><th>High</th><th>Med</th><th>Low</th><th>Total</th></tr></thead><tbody>{cat_matrix_rows}</tbody></table>
      </div>
    </section>
    <section class="panel">
      <h2>OWASP Mapping Summary</h2>
      <div class="table-wrap">
        <table><thead><tr><th>OWASP Category</th><th>Findings</th></tr></thead><tbody>{owasp_rows}</tbody></table>
      </div>
    </section>
  </div>

  <section class="panel">
    <h2>Prioritized Action Plan (What To Do Next)</h2>
    <div class="table-wrap">
      <table><thead><tr><th>#</th><th>Priority</th><th>Area</th><th>Recommended Action</th></tr></thead><tbody>{tips_rows}</tbody></table>
    </div>
  </section>

  <section class="panel">
    <h2>Discovered Technology &amp; Attack-Surface Inventory</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Surface Layer</th><th>Detected Stack / Counts</th></tr></thead>
        <tbody>
          <tr><td><strong>Languages</strong></td><td>{e(ctx['langs'])}</td></tr>
          <tr><td><strong>Package Managers</strong></td><td>{e(', '.join(discovery['pkg_managers']) or 'UNKNOWN / NONE')}</td></tr>
          <tr><td><strong>Frameworks</strong></td><td>{e(', '.join(discovery['frameworks']) or 'UNKNOWN / NONE')}</td></tr>
          <tr><td><strong>Databases / ORMs</strong></td><td>{e(', '.join(discovery['databases']) or 'UNKNOWN / NONE')}</td></tr>
          <tr><td><strong>Queues / Caches</strong></td><td>{e(', '.join(discovery['queues_caches']) or 'NONE')}</td></tr>
          <tr><td><strong>Identity / Auth Libs</strong></td><td>{e(', '.join(discovery['identity_providers']) or 'NONE')}</td></tr>
          <tr><td><strong>AI / LLM SDKs</strong></td><td>{e(', '.join(discovery['ai_sdks']) or 'NONE')}</td></tr>
          <tr><td><strong>Containers / IaC / CI / Mobile</strong></td><td>{len(discovery['docker_files'])} Docker, {len(discovery['iac_files'])} IaC, {len(discovery['ci_files'])} CI workflow(s), {len(discovery['mobile_files'])} mobile artifact(s)</td></tr>
        </tbody>
      </table>
    </div>
  </section>

  <section class="panel" id="findings-panel">
    <h2>Detailed Findings</h2>
    <div class="filter-bar">
      <input class="search-inp" id="finding-search" type="search" placeholder="Search findings (ID, file, CWE)..." oninput="filterFindings()"/>
      <button class="filter-btn active" onclick="setFindingFilter('ALL', this)">All ({len(ctx['active'])})</button>
      <button class="filter-btn" onclick="setFindingFilter('CONFIRMED', this)">Confirmed ({len(ctx['confirmed'])})</button>
      <button class="filter-btn" onclick="setFindingFilter('NEEDS_VALIDATION', this)">Needs Validation ({len(ctx['needs_val'])})</button>
    </div>
    <div id="findings-list">{findings_html}</div>
  </section>

  <section class="panel">
    <h2>Baseline 18-Lock Checklist</h2>
    <div class="filter-bar">
      <button class="filter-btn active" onclick="filterTable('locks-tbl', 'ALL', this)">All ({len(locks)})</button>
      <button class="filter-btn" onclick="filterTable('locks-tbl', 'FAIL', this)">Fail ({lock_counts['FAIL']})</button>
      <button class="filter-btn" onclick="filterTable('locks-tbl', 'NEEDS_VALIDATION', this)">Needs Validation ({lock_counts['NEEDS_VALIDATION']})</button>
      <button class="filter-btn" onclick="filterTable('locks-tbl', 'PASS', this)">Pass ({lock_counts['PASS']})</button>
      <button class="filter-btn" onclick="filterTable('locks-tbl', 'NOT_APPLICABLE', this)">N/A ({lock_counts['NOT_APPLICABLE']})</button>
    </div>
    <div class="table-wrap">
      <table id="locks-tbl"><thead><tr><th>#</th><th>Control</th><th>Status</th><th>Reference</th></tr></thead><tbody>{lock_rows}</tbody></table>
    </div>
  </section>

  <section class="panel">
    <h2>Check Matrix &amp; Execution Status</h2>
    <div class="filter-bar">
      <button class="filter-btn active" onclick="filterTable('checks-tbl', 'ALL', this)">All ({len(checks)})</button>
      <button class="filter-btn" onclick="filterTable('checks-tbl', 'FAIL', this)">Fail ({chk_counts['FAIL']})</button>
      <button class="filter-btn" onclick="filterTable('checks-tbl', 'NEEDS_VALIDATION', this)">Needs Validation ({chk_counts['NEEDS_VALIDATION']})</button>
      <button class="filter-btn" onclick="filterTable('checks-tbl', 'PASS', this)">Pass ({chk_counts['PASS']})</button>
      <button class="filter-btn" onclick="filterTable('checks-tbl', 'NOT_APPLICABLE', this)">N/A ({chk_counts['NOT_APPLICABLE']})</button>
    </div>
    <div class="table-wrap">
      <table id="checks-tbl"><thead><tr><th>Check ID</th><th>Applicability</th><th>Status</th><th>Summary</th></tr></thead><tbody>{check_rows}</tbody></table>
    </div>
  </section>

  <section class="panel">
    <h2>Toolchain Availability &amp; Safety Guardrails</h2>
    <div class="table-wrap">
      <table><thead><tr><th>Tool</th><th>Availability</th><th>Detected Version / Status</th></tr></thead><tbody>{tool_rows}</tbody></table>
    </div>
    <p class="disclaimer"><strong>Enforced Safety Controls:</strong> Local loopback default, DNS/SSRF private/metadata IP blocker, HTTPS downgrade protection, zero DoS/load tests, zero destructive DB operations, and SHA-256 secret redaction.</p>
    <p class="disclaimer"><strong>Disclaimer:</strong> This automated assessment covers only inspected surfaces and local/authorized endpoints. It does not certify that the application is fully secure.</p>
  </section>
</div>
<script>
let currentFindingStatus = 'ALL';
function setFindingFilter(status, btn) {{
  currentFindingStatus = status;
  btn.parentElement.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  filterFindings();
}}
function filterFindings() {{
  const q = (document.getElementById('finding-search').value || '').toLowerCase().trim();
  document.querySelectorAll('#findings-list .finding-card').forEach(card => {{
    const st = card.getAttribute('data-status');
    const txt = card.getAttribute('data-search') || '';
    const okStatus = currentFindingStatus === 'ALL' || st === currentFindingStatus;
    const okSearch = !q || txt.includes(q);
    card.classList.toggle('hidden', !(okStatus && okSearch));
  }});
}}
function filterTable(tblId, status, btn) {{
  btn.parentElement.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#' + tblId + ' tbody tr').forEach(tr => {{
    const st = tr.getAttribute('data-status');
    tr.classList.toggle('hidden', !(status === 'ALL' || st === status));
  }});
}}
</script>
</body>
</html>
"""


def render_pdf_report(
    pdf_path: Path,
    repo_root: Path,
    profile: str,
    discovery: Dict[str, Any],
    git_state: Dict[str, Any],
    toolchain: Dict[str, str],
    findings: List[Finding],
    checks: List[CheckStatus],
    tips: List[ImprovementTip],
    locks: List[Tuple[int, str, str, str]],
    requests_used: int,
    max_requests: int,
) -> None:
    """Generate a structured A4 PDF security audit report using ReportLab."""
    try:
        from xml.sax.saxutils import escape as xml_escape
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("PDF export requires 'reportlab' to be installed in the active Python environment.") from exc

    ctx = _build_report_context(
        repo_root, profile, discovery, git_state, toolchain,
        findings, checks, tips, locks, requests_used, max_requests,
    )
    px = lambda v: xml_escape(str(v))

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("AuditTitle", parent=styles["Title"], fontSize=20, leading=24, textColor=colors.HexColor("#0f172a"))
    h1_style = ParagraphStyle("AuditH1", parent=styles["Heading1"], fontSize=13, leading=16, spaceBefore=10, spaceAfter=6, textColor=colors.HexColor("#0f172a"))
    h2_style = ParagraphStyle("AuditH2", parent=styles["Heading2"], fontSize=10.5, leading=13, spaceBefore=8, spaceAfter=4, textColor=colors.HexColor("#1e293b"))
    body_style = ParagraphStyle("AuditBody", parent=styles["Normal"], fontSize=8.8, leading=12, textColor=colors.HexColor("#1e293b"))
    small_style = ParagraphStyle("AuditSmall", parent=styles["Normal"], fontSize=8.0, leading=10.5, textColor=colors.HexColor("#334155"))

    def _draw_chrome(canvas_obj: Any, doc_obj: Any) -> None:
        canvas_obj.saveState()
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.setFillColor(colors.HexColor("#64748b"))
        canvas_obj.drawString(18 * mm, 285 * mm, "Authorized Security & QA Assessment Report")
        canvas_obj.drawRightString(192 * mm, 285 * mm, f"Profile: {profile} | {ctx['now']}")
        canvas_obj.drawString(18 * mm, 12 * mm, "Confidential - Sanitized & Redacted Evidence Only")
        canvas_obj.drawRightString(192 * mm, 12 * mm, f"Page {doc_obj.page}")
        canvas_obj.restoreState()

    def _make_table(rows: List[List[Any]], col_widths: List[float], header_bg: str = "#0f172a") -> Table:
        tbl = Table(rows, colWidths=col_widths, repeatRows=1)
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(header_bg)),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        return tbl

    story: List[Any] = []
    # Cover / Header Block
    story.append(Spacer(1, 18 * mm))
    story.append(Paragraph("Consolidated Security &amp; QA Assessment Report", title_style))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(f"<b>Target Repository:</b> {px(repo_root)}", body_style))
    story.append(Paragraph(f"<b>Generated At:</b> {px(ctx['now'])} &nbsp;|&nbsp; <b>Profile:</b> {px(profile)}", body_style))
    story.append(Paragraph(f"<b>Git State:</b> branch={px(git_state.get('branch') or 'N/A')}, dirty={git_state.get('dirty_count', 0)}", body_style))
    story.append(Paragraph(f"<b>Bounded HTTP Requests:</b> {requests_used} / {max_requests} (local/authorized scope only)", body_style))
    story.append(Spacer(1, 6 * mm))

    # Executive Summary & Vulnerability Summary Table
    story.append(Paragraph("1. Executive Summary", h1_style))
    summary_rows = [
        [Paragraph("<b>Metric</b>", small_style), Paragraph("<b>Value</b>", small_style)],
        ["Security Score", f"{ctx['security_score']} / 100"],
        ["Overall Risk Rating", ctx["overall_risk"]],
        ["Confirmed Findings", str(len(ctx["confirmed"]))],
        ["Needs Validation", str(len(ctx["needs_val"]))],
        ["Rejected (False Positives)", str(len(ctx["rejected"]))],
    ]
    story.append(_make_table(summary_rows, [70 * mm, 100 * mm]))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(
        "<b>Disclaimer:</b> This automated assessment covers only inspected surfaces and local/authorized endpoints. "
        "It does not certify the application is fully secure.",
        small_style,
    ))

    # Scope, Methodology & Technology Stack
    story.append(Paragraph("2. Scope, Methodology &amp; Technology Stack", h1_style))
    stack_rows = [
        [Paragraph("<b>Layer</b>", small_style), Paragraph("<b>Detected Details</b>", small_style)],
        ["Languages", Paragraph(px(ctx["langs"]), small_style)],
        ["Package Managers", Paragraph(px(", ".join(discovery["pkg_managers"]) or "UNKNOWN / NONE"), small_style)],
        ["Frameworks", Paragraph(px(", ".join(discovery["frameworks"]) or "UNKNOWN / NONE"), small_style)],
        ["Databases / ORMs", Paragraph(px(", ".join(discovery["databases"]) or "UNKNOWN / NONE"), small_style)],
        ["Queues / Caches", Paragraph(px(", ".join(discovery["queues_caches"]) or "NONE"), small_style)],
        ["Identity / Auth Libs", Paragraph(px(", ".join(discovery["identity_providers"]) or "NONE"), small_style)],
        ["AI/LLM SDKs", Paragraph(px(", ".join(discovery["ai_sdks"]) or "NONE"), small_style)],
        ["Containers / IaC / CI", f"{len(discovery['docker_files'])} Docker, {len(discovery['iac_files'])} IaC, {len(discovery['ci_files'])} CI"],
        ["Mobile Artifacts", f"{len(discovery['mobile_files'])} detected"],
    ]
    story.append(_make_table(stack_rows, [45 * mm, 125 * mm]))

    # Severity Breakdown
    story.append(Paragraph("3. Vulnerability Summary by Severity", h1_style))
    sev_rows: List[List[Any]] = [[Paragraph("<b>Severity</b>", small_style), Paragraph("<b>Active Findings</b>", small_style)]]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        sev_rows.append([sev, str(ctx["sev_counts"][sev])])
    story.append(_make_table(sev_rows, [70 * mm, 100 * mm]))

    # Prioritized Improvements
    story.append(Paragraph("4. Prioritized Improvements", h1_style))
    for idx, tip in enumerate(tips, start=1):
        story.append(Paragraph(f"{idx}. <b>[{px(tip.priority)}]</b> ({px(tip.area)}): {px(tip.recommendation)}", body_style))

    # Findings Grouped by Severity
    story.append(PageBreak())
    story.append(Paragraph("5. Detailed Findings by Severity", h1_style))
    if not ctx["active"]:
        story.append(Paragraph("No confirmed or candidate bugs were triggered in the inspected files and authorized endpoints.", body_style))
    else:
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            group = [f for f in ctx["active"] if f.severity == sev]
            if not group:
                continue
            story.append(Paragraph(f"{sev} Findings ({len(group)})", h2_style))
            for f in group:
                mapping = " / ".join(x for x in (f.cwe, f.owasp) if x) or "N/A"
                story.append(Paragraph(f"<b>[{px(f.id)}] {px(f.title)}</b> ({px(f.status)}, Confidence: {px(f.confidence)})", body_style))
                story.append(Paragraph(f"<b>Location:</b> {px(f.location)} &nbsp;|&nbsp; <b>CWE/OWASP:</b> {px(mapping)}", small_style))
                story.append(Paragraph(f"<b>Root Cause:</b> {px(f.what_is_wrong)}", small_style))
                story.append(Paragraph(f"<b>Impact:</b> {px(f.why_it_matters)}", small_style))
                story.append(Paragraph(f"<b>Evidence:</b> {px(f.evidence)}", small_style))
                story.append(Paragraph(f"<b>Remediation:</b> {px(f.how_to_improve)}", small_style))
                story.append(Paragraph(f"<b>Retest:</b> {px(f.retest or 'Re-run security_audit.py after fixing.')}", small_style))
                story.append(Spacer(1, 3 * mm))

    # 18-Lock Checklist
    story.append(Paragraph("6. Baseline 18-Lock Checklist", h1_style))
    lock_rows: List[List[Any]] = [[
        Paragraph("<b>#</b>", small_style), Paragraph("<b>Control</b>", small_style),
        Paragraph("<b>Status</b>", small_style), Paragraph("<b>Reference</b>", small_style),
    ]]
    for num, label, status, ref in locks:
        lock_rows.append([str(num), Paragraph(px(label), small_style), status, Paragraph(px(ref), small_style)])
    story.append(_make_table(lock_rows, [12 * mm, 55 * mm, 36 * mm, 67 * mm]))

    # Check Matrix
    story.append(Paragraph("7. Check Matrix &amp; Unresolved Items", h1_style))
    chk_rows: List[List[Any]] = [[
        Paragraph("<b>Check ID</b>", small_style), Paragraph("<b>Scope</b>", small_style),
        Paragraph("<b>Status</b>", small_style), Paragraph("<b>Summary</b>", small_style),
    ]]
    for c in checks:
        chk_rows.append([Paragraph(px(c.check_id), small_style), c.applicability, c.status, Paragraph(px(c.summary), small_style)])
    story.append(_make_table(chk_rows, [38 * mm, 26 * mm, 32 * mm, 74 * mm]))

    # Toolchain & Limitations
    story.append(Paragraph("8. Toolchain, Limitations &amp; Final Assessment", h1_style))
    for tool, ver in toolchain.items():
        story.append(Paragraph(f"<b>{px(tool)}:</b> {px(ver)}", small_style))
    story.append(Spacer(1, 3 * mm))
    story.append(Paragraph(
        "<b>Enforced Safety Controls:</b> Local loopback default, DNS/SSRF private/metadata IP blocker, "
        "HTTPS downgrade block, zero DoS/load tests, zero destructive DB operations, and SHA-256 secret redaction.",
        small_style,
    ))
    story.append(Paragraph(
        "<b>Scan Limitations:</b> Static AST/pattern checks cannot verify cross-module runtime dataflow or business logic; "
        "items marked NEEDS_VALIDATION require an active authorized target or optional scanners.",
        small_style,
    ))

    doc = SimpleDocTemplate(
        str(pdf_path), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
        title="Consolidated Security & QA Assessment Report",
    )
    doc.build(story, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def resolve_default_repo() -> Path:
    here = Path(__file__).resolve().parent
    parent = here.parent
    markers = (".git", "package.json", "requirements.txt", "pyproject.toml", "go.mod", "frontend", "backend", "src", "app")
    if here.name == "test-script" and any((parent / m).exists() for m in markers):
        return parent
    return Path.cwd()


def _parse_formats(raw_formats: str) -> List[str]:
    valid = {"md", "markdown", "html", "pdf", "all"}
    chosen: List[str] = []
    for part in raw_formats.split(","):
        tok = part.strip().lower()
        if not tok:
            continue
        if tok not in valid:
            raise ValueError(f"Unsupported format '{tok}'; expected md, html, pdf, or all")
        if tok == "all":
            for fmt in ("md", "html", "pdf"):
                if fmt not in chosen:
                    chosen.append(fmt)
        else:
            norm = "md" if tok == "markdown" else tok
            if norm not in chosen:
                chosen.append(norm)
    return chosen or ["md"]


def run_audit(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Advanced Python Security & End-to-End QA Auditor (md/html/pdf + console output).")
    parser.add_argument("--repo", default=None, help="Target repository root (auto-detects parent repo if placed in /test-script)")
    parser.add_argument("--profile", choices=["quick", "standard", "deep"], default="standard", help="Assessment profile")
    parser.add_argument("--target", action="append", default=[], help="Local/authorized HTTP URL to probe (e.g. http://127.0.0.1:3000)")
    parser.add_argument("--admin-path", default=None, help="Optional local admin route path to verify unauthenticated denial (e.g. /api/admin/users)")
    parser.add_argument("--targets-config", default=None, help="Optional JSON file with authorized remoteAllowlist")
    parser.add_argument("--run-existing-tests", action="store_true", help="Also run safe existing test/lint scripts in target repo")
    parser.add_argument("--out", default="REPORT.md", help="Base report path (default: REPORT.md; sibling .html/.pdf derived automatically)")
    parser.add_argument("--formats", default="md", help="Comma-separated report formats: md,html,pdf,all (default: md)")
    parser.add_argument("--no-file", action="store_true", help="Console output only without writing report files")
    parser.add_argument("--fail-on", choices=["none", "critical", "high", "any"], default="high", help="Exit 1 threshold for confirmed findings")
    args = parser.parse_args(argv)

    try:
        formats = _parse_formats(args.formats)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    repo_root = Path(args.repo).resolve() if args.repo else resolve_default_repo().resolve()
    if not repo_root.exists():
        print(f"[ERROR] Repository path does not exist: {repo_root}", file=sys.stderr)
        return 2

    allowlist_cfg = None
    if args.targets_config:
        try:
            allowlist_cfg = json.loads(Path(args.targets_config).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[BLOCKED] Invalid targets config: {exc}", file=sys.stderr)
            return 3

    targets = list(args.target)
    if not targets and allowlist_cfg:
        cfg_locals = [
            str(item.get("url"))
            for item in (allowlist_cfg.get("localTargets") or [])
            if isinstance(item, dict) and item.get("url")
        ]
        if cfg_locals:
            targets = cfg_locals
    if not targets:
        targets = ["http://127.0.0.1:3000", "http://127.0.0.1:8000"]

    if args.target or (allowlist_cfg and targets):
        for t in targets:
            ok, _, reason = validate_target_url(t, allowlist_cfg)
            if not ok and args.target:
                print(f"[PREFLIGHT BLOCKED] Target '{t}' rejected: {reason}", file=sys.stderr)
                return 3

    admin_path = args.admin_path
    if not admin_path and allowlist_cfg:
        syn_auth = allowlist_cfg.get("syntheticAuth") or {}
        if syn_auth.get("enabled") is True and syn_auth.get("adminPath"):
            admin_path = str(syn_auth["adminPath"])

    p_cfg = PROFILE_CONFIGS[args.profile]
    deadline = time.monotonic() + p_cfg["global_timeout_s"]
    budget = [p_cfg["max_requests"]]

    toolchain = detect_toolchain()
    git_state = inspect_git_state(repo_root)
    discovery = discover_repo(repo_root, Path(__file__))

    raw_findings: List[Finding] = []
    checks: List[CheckStatus] = []

    f1, c1 = audit_secrets_and_env(repo_root, discovery)
    raw_findings.extend(f1); checks.extend(c1)

    if time.monotonic() < deadline:
        f2, c2 = audit_code_ai_mobile(repo_root, discovery)
        raw_findings.extend(f2); checks.extend(c2)

    if time.monotonic() < deadline:
        f3, c3 = audit_deps_iac_waf(repo_root, discovery, args.profile, args.run_existing_tests)
        raw_findings.extend(f3); checks.extend(c3)

    if time.monotonic() < deadline:
        f4, c4 = audit_runtime_http_tls_ratelimit(targets, allowlist_cfg, budget, admin_path=admin_path)
        raw_findings.extend(f4); checks.extend(c4)

    verified = verify_and_dedupe_findings(raw_findings, repo_root)
    tips = build_improvements(verified, checks, discovery, toolchain)
    reqs_used = p_cfg["max_requests"] - budget[0]

    saved_paths: List[Path] = []
    if not args.no_file:
        out_p = Path(args.out)
        base_path = out_p if out_p.is_absolute() else (Path.cwd() / out_p)
        base_path.parent.mkdir(parents=True, exist_ok=True)
        for fmt in formats:
            if fmt == "md":
                saved_paths.append(base_path if base_path.suffix.lower() == ".md" else base_path.with_suffix(".md"))
            elif fmt == "html":
                saved_paths.append(base_path.with_suffix(".html"))
            elif fmt == "pdf":
                saved_paths.append(base_path.with_suffix(".pdf"))

    locks = compute_18_locks(
        checks, verified,
        report_written=(not args.no_file),
        report_labels=[p.name for p in saved_paths],
    )

    actual_saved: List[Path] = []
    if not args.no_file:
        def _write_one(fmt: str, dest: Path) -> None:
            if fmt == "md":
                dest.write_text(
                    render_single_markdown_report(
                        repo_root, args.profile, discovery, git_state, toolchain,
                        verified, checks, tips, locks, reqs_used, p_cfg["max_requests"],
                    ),
                    encoding="utf-8",
                )
            elif fmt == "html":
                dest.write_text(
                    render_html_report(
                        repo_root, args.profile, discovery, git_state, toolchain,
                        verified, checks, tips, locks, reqs_used, p_cfg["max_requests"],
                    ),
                    encoding="utf-8",
                )
            elif fmt == "pdf":
                render_pdf_report(
                    dest, repo_root, args.profile, discovery, git_state, toolchain,
                    verified, checks, tips, locks, reqs_used, p_cfg["max_requests"],
                )

        ts_suffix = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        for fmt, target_path in zip(formats, saved_paths):
            try:
                _write_one(fmt, target_path)
                actual_saved.append(target_path)
            except PermissionError:
                fallback = target_path.with_name(f"{target_path.stem}_{ts_suffix}{target_path.suffix}")
                try:
                    _write_one(fmt, fallback)
                    actual_saved.append(fallback)
                    print(f"[WARN] '{target_path}' is locked by another process; saved to '{fallback}' instead.", file=sys.stderr)
                except (RuntimeError, OSError) as exc:
                    print(f"[ERROR] Failed to write {fmt.upper()} report '{fallback}': {exc}", file=sys.stderr)
                    return 2
            except (RuntimeError, OSError) as exc:
                print(f"[ERROR] Failed to write {fmt.upper()} report '{target_path}': {exc}", file=sys.stderr)
                return 2

    use_color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    print_console_report(
        repo_root, args.profile, discovery, verified, tips, locks,
        reqs_used, use_color, report_paths=actual_saved,
    )

    confirmed = [f for f in verified if f.status == "CONFIRMED"]
    if args.fail_on == "critical" and any(f.severity == "CRITICAL" for f in confirmed):
        return 1
    if args.fail_on == "high" and any(f.severity in ("CRITICAL", "HIGH") for f in confirmed):
        return 1
    if args.fail_on == "any" and confirmed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run_audit())
