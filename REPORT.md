# Consolidated Security & QA Assessment Report

## 1. Executive Summary
- **Generated At**: 2026-12-09 07:07:28 UTC
- **Target Repository**: `C:\Users\shrey\OneDrive\MY FOLDER\ViTric\StudyON`
- **Profile**: `deep`
- **Git State**: branch=`shreyash`, pre-existing dirty entries=1 (preserved untouched)
- **Findings**: **43 Confirmed**, **10 Needs Validation**, **0 Rejected**
- **Bounded HTTP Requests**: 1 / 200 (local/authorized scope only)
- **Security Disclaimer**: This automated assessment covers only inspected surfaces and local/authorized endpoints. It does **not** certify the application is "fully secure."

## 2. Discovered Architecture & Threat-Model Summary
- **Languages**: TypeScript (149), TypeScript/React (103), JavaScript (4), Python (2)
- **Package Managers**: npm
- **Frameworks**: express, react
- **Databases / ORMs**: mongoose
- **Queues / Caches**: ioredis
- **Identity / Auth Libs**: jsonwebtoken
- **AI/LLM SDKs**: NONE
- **Containers / IaC / CI**: 0 Docker, 0 IaC, 0 CI workflow(s)
- **Mobile Artifacts**: 0 detected
- **Trust Boundaries**: (1) Untrusted Client -> Edge/CORS/Headers -> API; (2) AuthN/AuthZ -> Business Logic & DB Ownership; (3) Server -> Outbound URLs/SSRF/LLM Tools; (4) Source Control & CI Secrets.

## 3. Prioritized Improvements (Top Actions)
1. **[HIGH]** (`backend/.env:6`): Move secret to server-side environment/secret management and rotate/revoke the credential.
2. **[HIGH]** (`frontend/src/features/scholar/components/common/ScholarApplicationStatusView.tsx:501`): Move secret to server-side environment/secret management and rotate/revoke the credential.
3. **[HIGH]** (`backend/src/controllers/auth.controllers.ts:856`): Explicitly pick allowlisted fields and derive `userId`/`tenantId` from verified session/JWT context.
4. **[HIGH]** (`backend/src/services/token.service.ts:94`): Use `jwt.verify()` with explicit non-`none` algorithms, `issuer`, and `audience`.
5. **[HIGH]** (`backend/src/templates/email.template.ts:921`): Use safe framework text binding or sanitize strictly with DOMPurify.
6. **[INFO]** (`Runtime Target`): Start your local dev server and pass `--target http://127.0.0.1:<port>` to verify live CSP, HSTS, CORS, and rate-limit headers.
7. **[INFO]** (`Optional Scanners`): Install semgrep, trivy, osv-scanner, pip-audit for deeper cross-file taint and CVE scanning.

## 4. Bugs & Security Findings Detail

### [SEC-DB-URI-1] Potential Database URI with Embedded Credentials exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: backend/.env
- File and line / endpoint: backend/.env:6
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-DB-URI` matched at `backend/.env:6` (`sha256-6c56d9e11743`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 6 matched `SEC-DB-URI` (Database URI with Embedded Credentials). Redacted fingerprint: `sha256-6c56d9e11743`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `backend/.env:6` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-2] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/common/ScholarApplicationStatusView.tsx
- File and line / endpoint: frontend/src/features/scholar/components/common/ScholarApplicationStatusView.tsx:501
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/common/ScholarApplicationStatusView.tsx:501` (`sha256-1921e67f85f2`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 501 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-1921e67f85f2`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/common/ScholarApplicationStatusView.tsx:501` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-3] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/common/ScholarCombobox.tsx
- File and line / endpoint: frontend/src/features/scholar/components/common/ScholarCombobox.tsx:159
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/common/ScholarCombobox.tsx:159` (`sha256-644bedc1c44a`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 159 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-644bedc1c44a`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/common/ScholarCombobox.tsx:159` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-4] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:887
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:887` (`sha256-ed82441a25bc`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 887 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-ed82441a25bc`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:887` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-5] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:891
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:891` (`sha256-01c4f0703ed6`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 891 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-01c4f0703ed6`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:891` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-6] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:892
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:892` (`sha256-8c55004505c9`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 892 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-8c55004505c9`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:892` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-7] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1331
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1331` (`sha256-20f43adadf78`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1331 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-20f43adadf78`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1331` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-8] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1522
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1522` (`sha256-20f43adadf78`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1522 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-20f43adadf78`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1522` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-9] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1552
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1552` (`sha256-77bcf48136f6`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1552 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-77bcf48136f6`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step4AcademicRecord.tsx:1552` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-10] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:30
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:30` (`sha256-f62eeb8f1274`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 30 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-f62eeb8f1274`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:30` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-11] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:31
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:31` (`sha256-274636db4227`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 31 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-274636db4227`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:31` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-12] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:32
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:32` (`sha256-02b16941891f`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 32 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-02b16941891f`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:32` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-13] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:216
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:216` (`sha256-f62eeb8f1274`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 216 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-f62eeb8f1274`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:216` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-14] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:217
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:217` (`sha256-274636db4227`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 217 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-274636db4227`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:217` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-15] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:218
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:218` (`sha256-02b16941891f`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 218 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-02b16941891f`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:218` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-16] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:305
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:305` (`sha256-1a3510e141fd`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 305 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-1a3510e141fd`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step5SponsorshipNeeds.tsx:305` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-17] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step6DocumentVault.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step6DocumentVault.tsx:652
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step6DocumentVault.tsx:652` (`sha256-0c9f6ae0f363`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 652 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-0c9f6ae0f363`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step6DocumentVault.tsx:652` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-18] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:327
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:327` (`sha256-49f1df970c71`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 327 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-49f1df970c71`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:327` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-19] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:356
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:356` (`sha256-49f1df970c71`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 356 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-49f1df970c71`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:356` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-20] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:376
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:376` (`sha256-49f1df970c71`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 376 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-49f1df970c71`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:376` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-21] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx
- File and line / endpoint: frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:392
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:392` (`sha256-49f1df970c71`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 392 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-49f1df970c71`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/features/scholar/components/steps/Step7ReviewSection.tsx:392` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-22] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:837
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:837` (`sha256-0c9f6ae0f363`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 837 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-0c9f6ae0f363`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:837` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-23] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1056
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1056` (`sha256-49f1df970c71`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1056 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-49f1df970c71`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1056` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-24] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1063
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1063` (`sha256-49f1df970c71`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1063 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-49f1df970c71`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1063` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-25] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1068
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1068` (`sha256-49f1df970c71`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1068 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-49f1df970c71`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1068` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-26] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1082
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1082` (`sha256-141e033d7841`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1082 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-141e033d7841`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1082` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-27] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1093
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1093` (`sha256-0df44a0ab9dc`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1093 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-0df44a0ab9dc`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1093` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-28] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1400
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1400` (`sha256-644bedc1c44a`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1400 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-644bedc1c44a`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1400` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-29] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1805
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1805` (`sha256-20f43adadf78`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1805 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-20f43adadf78`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1805` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-30] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:1845
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:1845` (`sha256-20f43adadf78`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 1845 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-20f43adadf78`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:1845` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-31] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2163
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2163` (`sha256-77bcf48136f6`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2163 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-77bcf48136f6`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2163` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-32] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2210
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2210` (`sha256-ed82441a25bc`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2210 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-ed82441a25bc`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2210` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-33] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2233
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2233` (`sha256-01c4f0703ed6`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2233 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-01c4f0703ed6`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2233` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-34] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2240
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2240` (`sha256-8c55004505c9`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2240 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-8c55004505c9`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2240` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-35] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2256
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2256` (`sha256-f62eeb8f1274`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2256 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-f62eeb8f1274`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2256` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-36] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2263
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2263` (`sha256-274636db4227`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2263 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-274636db4227`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2263` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-37] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2270
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2270` (`sha256-02b16941891f`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2270 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-02b16941891f`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2270` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-38] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2277
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2277` (`sha256-1a3510e141fd`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2277 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-1a3510e141fd`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2277` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-39] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2329
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2329` (`sha256-1a3510e141fd`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2329 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-1a3510e141fd`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2329` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [SEC-OPENAI-KEY-40] Potential OpenAI / AI API Key exposed in source
- Status: CONFIRMED
- Severity: HIGH
- Confidence: HIGH
- CWE / OWASP mapping: CWE-798 / A07:2021 Auth Failures
- Affected component: frontend/src/styles/scholar.css
- File and line / endpoint: frontend/src/styles/scholar.css:2353
- Preconditions: Read access to repository source.
- Evidence: Pattern `SEC-OPENAI-KEY` matched at `frontend/src/styles/scholar.css:2353` (`sha256-1921e67f85f2`).
- Security impact: Exposed secrets enable unauthorized access to external APIs, cloud accounts, or signing keys.
- Root cause: Line 2353 matched `SEC-OPENAI-KEY` (OpenAI / AI API Key). Redacted fingerprint: `sha256-1921e67f85f2`.
- Minimal remediation: Move secret to server-side environment/secret management and rotate/revoke the credential.
- Retest procedure: Remove secret from `frontend/src/styles/scholar.css:2353` and re-run.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [API-MASS-ASSIGN-TENANT-1] Potential Mass Assignment or client-trusted role/tenant field
- Status: NEEDS_VALIDATION
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-915 / A01:2021 Broken Access Control
- Affected component: backend/src/controllers/auth.controllers.ts
- File and line / endpoint: backend/src/controllers/auth.controllers.ts:856
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `API-MASS-ASSIGN-TENANT` matched at `backend/src/controllers/auth.controllers.ts:856`.
- Security impact: Users can escalate privileges (`role: 'admin'`) or pivot into another tenant.
- Root cause: Raw `req.body` passed to ORM create/update, or `role`/`tenantId` read directly from client body.
- Minimal remediation: Explicitly pick allowlisted fields and derive `userId`/`tenantId` from verified session/JWT context.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [AUTH-JWT-UNVERIFIED-JS-3] JWT decoded without signature verification or `none` algorithm allowed
- Status: NEEDS_VALIDATION
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-347 / A07:2021 Auth Failures
- Affected component: backend/src/services/token.service.ts
- File and line / endpoint: backend/src/services/token.service.ts:94
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `AUTH-JWT-UNVERIFIED-JS` matched at `backend/src/services/token.service.ts:94`.
- Security impact: Allows trivial token forgery.
- Root cause: `jwt.decode()` or `algorithms: ['none']` skips cryptographic signature checks.
- Minimal remediation: Use `jwt.verify()` with explicit non-`none` algorithms, `issuer`, and `audience`.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [FE-XSS-SINK-4] Unsafe HTML/DOM injection sink (potential XSS)
- Status: NEEDS_VALIDATION
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-79 / A03:2021 Injection
- Affected component: backend/src/templates/email.template.ts
- File and line / endpoint: backend/src/templates/email.template.ts:921
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `FE-XSS-SINK` matched at `backend/src/templates/email.template.ts:921`.
- Security impact: Untrusted data reaching DOM sinks allows Cross-Site Scripting (XSS).
- Root cause: Direct raw HTML insertion bypasses framework auto-escaping.
- Minimal remediation: Use safe framework text binding or sanitize strictly with DOMPurify.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [FE-XSS-SINK-5] Unsafe HTML/DOM injection sink (potential XSS)
- Status: NEEDS_VALIDATION
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-79 / A03:2021 Injection
- Affected component: backend/src/templates/email.template.ts
- File and line / endpoint: backend/src/templates/email.template.ts:924
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `FE-XSS-SINK` matched at `backend/src/templates/email.template.ts:924`.
- Security impact: Untrusted data reaching DOM sinks allows Cross-Site Scripting (XSS).
- Root cause: Direct raw HTML insertion bypasses framework auto-escaping.
- Minimal remediation: Use safe framework text binding or sanitize strictly with DOMPurify.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [API-CORS-WILDCARD-6] Overly permissive CORS origin policy (`*` or reflected `origin: true`)
- Status: NEEDS_VALIDATION
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-942 / A05:2021 Security Misconfiguration
- Affected component: test-script/security_audit.py
- File and line / endpoint: test-script/security_audit.py:797
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `API-CORS-WILDCARD` matched at `test-script/security_audit.py:797`.
- Security impact: Paired with credentials, untrusted sites can read authenticated API responses.
- Root cause: CORS permits wildcard `*` or arbitrary reflected origins.
- Minimal remediation: Restrict CORS `origin` to an explicit trusted-origin allowlist.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [API-MASS-ASSIGN-TENANT-9] Potential Mass Assignment or client-trusted role/tenant field
- Status: NEEDS_VALIDATION
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-915 / A01:2021 Broken Access Control
- Affected component: test-script/tests/test_security_audit.py
- File and line / endpoint: test-script/tests/test_security_audit.py:62
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `API-MASS-ASSIGN-TENANT` matched at `test-script/tests/test_security_audit.py:62`.
- Security impact: Users can escalate privileges (`role: 'admin'`) or pivot into another tenant.
- Root cause: Raw `req.body` passed to ORM create/update, or `role`/`tenantId` read directly from client body.
- Minimal remediation: Explicitly pick allowlisted fields and derive `userId`/`tenantId` from verified session/JWT context.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [GIT-HIST-1] Historical OpenAI / AI API Key in commit `9a644e3`
- Status: CONFIRMED
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-798
- Affected component: Git History
- File and line / endpoint: commit 9a644e3 (frontend/src/features/scholar/components/common/ScholarApplicationStatusView.tsx)
- Preconditions: Git history access.
- Evidence: Matched `SEC-OPENAI-KEY` in `frontend/src/features/scholar/components/common/ScholarApplicationStatusView.tsx` (`sha256-1921e67f85f2`). Raw value withheld.
- Security impact: Committed secrets remain recoverable in Git history.
- Root cause: Historical commit `9a644e3` added `SEC-OPENAI-KEY` match.
- Minimal remediation: Rotate/revoke credential immediately; coordinate authorized `git filter-repo` cleanup.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [GIT-HIST-2] Historical OpenAI / AI API Key in commit `9a644e3`
- Status: CONFIRMED
- Severity: HIGH
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-798
- Affected component: Git History
- File and line / endpoint: commit 9a644e3 (frontend/src/styles/scholar.css)
- Preconditions: Git history access.
- Evidence: Matched `SEC-OPENAI-KEY` in `frontend/src/styles/scholar.css` (`sha256-1921e67f85f2`). Raw value withheld.
- Security impact: Committed secrets remain recoverable in Git history.
- Root cause: Historical commit `9a644e3` added `SEC-OPENAI-KEY` match.
- Minimal remediation: Rotate/revoke credential immediately; coordinate authorized `git filter-repo` cleanup.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [ENV-GITIGNORE-1] Missing explicit `.env` exclusion in `.gitignore`
- Status: CONFIRMED
- Severity: MEDIUM
- Confidence: HIGH
- CWE / OWASP mapping: CWE-200 / A05:2021 Security Misconfiguration
- Affected component: Repository Config
- File and line / endpoint: (missing .gitignore)
- Preconditions: Developer creates local `.env` and runs `git add`.
- Evidence: No `.env` ignore pattern found in `.gitignore`.
- Security impact: Local secrets may be accidentally committed into Git.
- Root cause: `.gitignore` lacks an explicit `.env` ignore rule.
- Minimal remediation: Add `.env`, `.env.*`, and `!.env.example` to `.gitignore`.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [API-DEBUG-STACK-2] Potential stack trace leakage in API response
- Status: NEEDS_VALIDATION
- Severity: MEDIUM
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-209 / A05:2021 Security Misconfiguration
- Affected component: backend/src/middlewares/error.middleware.ts
- File and line / endpoint: backend/src/middlewares/error.middleware.ts:109
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `API-DEBUG-STACK` matched at `backend/src/middlewares/error.middleware.ts:109`.
- Security impact: Exposes internal file paths, framework versions, and query details.
- Root cause: Error stack/traceback referenced near response serialization.
- Minimal remediation: Log detailed traces server-side only; return generic correlation IDs to clients.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [AUTH-COOKIE-WEAK-7] Weak session cookie flags (`httpOnly: false` or `sameSite: none`)
- Status: NEEDS_VALIDATION
- Severity: MEDIUM
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-1004 / A07:2021 Auth Failures
- Affected component: test-script/security_audit.py
- File and line / endpoint: test-script/security_audit.py:837
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `AUTH-COOKIE-WEAK` matched at `test-script/security_audit.py:837`.
- Security impact: Increases session theft via XSS and cross-site request forgery exposure.
- Root cause: Cookie weakens HttpOnly or SameSite protections.
- Minimal remediation: Set `httpOnly: true`, `secure: true` (HTTPS), and `sameSite: 'lax'` or `'strict'`.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [API-OPEN-REDIRECT-8] Potential Open Redirect from request parameter
- Status: NEEDS_VALIDATION
- Severity: MEDIUM
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-601 / A01:2021 Broken Access Control
- Affected component: test-script/tests/test_security_audit.py
- File and line / endpoint: test-script/tests/test_security_audit.py:59
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `API-OPEN-REDIRECT` matched at `test-script/tests/test_security_audit.py:59`.
- Security impact: Attackers craft trusted-domain links that bounce users to phishing sites.
- Root cause: Redirect destination comes directly from client input.
- Minimal remediation: Allow only relative paths starting with `/` (and not `//`) or allowlisted hosts.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

### [API-OPEN-REDIRECT-10] Potential Open Redirect from request parameter
- Status: NEEDS_VALIDATION
- Severity: MEDIUM
- Confidence: MEDIUM
- CWE / OWASP mapping: CWE-601 / A01:2021 Broken Access Control
- Affected component: test-script/tests/test_security_audit.py
- File and line / endpoint: test-script/tests/test_security_audit.py:63
- Preconditions: Endpoint/component reachable with attacker input.
- Evidence: Pattern `API-OPEN-REDIRECT` matched at `test-script/tests/test_security_audit.py:63`.
- Security impact: Attackers craft trusted-domain links that bounce users to phishing sites.
- Root cause: Redirect destination comes directly from client input.
- Minimal remediation: Allow only relative paths starting with `/` (and not `//`) or allowlisted hosts.
- Retest procedure: Re-run security_audit.py after fixing.
- False-positive considerations: Verify dataflow reachability and existing upstream middleware.

## 5. Baseline 18-Lock Checklist

| # | Control | Status | Reference |
| --- | --- | --- | --- |
| 1 | Secrets and API keys | FAIL | SEC-DB-URI-1, SEC-OPENAI-KEY-2, SEC-OPENAI-KEY-3, SEC-OPENAI-KEY-4, SEC-OPENAI-KEY-5, SEC-OPENAI-KEY-6, SEC-OPENAI-KEY-7, SEC-OPENAI-KEY-8, SEC-OPENAI-KEY-9, SEC-OPENAI-KEY-10, SEC-OPENAI-KEY-11, SEC-OPENAI-KEY-12, SEC-OPENAI-KEY-13, SEC-OPENAI-KEY-14, SEC-OPENAI-KEY-15, SEC-OPENAI-KEY-16, SEC-OPENAI-KEY-17, SEC-OPENAI-KEY-18, SEC-OPENAI-KEY-19, SEC-OPENAI-KEY-20, SEC-OPENAI-KEY-21, SEC-OPENAI-KEY-22, SEC-OPENAI-KEY-23, SEC-OPENAI-KEY-24, SEC-OPENAI-KEY-25, SEC-OPENAI-KEY-26, SEC-OPENAI-KEY-27, SEC-OPENAI-KEY-28, SEC-OPENAI-KEY-29, SEC-OPENAI-KEY-30, SEC-OPENAI-KEY-31, SEC-OPENAI-KEY-32, SEC-OPENAI-KEY-33, SEC-OPENAI-KEY-34, SEC-OPENAI-KEY-35, SEC-OPENAI-KEY-36, SEC-OPENAI-KEY-37, SEC-OPENAI-KEY-38, SEC-OPENAI-KEY-39, SEC-OPENAI-KEY-40 |
| 2 | Environment files | FAIL | ENV-GITIGNORE-1 |
| 3 | Admin routes | NEEDS_VALIDATION | code.ast_and_static |
| 4 | Data ownership / IDOR | NEEDS_VALIDATION | code.ast_and_static |
| 5 | Input and queries | NEEDS_VALIDATION | code.ast_and_static |
| 6 | Password storage | NEEDS_VALIDATION | code.ast_and_static |
| 7 | XSS and DOM safety | NEEDS_VALIDATION | code.ast_and_static |
| 8 | Login abuse / rate-limit controls | NEEDS_VALIDATION | performance.safe_ratelimit |
| 9 | API authorization | NEEDS_VALIDATION | code.ast_and_static |
| 10 | CORS policy | NEEDS_VALIDATION | code.ast_and_static |
| 11 | Security headers & TLS | NEEDS_VALIDATION | code.ast_and_static, headers.http_and_tls |
| 12 | Production debug exposure | NEEDS_VALIDATION | code.ast_and_static |
| 13 | Dependencies & supply chain | PASS | dependencies.audit |
| 14 | Unused/deprecated surfaces | NEEDS_VALIDATION | code.ast_and_static |
| 15 | File uploads | NEEDS_VALIDATION | code.ast_and_static |
| 16 | Database & infrastructure security | NOT_APPLICABLE | infrastructure.iac |
| 17 | Git history secrets | FAIL | GIT-HIST-1, GIT-HIST-2 |
| 18 | Full report & top improvements | PASS | REPORT.md, REPORT.html, REPORT.pdf + console dashboard |

## 6. Check Matrix & Unresolved Items

| Check ID | Applicability | Status | Summary |
| --- | --- | --- | --- |
| `secrets.static` | APPLICABLE | FAIL | Scanned 299 text file(s); 40 secret candidate(s). |
| `secrets.env` | APPLICABLE | FAIL | Checked `.gitignore` and 4 `.env` file(s); 1 issue(s). |
| `code.ast_and_static` | APPLICABLE | NEEDS_VALIDATION | Audited 2 Python AST file(s) and 261 other source file(s). |
| `ai.llm` | NOT_APPLICABLE | NOT_APPLICABLE | No AI/LLM SDKs detected. |
| `mobile.native` | NOT_APPLICABLE | NOT_APPLICABLE | No Android/iOS artifacts detected; MobSF is NOT_APPLICABLE. |
| `dependencies.audit` | APPLICABLE | PASS | Checked 3 manifest(s); 0 lockfile/pinning issue(s). |
| `infrastructure.iac` | NOT_APPLICABLE | NOT_APPLICABLE | No Docker/IaC/CI files detected. |
| `waf.availability` | NOT_APPLICABLE | NOT_APPLICABLE | No reverse-proxy, WAF, or SafeLine configs present. |
| `secrets.git_history` | APPLICABLE | FAIL | Inspected up to 50 commits; 2 historical secret(s). |
| `headers.http_and_tls` | APPLICABLE | NEEDS_VALIDATION | No reachable live server on http://127.0.0.1:5000. Runtime OpenSSL 1.1.1g  21 Apr 2020: TLS 1.3=True; P-384/X25519MLKEM768 depend on endpoint TLS stack & OpenSSL >=3.5. |
| `performance.safe_ratelimit` | APPLICABLE | NEEDS_VALIDATION | Skipped: no reachable local HTTP target. |

## 7. Toolchain & Optional Scanners

- **python**: `3.9.0`
- **git**: `git version 2.46.0.windows.1`
- **node**: `v22.14.0`
- **docker**: `not-installed`
- **openssl**: `not-installed`
- **semgrep**: `not-installed`
- **pip-audit**: `not-installed`
- **trivy**: `not-installed`
- **osv-scanner**: `not-installed`
- **govulncheck**: `not-installed`
- **owasp-zap**: `not-installed`

## 8. Scope, Limitations & Residual Risks
- **Enforced Safety Controls**: Local loopback default, DNS/SSRF private/metadata IP blocker, zero DoS/load tests, zero destructive DB operations, and SHA-256 secret redaction.
- **Residual Risks**: Static AST/pattern checks cannot fully verify cross-module runtime dataflow or business logic; items marked `NEEDS_VALIDATION` require a running local test target, synthetic auth credentials, or optional scanners.
