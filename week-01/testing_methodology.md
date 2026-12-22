# OWASP Testing Methodology Overview

**Project:** OWASP Top 10 Audit (Practice Project, Week 1 Day 2)
**Intern:** Aryan Singh Thapa
**Target Lab:** DVWA (`http://127.0.0.1:42001`, Kali Linux VM loopback only)
**Standards:** OWASP Top 10:2025 + OWASP Web Security Testing Guide (WSTG) v4.2
**Date:** 22 Dec 2026

Note on ID versions: This methodology uses canonical WSTG v4.2 identifiers (for example `WSTG-INPV-*` for Input Validation). The upstream OWASP WSTG development branch is reorganizing some categories (such as renaming `INPV` to `INJT`), so versions are pinned to v4.2 here for consistency.

---

## 1. Lab Target & Endpoint Baseline (Day 1 Record)

- **Target Application:** Damn Vulnerable Web Application (DVWA), Kali Linux package inside VirtualBox VM `Cynaris` (no Docker)
- **Web Server Identified:** `nginx/1.30.6` (observed via `curl -I` `Server` response header)
- **HTTP Endpoint:** `http://127.0.0.1:42001` (active; returns `HTTP/1.1 302 Found` redirecting to `login.php`)
- **HTTPS Endpoint:** Not enabled on the default local setup (`curl -I https://127.0.0.1:42001` returns `curl: (35) TLS connect error: error:0A00010B:SSL routines::wrong version number`)
- **Observed Baseline Headers / Cookies (pre-login):**
  - `Set-Cookie: security=impossible; path=/; HttpOnly` (initial default before switching in UI)
  - `Set-Cookie: PHPSESSID=<redacted>; Max-Age=86400; path=/; domain=127.0.0.1; HttpOnly; SameSite=Strict` (missing `Secure` attribute because target is HTTP-only)
  - `Cache-Control: no-store, no-cache, must-revalidate` and `Pragma: no-cache`
- **Lab Isolation:** Bound strictly to `127.0.0.1:42001` inside the Kali VM loopback (unreachable from LAN/Wi-Fi)
- **Security Level:** Changed to `low` after login (`Security level is currently: low.`) for baseline testing; `medium`, `high`, and `impossible` saved for control comparisons
- **Visible Lab Modules:** Brute Force, Command Injection, CSRF, File Inclusion, File Upload, Insecure CAPTCHA, SQL Injection, SQL Injection (Blind), Weak Session IDs, XSS (DOM/Reflected/Stored), CSP Bypass, JavaScript, Authorisation Bypass, Open HTTP Redirect, Cryptography, API
- **Evidence:** `week-01/lab_setup_screenshot.png`

---

## 2. General Testing Phases (WSTG v4.2 Alignment)

1. **Information Gathering (`WSTG-INFO`):** Passive and active discovery of server banners, entry points, comments, metafiles, and frameworks (`WSTG-INFO-01`, `WSTG-INFO-02`, `WSTG-INFO-05`, `WSTG-INFO-06`, `WSTG-INFO-08`).
2. **Manual & Assisted Testing:** Walk through each OWASP Top 10:2025 category below using Burp Suite Community (HTTP history, Repeater, Sequencer) and targeted CLI checks.
3. **Verification & Scoring:** Confirm reproducibility with raw HTTP request/response evidence and score every confirmed finding using an explicit CVSS vector prefix (`CVSS:4.0/` or `CVSS:3.1/`).
4. **Remediation & Re-test:** Compare vulnerable behavior (`low`) against hardened controls (`high`/`impossible`) and document concrete code and config fixes.

---

## 3. OWASP Top 10:2025 Mapping, Checklists & Tooling

### A01:2025 - Broken Access Control (includes SSRF)

- **WSTG v4.2 Test IDs:** `WSTG-ATHZ-01` (Directory Traversal / File Include), `WSTG-ATHZ-02` (Bypassing Authorization Schema), `WSTG-ATHZ-03` (Privilege Escalation), `WSTG-ATHZ-04` (IDOR), `WSTG-ATHZ-05` (OAuth Weaknesses), `WSTG-SESS-05` (CSRF), `WSTG-INPV-19` (SSRF, absorbed into A01 in 2025)
- **Testing Checklist:**
  - [ ] Attempt direct navigation to privileged or unlinked endpoints while unauthenticated or low-privileged (`Authorisation Bypass`)
  - [ ] Swap object IDs (`id=1` to `id=2`) in URLs, forms, and cookies to test horizontal/vertical IDOR
  - [ ] Test LFI/directory traversal payloads on `File Inclusion` parameters
  - [ ] Test state-changing forms for missing or predictable anti-CSRF tokens (`CSRF`)
  - [ ] Check URL-fetching and redirect parameters (`Open HTTP Redirect`, `API`) strictly within the lab
- **Tools:** Burp Suite Community (Proxy, Repeater, Comparer), browser DevTools, `curl`, OWASP ZAP

### A02:2025 - Security Misconfiguration

- **WSTG v4.2 Test IDs:** `WSTG-CONF-01` (Network Infrastructure Config), `WSTG-CONF-02` (Application Platform Config), `WSTG-CONF-03` (File Extensions Handling), `WSTG-CONF-04` (Old Backup / Unreferenced Files), `WSTG-CONF-05` (Admin Interfaces), `WSTG-CONF-09` (File Permissions), `WSTG-CONF-12` (Content Security Policy), `WSTG-CLNT-09` (Clickjacking)
- **Testing Checklist:**
  - [ ] Record leaked server banners (already observed: `Server: nginx/1.30.6`) and check for `X-Powered-By`
  - [ ] Inspect security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, HSTS where TLS applies) and test `CSP Bypass`
  - [ ] Enumerate common backup/config files and admin/setup endpoints (for example `/setup.php`)
  - [ ] Check default credentials and exposed debug settings
  - [ ] Test unnecessary HTTP methods (`PUT`, `DELETE`, `TRACE`)
- **Tools:** Nikto, OWASP ZAP (passive/active scan), Nmap (`http-*` scripts), Gobuster/ffuf (SecLists), `curl -I`

### A03:2025 - Software Supply Chain Failures

- **WSTG v4.2 Test IDs:** Partial/indirect coverage only via `WSTG-INFO-02` (Fingerprint Web Server) and `WSTG-INFO-08` (Fingerprint Web Application Framework). Supplement with manual SCA/dependency checks.
- **Testing Checklist:**
  - [ ] Identify framework, language runtime, web server (`nginx/1.30.6`), and client-side JS libraries
  - [ ] Cross-check identified versions against known CVEs (NVD / vendor advisories)
  - [ ] Inspect third-party CDN script integrity (SRI) and package manifests where visible
  - [ ] Document outdated base packages or unpinned dependencies
- **Tools:** Wappalyzer, Retire.js (or browser inspection), Nmap `-sV`, package/version audit checks

### A04:2025 - Cryptographic Failures

- **WSTG v4.2 Test IDs:** `WSTG-CRYP-01` (Weak TLS), `WSTG-CRYP-02` (Padding Oracle), `WSTG-CRYP-03` (Sensitive Information Sent via Unencrypted Channels), `WSTG-CRYP-04` (Weak Cryptographic Primitives), `WSTG-ATHN-01` (Credentials over Encrypted Channel)
- **Testing Checklist:**
  - [ ] Confirm logins, cookies, and sensitive forms transmit over plaintext HTTP (HTTPS unavailable on `127.0.0.1:42001`)
  - [ ] Inspect cookie flags (already noted: `PHPSESSID` lacks `Secure` flag over HTTP)
  - [ ] Review DVWA `Cryptography` module and password hashes (if accessible in lab DB) for weak algorithms like unsalted MD5/SHA-1
  - [ ] Where TLS is enabled on other targets, check protocol versions and weak cipher suites
  - [ ] Check for hardcoded secrets, keys, or tokens in client source/responses
- **Tools:** Burp Suite Community, Wireshark, `openssl s_client` / `testssl.sh` (for TLS targets), browser DevTools

### A05:2025 - Injection

- **WSTG v4.2 Test IDs:** `WSTG-INPV-01` (Reflected XSS), `WSTG-INPV-02` (Stored XSS), `WSTG-INPV-03` (HTTP Verb Tampering), `WSTG-INPV-04` (HTTP Parameter Pollution), `WSTG-INPV-05` (SQL Injection), `WSTG-INPV-06` (LDAP Injection), `WSTG-INPV-07` (XXE), `WSTG-INPV-11` (Code Injection), `WSTG-INPV-12` (Command Injection), `WSTG-INPV-18` (SSTI), `WSTG-CLNT-01` (DOM-Based XSS)
- **Testing Checklist:**
  - [ ] Map every query string, POST body parameter, cookie, and HTTP header reflected or processed by the app
  - [ ] Test SQLi and Blind SQLi manually (`'`, boolean conditions, `UNION`/error responses) before confirming with SQLMap
  - [ ] Test Reflected, Stored, and DOM-based XSS using harmless marker payloads and inspect context encoding
  - [ ] Test OS command injection on `Command Injection` form inside the isolated VM
  - [ ] Check XML/template/API parsers for injection where present
- **Tools:** Burp Suite Community (Repeater), SQLMap (lab target only), OWASP ZAP, browser DevTools

### A06:2025 - Insecure Design

- **WSTG v4.2 Test IDs:** `WSTG-BUSL-01` (Business Logic Data Validation), `WSTG-BUSL-02` (Ability to Forge Requests), `WSTG-BUSL-03` (Integrity Checks), `WSTG-BUSL-05` (Number of Times a Function Can Be Used Limits), `WSTG-BUSL-07` (Defenses Against Application Misuse), `WSTG-BUSL-09` (Upload of Malicious Files)
- **Testing Checklist:**
  - [ ] Review multi-step flows (`Insecure CAPTCHA`, setup, password change, file upload) for skippable steps or missing validation
  - [ ] Check rate limits and anti-automation controls on login, forms, and sensitive actions
  - [ ] Test `File Upload` validation (extension, MIME type, content checks, execution risk) using benign test files
  - [ ] Look for trust placed purely in client-side checks (`JavaScript` module, hidden fields)
- **Tools:** Burp Suite Community (Repeater), manual workflow review, browser DevTools

### A07:2025 - Authentication Failures

- **WSTG v4.2 Test IDs:** `WSTG-IDNT-02` (User Registration), `WSTG-IDNT-04` (Account Enumeration), `WSTG-ATHN-02` (Default Credentials), `WSTG-ATHN-03` (Weak Lock Out Mechanism), `WSTG-ATHN-04` (Bypassing Authentication Schema), `WSTG-ATHN-05` (Vulnerable Remember Password), `WSTG-ATHN-06` (Browser Cache Weaknesses), `WSTG-ATHN-07` (Weak Auth Methods), `WSTG-ATHN-09` (Password Change/Reset), `WSTG-SESS-01` (Session Management Schema), `WSTG-SESS-02` (Cookie Attributes), `WSTG-SESS-03` (Session Fixation), `WSTG-SESS-06` (Logout), `WSTG-SESS-10` (JWT)
- **Testing Checklist:**
  - [ ] Test default/common credentials (`admin/password`, weak dictionary entries on `Brute Force`)
  - [ ] Check login error messages and timing for username enumeration
  - [ ] Test account lockout / throttling after 5+ failed login attempts
  - [ ] Sample `Weak Session IDs` and `PHPSESSID` in Burp Sequencer for predictability/entropy
  - [ ] Test session fixation (does `PHPSESSID` rotate on login?) and proper server-side invalidation on logout
- **Tools:** Burp Suite Community (Proxy, Repeater, Sequencer, Intruder), Hydra (rate-limited lab test only), browser DevTools

### A08:2025 - Software or Data Integrity Failures

- **WSTG v4.2 Test IDs:** `WSTG-BUSL-03` (Integrity Checks), `WSTG-BUSL-09` (Upload of Malicious Files), `WSTG-INPV-20` (Mass Assignment), plus manual review for insecure deserialization and unsigned code/data updates
- **Testing Checklist:**
  - [ ] Inspect cookies, hidden fields, and API payloads for unsigned tokens or client-editable integrity values (for example `security` cookie)
  - [ ] Test whether extra privileged fields are accepted in state-changing requests
  - [ ] Review file upload handling and verify whether server validates file integrity and blocks executable drops
  - [ ] Check whether external scripts/assets lack Subresource Integrity (SRI)
- **Tools:** Burp Suite Community (Repeater, Decoder), source code inspection (DVWA "View Source"), browser DevTools

### A09:2025 - Security Logging & Alerting Failures

- **WSTG v4.2 Test IDs:** Indirect coverage only via `WSTG-ERRH-01` and `WSTG-BUSL-07` (WSTG focuses primarily on black-box testing rather than internal SIEM alerting). Verified directly through Kali server log review.
- **Testing Checklist:**
  - [ ] Trigger repeated failed logins, SQLi attempts, and unauthorized page access on DVWA
  - [ ] Inspect nginx logs inside Kali (`/var/log/nginx/access.log` and `/var/log/nginx/error.log`) to confirm timestamp, source IP, endpoint, and status recording
  - [ ] Verify whether sensitive values (passwords, query tokens, session IDs) are leaked into logs
  - [ ] Document absence of alerting, rate-limit notifications, or lockout triggers
- **Tools:** Kali log inspection (`/var/log/nginx/`), Burp Suite Community (to generate controlled test events)

### A10:2025 - Mishandling of Exceptional Conditions

- **WSTG v4.2 Test IDs:** `WSTG-ERRH-01` (Improper Error Handling), `WSTG-ERRH-02` (Stack Traces), `WSTG-BUSL-01` (Business Logic Data Validation)
- **Testing Checklist:**
  - [ ] Send malformed types, empty fields, oversized strings, unexpected HTTP methods, and invalid characters (such as `'`, `[]`, `%00`)
  - [ ] Inspect responses for verbose PHP/MariaDB errors, SQL syntax strings, absolute file paths, or stack traces
  - [ ] Test whether errors fail open (for example granting access or skipping a security check on exception)
  - [ ] Document clean fail-closed error handling recommendations
- **Tools:** Burp Suite Community (Repeater), OWASP ZAP, `curl`, manual edge-case fuzzing

---

## 4. Reference Summary Table

| OWASP Top 10:2025                         | Primary WSTG v4.2 Test IDs                                                     | Primary Tools                     |
| ----------------------------------------- | ------------------------------------------------------------------------------ | --------------------------------- |
| A01 Broken Access Control (incl. SSRF)    | `WSTG-ATHZ-01..05`, `WSTG-SESS-05`, `WSTG-INPV-19`                             | Burp Suite, ZAP, `curl`           |
| A02 Security Misconfiguration             | `WSTG-CONF-01..05`, `09`, `12`, `WSTG-CLNT-09`                                 | Nikto, ZAP, Nmap, Gobuster        |
| A03 Software Supply Chain Failures        | `WSTG-INFO-02`, `WSTG-INFO-08` (+ manual SCA)                                  | Wappalyzer, Nmap, version checks  |
| A04 Cryptographic Failures                | `WSTG-CRYP-01..04`, `WSTG-ATHN-01`                                             | Burp Suite, Wireshark, `openssl`  |
| A05 Injection                             | `WSTG-INPV-01..07`, `11`, `12`, `18`, `WSTG-CLNT-01`                           | Burp Suite, SQLMap, ZAP           |
| A06 Insecure Design                       | `WSTG-BUSL-01..03`, `05`, `07`, `09`                                           | Burp Suite, manual review         |
| A07 Authentication Failures               | `WSTG-IDNT-02`, `04`, `WSTG-ATHN-02..07`, `09`, `WSTG-SESS-01..03`, `06`, `10` | Burp Suite (Sequencer), Hydra     |
| A08 Software or Data Integrity Failures   | `WSTG-BUSL-03`, `09`, `WSTG-INPV-20` (+ manual review)                         | Burp Suite (Decoder), code review |
| A09 Security Logging & Alerting Failures  | `WSTG-ERRH-01`, `WSTG-BUSL-07` (+ log inspection)                              | `/var/log/nginx/`, Burp Suite     |
| A10 Mishandling of Exceptional Conditions | `WSTG-ERRH-01`, `WSTG-ERRH-02`, `WSTG-BUSL-01`                                 | Burp Suite, ZAP, `curl`           |
