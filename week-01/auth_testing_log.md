# Authentication Testing Log (Broken Auth)

**Project:** OWASP Top 10 Audit (Practice Project, Week 1 Day 4)
**Intern:** Aryan Singh Thapa
**Target Lab:** DVWA (`http://127.0.0.1:42001`, Kali Linux VM loopback only, security level: `low`)
**Standards:** OWASP Top 10:2025 (`A07:2025 Authentication Failures`) + WSTG v4.2 (`WSTG-ATHN-02`, `WSTG-ATHN-03`, `WSTG-SESS-01`, `WSTG-SESS-03`)
**Date:** 24 Dec 2026

---

## 1. Test Summary Table

| #   | Test Case                                             | WSTG v4.2 ID   | Endpoint                                                                | Result                                                                                                                          | Severity (Draft) |
| --- | ----------------------------------------------------- | -------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| 1   | Default credentials (`admin/admin`, `admin/password`) | `WSTG-ATHN-02` | `/login.php`                                                            | `admin/admin` failed; `admin/password` succeeded                                                                                | High             |
| 2   | Account lockout after 5 failures                      | `WSTG-ATHN-03` | `/login.php`                                                            | No lockout, delay, or HTTP `429` after 6 failed attempts (`302 Found` on all responses)                                         | Medium           |
| 3   | Session token entropy (Burp Sequencer)                | `WSTG-SESS-01` | `/vulnerabilities/weak_id/` (`dvwaSession`), `/login.php` (`PHPSESSID`) | `dvwaSession` sequential (`1, 2, 3, 4`); `PHPSESSID` estimated at **0 bits** effective entropy (6,619 requests, extremely poor) | High             |
| 4   | Session fixation (cookie rotation on login)           | `WSTG-SESS-03` | `/login.php`, `/index.php`                                              | **Vulnerable:** `PHPSESSID` did not rotate after login                                                                          | High             |

---

## 2. Detailed Findings

### Finding 1: Default Credentials Allowed (`WSTG-ATHN-02`)

- **OWASP Category:** `A07:2025 Authentication Failures`
- **Observation:** Tested `admin` / `admin` on `/login.php` (failed). Tested DVWA's documented default `admin` / `password` and authenticated immediately with no forced password change.
- **Impact:** Any user able to reach the application can gain administrative access using publicly known default credentials.
- **Remediation:** Force a password change on first login, disable well-known default accounts, and enforce strong unique passwords.

### Finding 2: Missing Account Lockout / Rate Limiting (`WSTG-ATHN-03`)

- **OWASP Category:** `A07:2025 Authentication Failures`
- **Observation:** Submitted 6 consecutive incorrect passwords for `admin` on `/login.php`. Every attempt returned `HTTP 302 Found` with no lockout, progressive delay, CAPTCHA, or HTTP `429 Too Many Requests`. Logging in with the valid password immediately afterward succeeded.
- **Impact:** Allows unlimited brute-force and credential-stuffing attacks against user accounts.
- **Remediation:** Implement per-account and per-IP rate limiting, temporary lockouts or exponential backoff after 5 failed attempts, and MFA for privileged accounts.

### Finding 3: Predictable Session IDs & Zero Entropy (`WSTG-SESS-01`)

- **OWASP Category:** `A07:2025 Authentication Failures`
- **Observation:**
  - `dvwaSession` on `/vulnerabilities/weak_id/` (`low`): Clicking **Generate** produced sequential integers (`1, 2, 3, 4`).
  - `PHPSESSID` on `POST /login.php` (Burp Sequencer live capture, 6,619 requests, 0 errors): Overall randomness quality was estimated as **extremely poor**, with **0 bits** of effective entropy at the 1% significance level, because the application re-issued the same static `PHPSESSID` cookie rather than generating a fresh random token.
- **Impact:** Attackers can easily predict `dvwaSession` values and reuse static session tokens to hijack active user sessions.
- **Remediation:** Generate session tokens using a cryptographically secure pseudo-random number generator (CSPRNG) with at least 128 bits of entropy, and issue a fresh token for every new session.

### Finding 4: Session Fixation (`WSTG-SESS-03`)

- **OWASP Category:** `A07:2025 Authentication Failures`
- **Pre-login `PHPSESSID` (`/login.php`):** `<redacted_static_id>`
- **Post-login `PHPSESSID` (`/login.php` response & `/index.php` request):** `<redacted_static_id>` (exact match)
- **Observation:** The server returned the exact same `PHPSESSID` in `Set-Cookie` upon authentication and accepted that pre-login token on subsequent authenticated requests (`GET /index.php`, `HTTP 200 OK`).
- **Impact:** An attacker who sets or obtains a victim's pre-login session cookie can hijack the victim's authenticated session as soon as they log in.
- **Remediation:** Call `session_regenerate_id(true)` immediately after successful authentication, invalidate the old session ID, and set `Secure`, `HttpOnly`, and `SameSite=Lax/Strict` cookie attributes over HTTPS.

---

## 3. Verification & Cleanup

- Stopped `dvwa` (`sudo dvwa-stop`) after capturing evidence.
- Raw `PHPSESSID` values redacted prior to committing to the public repository.
