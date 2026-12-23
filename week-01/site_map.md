# DVWA Application Site Map (Recon)

- **Project:** OWASP Top 10 Audit (Practice Project, Week 1 Day 3)
- **Intern:** Aryan Singh Thapa
- **Target:** `http://127.0.0.1:42001` (Kali Linux VM loopback only, `nginx/1.30.6`)
- **Security Level:** `low`
- **Tooling:** Burp Suite Community (Proxy + built-in browser, manual crawl)
- **Date:** 23 Dec 2026

Note: Burp Suite Community does not include an automated spider, so discovery was done by manually browsing every authenticated module through Burp's proxy while excluding `/logout.php` and `/setup.php` from state-changing actions.

---

## 1. Proxy & Crawl Scope

- **Proxy Listener:** `127.0.0.1:8080` (Burp Suite Community built-in browser)
- **Target Scope:** `http://127.0.0.1:42001/*`
- **Excluded Actions:** `/logout.php` (preserves session), `/setup.php` (avoids database reset)
- **Authentication:** `admin` / `password` (`PHPSESSID` redacted in all evidence)

---

## 2. Core Pages & Admin Endpoints

| Endpoint            | Method(s) | Auth Required | Purpose                                                         | Notable Parameters / Fields                   |
| ------------------- | --------- | ------------- | --------------------------------------------------------------- | --------------------------------------------- |
| `/login.php`        | GET, POST | No            | User login                                                      | `username`, `password`, `Login`, `user_token` |
| `/logout.php`       | GET       | Yes           | Destroy session (excluded from crawl)                           | None                                          |
| `/index.php`        | GET       | Yes           | Main dashboard / landing page                                   | None                                          |
| `/setup.php`        | GET, POST | No            | Database creation / reset (excluded from crawl)                 | `create_db`, `user_token`                     |
| `/security.php`     | GET, POST | Yes           | Set DVWA security level (`low`, `medium`, `high`, `impossible`) | `security`, `seclev_submit`, `user_token`     |
| `/instructions.php` | GET       | Yes           | General instructions and docs                                   | None                                          |
| `/phpinfo.php`      | GET       | Yes           | Exposes PHP environment details                                 | None                                          |
| `/about.php`        | GET       | Yes           | Application info and credits                                    | None                                          |

---

## 3. Vulnerability Lab Modules (Forms, Inputs & Attack Surface)

| Endpoint                          | Method(s) | Form / Input Fields                                                                                                                                      | Primary Category (OWASP Top 10:2025)      |
| --------------------------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| `/vulnerabilities/brute/`         | GET       | `username`, `password`, `Login`                                                                                                                          | A07 Authentication Failures               |
| `/vulnerabilities/exec/`          | POST      | `ip`, `Submit`                                                                                                                                           | A05 Injection (OS Command)                |
| `/vulnerabilities/csrf/`          | GET       | `password_new`, `password_conf`, `Change`                                                                                                                | A01 Broken Access Control                 |
| `/vulnerabilities/fi/`            | GET       | `page`                                                                                                                                                   | A01 Broken Access Control (LFI/Traversal) |
| `/vulnerabilities/upload/`        | POST      | `uploaded` (file), `Upload`                                                                                                                              | A06 Insecure Design / A08 Integrity       |
| `/vulnerabilities/captcha/`       | POST      | `step`, `password_new`, `password_conf`, `Change`                                                                                                        | A06 Insecure Design                       |
| `/vulnerabilities/sqli/`          | GET       | `id`, `Submit`                                                                                                                                           | A05 Injection (SQLi)                      |
| `/vulnerabilities/sqli_blind/`    | GET       | `id`, `Submit`                                                                                                                                           | A05 Injection (Blind SQLi)                |
| `/vulnerabilities/weak_id/`       | POST      | None (sets `dvwaSession` cookie)                                                                                                                         | A07 Authentication Failures               |
| `/vulnerabilities/xss_d/`         | GET       | `default`                                                                                                                                                | A05 Injection (DOM XSS)                   |
| `/vulnerabilities/xss_r/`         | GET       | `name`                                                                                                                                                   | A05 Injection (Reflected XSS)             |
| `/vulnerabilities/xss_s/`         | POST      | `txtName`, `mtxMessage`, `btnSign`                                                                                                                       | A05 Injection (Stored XSS)                |
| `/vulnerabilities/csp/`           | POST      | `include`                                                                                                                                                | A02 Security Misconfiguration             |
| `/vulnerabilities/javascript/`    | POST      | `phrase`, `token`, `send`                                                                                                                                | A06 Insecure Design                       |
| `/vulnerabilities/authbypass/`    | GET       | Role/UI access checks                                                                                                                                    | A01 Broken Access Control                 |
| `/vulnerabilities/open_redirect/` | GET       | `redirect`                                                                                                                                               | A01 Broken Access Control                 |
| `/vulnerabilities/cryptography/`  | GET, POST | Landing page loads via GET (`200 OK`, no query params); POST form params present in Burp Site map (`Params` column checked), not yet submitted/inspected | A04 Cryptographic Failures                |
| `/vulnerabilities/api/`           | GET       | None on landing page (`200 OK`, `7148` bytes)                                                                                                            | A01 / A05 API endpoints                   |
| `/vulnerabilities/api/v2/users`   | GET       | Discovered in Burp Site map tree under `api/v2/`; empty response in current pass (no parameters observed)                                                | A01 / A05 API endpoints                   |

---

## 4. Static Assets & Observations

- **JavaScript files observed (`/dvwa/js/`):**
  - `/dvwa/js/add_event_listeners.js` (`200 OK`, `593` bytes content length, `application/javascript`) — binds click listener on `source_button` using `dataset.sourceUrl` and calls `popUp(url)`.
  - `/dvwa/js/dvwaPage.js` (`200 OK`, `1030` bytes content length, `application/javascript`) — defines `popUp(URL)` using `window.open(...)` and form validation helpers.
- **CSS and Images (`/dvwa/css/`, `/dvwa/images/`):** Directories present in Burp Site map tree; no files displayed under Burp's default filter (hides CSS, image, and binary content).
- **Session & security cookies:** `PHPSESSID` (value redacted) and `security=low` observed on authenticated requests. `PHPSESSID` lacks the `Secure` attribute over HTTP.
- **Anti-CSRF tokens:** `user_token` present on core forms (`/login.php`, `/security.php`, `/setup.php`).
- **Out-of-scope / static repo artifacts ignored:** `README.*.md`, `compose.yml`, `/etc/`, `/usr/`, `/var/`, and external browser requests (`contrib.rocks`, `www.google.com`, `www.gstatic.com`).
