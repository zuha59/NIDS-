# 🛡️ Internship Security Audit & Mitigation Report
**Cybersecurity Internship: Weeks 4–6**  
**Project Name:** Advanced Web Security Sandbox  
**Author:** Cybersecurity Intern  
**Date:** June 20, 2026  
**Status:** Completed & Secured  

---

## 📋 Executive Summary
This report documents the security assessment, implementation, and verification of defenses in the Node.js Express application developed for the Weeks 4–6 Cybersecurity Internship. 

The application is built to demonstrate both vulnerable behaviors (for ethical hacking demonstration) and robust, production-grade defenses protecting against threats listed in the **OWASP Top 10**. The scope of the security implementations includes real-time intrusion logging, API rate-limiting, secure CORS configurations, HTTP security headers, parameterized SQL query mitigation, and cookie-based CSRF protection. Programmatic verification was conducted using a custom security assertion test suite, and the application was packaged using secure Docker guidelines.

---

## 🛡️ : Advanced Threat Detection & Web Security Enhancements

### 1. Intrusion Detection & Real-Time Monitoring
* **Objective:** Detect brute-force or malicious scanning attempts and record them for ingestion by systems like Fail2Ban or OSSEC.
* **Mechanism:**
  - Standardized logging of security events is implemented in the server's logging module in [app.js](file:///C:/Users/Hasee/.gemini/antigravity-ide/scratch/secure-express-app/app.js).
  - High-priority security-critical actions (login successes, authentication failures, rate limit lockouts, and CSRF blocks) are written to a local log file, `security_audit.log`, utilizing a structured format: `[TIMESTAMP] [SEVERITY_LEVEL] [IP] [USER] - MESSAGE`.
  - To prevent database overhead while retaining fast lookups, failed attempts are tracked in a dedicated SQLite table (`failed_logins`). A database check counts failures in the last 5 minutes.
  - When an IP exceeds **3 failed login attempts in 5 minutes**, the application logs a `[WARN]` status and triggers an intrusion alert flag.
* **Fail2Ban / OSSEC Integration:**
  - A real-world intrusion system like Fail2Ban would parse `security_audit.log` via regex (e.g., matching the `[WARN]` or `[ALERT]` levels and extracting the client IP) to dynamically update firewall rules (IPTables) and block the source IP.

### 2. API Security Hardening (Rate Limiting & CORS)
* **Rate Limiting:**
  - Bruteforce protections are established via `express-rate-limit`. A sensitive rate limiter is applied specifically to authentication routes, restricting clients to **5 login requests per minute**.
  - A general rate limiter limits all other API endpoints (`/api/*`) to **30 requests per minute** to guard against Denial of Service (DoS) attacks.
* **Cross-Origin Resource Sharing (CORS):**
  - Configured utilizing the `cors` middleware package. Access is restricted using a whitelist configuration that allows trusted origins (`localhost`) while blocking unauthorized cross-origin requests.
  - In testing, requests spoofing an Origin header of `http://attacker-site.com` are blocked, preventing malicious third-party scripts from fetching sensitive data.

### 3. Security Headers & HSTS/CSP Implementation
* **Helmet Middleware integration:**
  - Standard HTTP response headers are hardened using `helmet`.
  - **HSTS (Strict-Transport-Security):** Configured with `maxAge: 31536000` (1 year), including subdomains and preloading, enforcing SSL/TLS across the browser session to prevent SSL stripping.
  - **CSP (Content Security Policy):** Implemented to block cross-site scripting (XSS) by restricting loading sources to trusted origins (`self`), Google Fonts (`fonts.googleapis.com`), and only explicitly safe inline styles.

---

## 🔓 : Ethical Hacking & Exploiting Vulnerabilities

### 1. SQL Injection (SQLi) Vulnerability & Remediation
* **Vulnerable Endpoint Analysis:**
  - The route `/api/auth/insecure-login` queries the database by constructing a raw string query:
    ```javascript
    const query = `SELECT id, username, secret_note FROM users WHERE username = '${username}' AND password = '${password}'`;
    ```
  - **Exploitation:** Because user input is concatenated directly, SQL syntax is interpreted as code. An attacker can input `admin' OR '1'='1` or `admin' --` to log in as the administrator without a password.
* **Remediation (Prepared Statements):**
  - Parameterized queries are implemented in the secure route `/api/auth/secure-login` using SQLite placeholders (`?`):
    ```javascript
    const query = 'SELECT id, username, secret_note FROM users WHERE username = ? AND password = ?';
    db.get(query, [username, password], (err, row) => { ... });
    ```
  - The SQLite driver compiles the query before injecting parameters, making SQL injection impossible as parameters are treated strictly as literal data values.

### 2. Cross-Site Request Forgery (CSRF) Protection
* **Vulnerability Analysis:**
  - A user with an active session cookie visiting a malicious website could have their session abused via hidden cross-origin form submissions.
* **Remediation:**
  - Configured cookie-based CSRF protection using Node's `csurf` library in [app.js](file:///C:/Users/Hasee/.gemini/antigravity-ide/scratch/secure-express-app/app.js).
  - The client must request a unique CSRF token from the server, and attach it to state-changing requests inside the `X-CSRF-Token` header.
  - Requests submitted without a valid token are intercepted and blocked with an `HTTP 403 Forbidden` response.

---

## 🛡️ : Security Audits & Secure Deployment

### 1. Automated Security Assertions
* **Mechanism:** An automated auditing script, [test-security.js](file:///C:/Users/Hasee/.gemini/antigravity-ide/scratch/secure-express-app/test-security.js), runs tests to verify security headers, CORS blocks, SQL Injection blocks, CSRF barriers, and Rate Limiters. All defenses were asserted and verified.

### 2. Secure Docker Configuration
* **Dockerfile Best Practices:**
  - **Minimal Footprint:** Uses a lightweight `node:20-alpine` base image to reduce vulnerable packages.
  - **Multi-Stage Build:** Developer utilities (compilers and build packages) are kept in Stage 1, copying only raw runtime code and dependencies to Stage 2.
  - **Non-Privileged Execution:** The container switches user privileges from root using `USER node`. This conforms to the principle of least privilege, preventing host-level vulnerability traversal in case of container escape.

---

## 🏁 Audit Assertion Results

| Security Control | Test Scenario | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- |
| **HTTP Security Headers** | Request verification of CSP & HSTS | Headers present in server response | Present & correctly configured | **PASSED** |
| **CORS Policy** | Request from `http://attacker-site.com` | Blocked Origin | Blocked | **PASSED** |
| **SQLi Vulnerability** | Insecure login with `' OR '1'='1` | SQL Query Bypass succeeds | Access granted (Flag retrieved) | **VERIFIED (VULN)** |
| **SQLi Mitigation** | Secure login with `' OR '1'='1` | SQL Query Bypass is blocked | HTTP 401 Unauthorized | **PASSED** |
| **CSRF Mitigation** | POST request without CSRF token | Blocked request | HTTP 403 Forbidden | **PASSED** |
| **Rate Limiter** | 7 rapid authentication attempts | Lockout after 5 requests | HTTP 429 Too Many Requests | **PASSED** |

---

## 💡 Recommendations & Future Enhancements
1. **API Key/OAuth Integration:** Ensure all backend APIs accessed by external clients utilize cryptographically secure API keys or OAuth 2.0 access tokens.
2. **Web Application Firewall (WAF):** Place the production container behind a WAF (such as Cloudflare or AWS WAF) to filter application-layer threats before they reach the Node.js server.
3. **Continuous Dependency Scanning:** Integrate tools like Snyk or `npm audit` into the CI/CD pipeline to continuously scan for third-party package vulnerabilities.
