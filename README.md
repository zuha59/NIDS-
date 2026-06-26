# 🛡️ Advanced Security Internship Sandbox 
Welcome to the **Advanced Web Security & Penetration Testing Sandbox**! This project was designed to fulfill the requirements of the **Cybersecurity Interns Tasks (Weeks 4–6)**, demonstrating advanced real-time threat monitoring, API hardening, vulnerability exploitation (SQLi & CSRF), security headers, and secure deployment practices.

The project features a **fully interactive security dashboard** where you can test attacks and observe mitigations in real-time, alongside an automated security assertion testing script.

---

## 🚀 Getting Started

### Prerequisites
- **Node.js** (v18 or higher recommended)
- **NPM** (v9 or higher)
- **Docker** (Optional, for containerization verification)

### Installation & Run
1. Navigate to the project root directory:
   ```bash
   cd C:\Users\Hasee\.gemini\antigravity-ide\scratch\secure-express-app
   ```
2. Install application dependencies:
   ```bash
   npm install
   ```
3. Start the application:
   ```bash
   npm start
   ```
4. Access the security sandbox interface at:
   👉 **`http://localhost:3000`**

---

## 🛠️ Project Architecture & Security Control Implementations

This project implements defensive and offensive modules in a cohesive, sandbox-based environment:

```
├── app.js             # Main server logic, middleware orchestration, and secure routes
├── db.js              # SQLite DB layer with vulnerable (insecure) and parameterized (secure) queries
├── test-security.js   # Programmatic security audit test assertion suite
├── Dockerfile         # Secure multi-stage production container build
├── security_audit.log # Simulated system auth logs (Fail2Ban/OSSEC target)
└── public/
    └── index.html     # Interactive Sandbox Dashboard (Vanilla HTML5/CSS3)
```

---

## 📖 Module Details: NIDS

### 🛡️ : Threat Detection & API Hardening

#### 1. Intrusion Detection & monitoring (Fail2Ban/OSSEC)
- **Mechanism:** The server writes security events directly to a local log file: `security_audit.log`. Failed login attempts record client IP addresses and user targets.
- **Alert System:** When a single IP crosses **3 failed logins in 5 minutes**, the server triggers a `[ALERT]` state. 
- **Intern Action:** Open the **IDS Logs & Alerts** tab. Run failed logins in the SQLi tab. You will see warning lines print in red/rose and an alarm banner pop up, demonstrating the threat logs OSSEC or Fail2Ban scan to trigger firewall blocks.

#### 2. API Security Hardening (CORS & Rate Limiting)
- **Rate Limiting:** Configured via `express-rate-limit`. Access to the auth endpoint is restricted to **5 requests per minute per IP** to prevent brute-force attacks. General API endpoints are limited to **30 requests per minute**.
- **CORS Configuration:** The server restricts resource access using the `cors` package. Authorized origins are restricted to localhost configurations. External malicious origins (e.g. simulated `http://attacker-site.com`) are rejected.
- **Intern Action:** Open the **Rate Limiting** tab and click **Hammer API**. You will see 7 requests sent inside 1 second; the first 5 will pass, while requests 6 and 7 will be blocked with **HTTP 429 Too Many Requests**.

#### 3. Security Headers & HSTS/CSP
- **Implementation:** Enabled using the `helmet` middleware.
- **HSTS (Strict-Transport-Security):** Enforces HTTPS for **1 year** (`maxAge: 31536000`), instructing browsers never to load the site over insecure HTTP.
- **Content Security Policy (CSP):** Restricts the injection of inline script or style resources, only loading from trusted origins (`self`) and explicitly allowed third-party styling paths.
- **Intern Action:** Open the **Security Headers** tab. Click **Analyze Headers** to inspect the active headers sent back by the server.

---

### 🔓 : Ethical Hacking & Vulnerability Exploitation

#### 1. SQL Injection (SQLi) & Mitigation
- **Vulnerability:** The insecure login route uses string interpolation to build the query:
  `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`
- **Exploitation:** An attacker can input `admin' OR '1'='1` or `admin' --` to bypass verification and log in as the administrator without knowing the password.
- **Mitigation:** The secure route uses **parameterized queries (Prepared Statements)**:
  `SELECT * FROM users WHERE username = ? AND password = ?`
  User inputs are treated strictly as query parameters rather than executable SQL syntax.
- **SQLMap Guidance:** To scan for SQLi using SQLMap in a test context, execute:
  ```bash
  sqlmap -u "http://localhost:3000/api/auth/insecure-login" --data="username=admin&password=foo" --method=POST -p username --dbms=sqlite
  ```

#### 2. Cross-Site Request Forgery (CSRF) Protection
- **Vulnerability:** State-changing requests (like `/api/user/update-note`) are vulnerable if they rely solely on standard session cookies, as browsers append cookies automatically when submitting cross-site forms.
- **Mitigation:** Configured cookie-based CSRF protection using `csurf`. The client must fetch a unique token from `/api/csrf-token` and attach it in the `X-CSRF-Token` header.
- **Burp Suite Guidance:**
  - Intercept the POST request to `/api/user/update-note` using Burp Suite Proxy.
  - Right-click and select **Engagement Tools** -> **Generate CSRF POC**.
  - Test sending the request with and without the `X-CSRF-Token` header to observe the HTTP 403 blocks.

---

### 🛡️: Security Audits & Deployment Best Practices

#### 1. Automated Security Audit Script
We have provided an automated audit script `test-security.js` to assert security configurations programmatically.
1. Run the server:
   ```bash
   node app.js
   ```
2. In a separate terminal, execute:
   ```bash
   node test-security.js
   ```
3. Read the security report output directly in your console!

#### 2. Secure Docker Configuration
The repository contains a production-ready `Dockerfile` designed under security guidelines:
- **Minimal Footprint:** Uses `node:20-alpine` as base image to minimize package vulnerabilities.
- **Multi-Stage Builds:** Development dependencies (gcc, python, build tools) are isolated to Stage 1; the final Stage 2 only contains production files.
- **Non-Root Execution:** Switches to `USER node` rather than running as root, limiting execution privileges.
- **Command to Build and Scan:**
  ```bash
  # Build the container image
  docker build -t secure-express-app:latest .
  
  # Scan container image for vulnerabilities (using Docker Scout or Trivy)
  docker scout cves secure-express-app:latest
  ```

#### 3. Security Auditing Tool Guide
- **Nikto Audit:** Scans web server directories and files:
  ```bash
  nikto -h http://localhost:3000
  ```
- **OWASP ZAP Audit:** Perform spidering and active scanning on the application's URL `http://localhost:3000` to find broken access controls, CSP headers, or injection points.
- **Lynis Audit:** Run on the deployment server host to check system-level permissions, firewalls, and configurations:
  ```bash
  lynis audit system
  ```

---

## 🏆 Deliverables Checklist 
- [x] **Secured API** with CORS, Helmet, and express-rate-limit.
- [x] **CSRF Mitigation** via custom token verification.
- [x] **Intrusion Monitoring Log** (`security_audit.log`) tracking failed logins.
- [x] **SQLi Prevention** utilizing parameterized SQL queries.
- [x] **Production-Grade Dockerfile** running as non-root user.
- [x] **Automated Security Script** (`test-security.js`) for self-auditing.
