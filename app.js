const express = require('express');
const path = require('path');
const cors = require('cors');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const csrf = require('csurf');
const rateLimit = require('express-rate-limit');
const fs = require('fs');

const {
  initDb,
  insecureLogin,
  secureLogin,
  logFailedAttempt,
  getFailedAttemptsCount
} = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;

// Setup a simple logs folder to simulate system auth logs scanned by Fail2Ban/OSSEC
const LOG_FILE_PATH = path.join(__dirname, 'security_audit.log');
function logSecurityEvent(level, message, ip, username = 'anonymous') {
  const timestamp = new Date().toISOString();
  const logMsg = `[${timestamp}] [${level}] [IP: ${ip}] [User: ${username}] - ${message}\n`;
  fs.appendFileSync(LOG_FILE_PATH, logMsg);
  console.log(logMsg.trim());
}

// Ensure log file is clean on startup
if (fs.existsSync(LOG_FILE_PATH)) {
  fs.unlinkSync(LOG_FILE_PATH);
}
fs.writeFileSync(LOG_FILE_PATH, `[${new Date().toISOString()}] [INFO] Security audit logging system started.\n`);

// 1. Database Initialization
initDb().then(() => {
  logSecurityEvent('INFO', 'Database initialized successfully.', '127.0.0.1');
}).catch((err) => {
  console.error('Database initialization failed:', err);
});

// 2. Global Security Headers (Helmet)
// Custom Content Security Policy (CSP) implementation
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"], // Allow self and inline scripts for dashboard interaction
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"], // Allow Google fonts
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:"],
        objectSrc: ["'none'"],
        upgradeInsecureRequests: [],
      },
    },
    // Enforce HSTS (Strict-Transport-Security) for 1 year, including subdomains
    strictTransportSecurity: {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true,
    },
  })
);

// 3. CORS Configuration
// Restricted to a designated origin (simulating api restriction). 
// For this sandbox we allow localhost origins, but reject requests from a simulated "attacker-domain".
const allowedOrigins = [
  'http://localhost:3000', 
  'http://127.0.0.1:3000',
  'http://localhost:3001',
  'http://127.0.0.1:3001'
];
app.use(
  cors({
    origin: function (origin, callback) {
      // allow requests with no origin (like mobile apps, curl)
      if (!origin) return callback(null, true);
      
      // Check if origin is allowed
      if (allowedOrigins.indexOf(origin) === -1) {
        const msg = 'The CORS policy for this site does not allow access from the specified Origin.';
        return callback(new Error(msg), false);
      }
      return callback(null, true);
    },
    credentials: true,
  })
);

// 4. Request Parsers & Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: false }));
app.use(cookieParser('my-super-secret-cookie-signing-key'));

// Serve Static Files (UI)
app.use(express.static(path.join(__dirname, 'public')));

// 5. API Rate Limiting (express-rate-limit)
// Limit requests to sensitive endpoints to prevent brute-force attacks
const loginRateLimiter = rateLimit({
  windowMs: 1 * 60 * 1000, // 1 minute window
  max: 5, // Limit each IP to 5 requests per window
  message: { error: 'Too many login attempts. Please try again after 60 seconds.' },
  standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
  legacyHeaders: false, // Disable the `X-RateLimit-*` headers
  handler: (req, res, next, options) => {
    logSecurityEvent('ALERT', 'Brute-force limit triggered (Rate Limiting). IP temporarily blocked.', req.ip, req.body.username);
    res.status(options.statusCode).send(options.message);
  }
});

// General API Rate Limiter
const generalRateLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 30, // 30 requests per minute
  message: { error: 'Rate limit exceeded. Please slow down!' },
  standardHeaders: true,
  legacyHeaders: false,
});

// Apply general rate limit to all API routes
app.use('/api/', generalRateLimiter);

// 6. CSRF Protection Implementation
// Set up csurf middleware (using cookies)
const csrfProtection = csrf({ cookie: { httpOnly: true, secure: false } }); // secure: false for localhost demo

// Route to fetch CSRF token (for Single Page Application or client forms)
app.get('/api/csrf-token', csrfProtection, (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// ==========================================
// API ROUTES
// ==========================================

// Endpoint to view log file (Simulated monitoring panel)
app.get('/api/logs', (req, res) => {
  try {
    const logs = fs.readFileSync(LOG_FILE_PATH, 'utf-8');
    res.json({ logs });
  } catch (err) {
    res.status(500).json({ error: 'Unable to read security logs' });
  }
});

// Endpoint to check failed attempts count for host (Real-time monitoring demo)
app.get('/api/monitoring-status', async (req, res) => {
  try {
    const count = await getFailedAttemptsCount(req.ip);
    res.json({ ip: req.ip, failedAttemptsLast5Min: count, status: count >= 3 ? 'WARNING: High failure rate (Fail2Ban candidate)' : 'OK' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Route: SQL INJECTION (VULNERABLE ENDPOINT)
app.post('/api/auth/insecure-login', loginRateLimiter, async (req, res) => {
  const { username, password } = req.body;
  const clientIp = req.ip;

  try {
    const user = await insecureLogin(username, password);
    if (user) {
      logSecurityEvent('SUCCESS', 'User logged in successfully (INSECURE mode).', clientIp, user.username);
      return res.json({ success: true, user });
    } else {
      await logFailedAttempt(clientIp, username);
      const failedCount = await getFailedAttemptsCount(clientIp);
      
      let alertMsg = `Failed login attempt. Total failed attempts: ${failedCount}`;
      if (failedCount >= 3) {
        alertMsg += ` [ALERT: Intrusion threshold exceeded. Fail2Ban block recommended]`;
        logSecurityEvent('WARN', `Intrusion detection alert for IP: ${clientIp} - multiple failed logins`, clientIp, username);
      }
      logSecurityEvent('FAILURE', `Failed login attempt in INSECURE mode.`, clientIp, username);

      return res.status(401).json({ success: false, error: 'Invalid credentials.', failedAttempts: failedCount, alert: failedCount >= 3 });
    }
  } catch (err) {
    logSecurityEvent('ERROR', `SQL Syntax error triggered: ${err.message}`, clientIp, username);
    return res.status(500).json({ success: false, error: err.message });
  }
});

// Route: PARAMETERIZED LOGIN (SECURE ENDPOINT)
app.post('/api/auth/secure-login', loginRateLimiter, async (req, res) => {
  const { username, password } = req.body;
  const clientIp = req.ip;

  try {
    const user = await secureLogin(username, password);
    if (user) {
      logSecurityEvent('SUCCESS', 'User logged in successfully (SECURE mode).', clientIp, user.username);
      return res.json({ success: true, user });
    } else {
      await logFailedAttempt(clientIp, username);
      const failedCount = await getFailedAttemptsCount(clientIp);
      
      let alertMsg = `Failed login attempt. Total failed attempts: ${failedCount}`;
      if (failedCount >= 3) {
        alertMsg += ` [ALERT: Intrusion threshold exceeded. Fail2Ban block recommended]`;
        logSecurityEvent('WARN', `Intrusion detection alert for IP: ${clientIp} - multiple failed logins`, clientIp, username);
      }
      logSecurityEvent('FAILURE', `Failed login attempt in SECURE mode.`, clientIp, username);

      return res.status(401).json({ success: false, error: 'Invalid credentials.', failedAttempts: failedCount, alert: failedCount >= 3 });
    }
  } catch (err) {
    logSecurityEvent('ERROR', `Internal error: ${err.message}`, clientIp, username);
    return res.status(500).json({ success: false, error: err.message });
  }
});

// Route: CSRF PROTECTED ACTION (e.g., Update Secret Note)
app.post('/api/user/update-note', csrfProtection, (req, res) => {
  const { note } = req.body;
  const clientIp = req.ip;
  // In a real app we'd verify the user's session. For demo, we just update the user note.
  logSecurityEvent('SUCCESS', `User updated secret note (CSRF validation passed). New Note: "${note}"`, clientIp);
  res.json({ success: true, message: 'Secret note updated successfully!', note });
});

// Route: CORS DEMO TARGET (returns secret internal API details)
app.get('/api/admin/system-info', (req, res) => {
  res.json({
    status: 'SYSTEM_OK',
    os: process.platform,
    nodeVersion: process.version,
    memoryUsage: process.memoryUsage().heapUsed,
    internalSecret: 'FLAG{cors_configured_properly_1337}'
  });
});

// Handle CSRF Errors gracefully
app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    logSecurityEvent('ALERT', 'CSRF validation failed! Possible Cross-Site Request Forgery attack blocked.', req.ip);
    return res.status(403).json({
      success: false,
      error: 'CSRF token validation failed! The request has been blocked for security reasons.'
    });
  }
  next(err);
});

// Standard Error Handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ error: 'Something went wrong!' });
});

// Start Server
app.listen(PORT, () => {
  console.log(`===========================================================`);
  console.log(`🛡️ Secure Security Internship Sandbox running on port ${PORT}`);
  console.log(`🔗 Interface: http://localhost:${PORT}`);
  console.log(`===========================================================`);
});
